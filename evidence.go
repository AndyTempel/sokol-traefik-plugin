package sokol_traefik_plugin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

// Browser evidence endpoints live under the reserved challenge prefix. They
// only talk to the local Agent, never reach the protected origin, never
// render a system page and never change a request outcome.
const (
	evidenceContextSuffix = "/evidence/context"
	evidenceReportSuffix  = "/evidence"
	// maximumEvidenceBodyBytes covers the 4 KiB hard report limit plus the
	// reference; the Agent enforces the policy budget (2 KiB by default).
	maximumEvidenceBodyBytes = 8 << 10
)

var evidenceActions = map[string]bool{"login": true, "registration": true, "checkout": true}

type evidenceContextRequest struct {
	Action    string `json:"action"`
	Host      string `json:"host"`
	Path      string `json:"path"`
	ClientIP  string `json:"client_ip"`
	UserAgent string `json:"user_agent"`
	RequestID string `json:"request_id"`
}

type evidenceContextResponse struct {
	Available     bool   `json:"available"`
	Reason        string `json:"reason"`
	EvidenceToken string `json:"evidence_token,omitempty"`
	ExpiresIn     int    `json:"expires_in,omitempty"`
}

type browserEvidenceReport struct {
	EvidenceToken string          `json:"evidence_token"`
	Report        json.RawMessage `json:"report"`
}

type evidenceReportRequest struct {
	EvidenceToken string                `json:"evidence_token"`
	Report        json.RawMessage       `json:"report"`
	Context       evidenceReportContext `json:"context"`
}

type evidenceReportContext struct {
	Host      string `json:"host"`
	ClientIP  string `json:"client_ip"`
	UserAgent string `json:"user_agent"`
}

type evidenceReportResponse struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
}

func validEvidenceToken(value string) bool {
	if len(value) < 32 || len(value) > 2048 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

// evidenceReportURL is the same-origin report endpoint next to the
// challenge endpoint the Agent named.
func evidenceReportURL(response evaluationResponse) string {
	if response.EvidenceToken == "" || !strings.HasSuffix(response.ChallengeURL, "/challenge") {
		return ""
	}
	return strings.TrimSuffix(response.ChallengeURL, "/challenge") + evidenceReportSuffix
}

// crossSiteFetch rejects requests a browser marked as coming from another
// site. Same-origin GETs carry no Origin header, so Sec-Fetch-Site is the
// signal; clients without it can only obtain an inert reference.
func crossSiteFetch(request *http.Request) bool {
	site := strings.ToLower(strings.TrimSpace(request.Header.Get("Sec-Fetch-Site")))
	return site != "" && site != "same-origin"
}

func writeEvidenceJSON(writer http.ResponseWriter, status int, payload interface{}) {
	setEnforcementHeaders(writer.Header())
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(payload)
}

func (m *Middleware) evidenceContext(
	writer http.ResponseWriter,
	request *http.Request,
	requestID string,
	clientIP net.IP,
) {
	query := request.URL.Query()
	action := query.Get("action")
	path := query.Get("path")
	if crossSiteFetch(request) {
		writeEvidenceJSON(writer, http.StatusForbidden, map[string]interface{}{"available": false, "reason": "origin_rejected"})
		return
	}
	if !evidenceActions[action] || len(path) < 1 || len(path) > 2048 ||
		!strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") ||
		strings.ContainsAny(path, "\x00\r\n\\?#") {
		writeEvidenceJSON(writer, http.StatusBadRequest, map[string]interface{}{"available": false, "reason": "invalid_context"})
		return
	}
	output, err := m.agent.evidenceContext(request.Context(), requestID, evidenceContextRequest{
		Action: action, Host: request.Host, Path: path, ClientIP: clientIP.String(),
		UserAgent: boundedUserAgent(request), RequestID: requestID,
	})
	if err != nil {
		// Unavailable context is a normal outcome: the page works without it.
		writeEvidenceJSON(writer, http.StatusOK, map[string]interface{}{"available": false, "reason": "unavailable"})
		return
	}
	writeEvidenceJSON(writer, http.StatusOK, output)
}

func (m *Middleware) evidenceReport(
	writer http.ResponseWriter,
	request *http.Request,
	requestID string,
	clientIP net.IP,
) {
	if !sameOriginSubmission(request, m.runtime.trusted) {
		writeEvidenceJSON(writer, http.StatusForbidden, map[string]interface{}{"received": false, "reason": "origin_rejected"})
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, maximumEvidenceBodyBytes)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var input browserEvidenceReport
	if err := decoder.Decode(&input); err != nil {
		var maximumError *http.MaxBytesError
		if errors.As(err, &maximumError) {
			writeEvidenceJSON(writer, http.StatusRequestEntityTooLarge, map[string]interface{}{"received": false, "reason": "report_too_large"})
			return
		}
		writeEvidenceJSON(writer, http.StatusBadRequest, map[string]interface{}{"received": false, "reason": "invalid_report"})
		return
	}
	var extra interface{}
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) ||
		!validEvidenceToken(input.EvidenceToken) || len(input.Report) < 2 {
		writeEvidenceJSON(writer, http.StatusBadRequest, map[string]interface{}{"received": false, "reason": "invalid_report"})
		return
	}
	// The browser learns only that the report arrived, never whether it was
	// accepted, so the endpoint cannot be used to probe validation.
	_, _ = m.agent.evidenceReport(request.Context(), requestID, evidenceReportRequest{
		EvidenceToken: input.EvidenceToken, Report: input.Report,
		Context: evidenceReportContext{
			Host: request.Host, ClientIP: clientIP.String(), UserAgent: boundedUserAgent(request),
		},
	})
	writeEvidenceJSON(writer, http.StatusAccepted, map[string]interface{}{"received": true})
}

func (c *agentClient) evidenceContext(
	parent context.Context,
	requestID string,
	input evidenceContextRequest,
) (evidenceContextResponse, error) {
	var output evidenceContextResponse
	if err := c.challengeRequest(parent, c.evidenceContextURL, requestID, input, &output); err != nil {
		return evidenceContextResponse{}, err
	}
	if !validPublicReason(output.Reason) || output.ExpiresIn < 0 || output.ExpiresIn > 600 ||
		(output.Available != (output.EvidenceToken != "")) ||
		(output.EvidenceToken != "" && !validEvidenceToken(output.EvidenceToken)) {
		return evidenceContextResponse{}, &agentError{kind: agentMalformed, err: errors.New("local evidence context is invalid")}
	}
	return output, nil
}

func (c *agentClient) evidenceReport(
	parent context.Context,
	requestID string,
	input evidenceReportRequest,
) (evidenceReportResponse, error) {
	var output evidenceReportResponse
	err := c.challengeRequest(parent, c.evidenceReportURL, requestID, input, &output)
	return output, err
}
