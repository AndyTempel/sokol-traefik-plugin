package sokol_traefik_plugin

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

// The visit check lives under the reserved challenge prefix like the browser
// evidence. Both requests carry the visitor's pass to the local Agent, never
// reach the protected origin and never change the outcome of a request.
const (
	visitSuffix = "/visit"
	// maximumVisitBodyBytes is far above a report, which holds a few counts.
	maximumVisitBodyBytes = 2 << 10
	// maximumPassBytes is far above a pass cookie of the Agent.
	maximumPassBytes = 4 << 10
)

type visitRequest struct {
	Host        string          `json:"host"`
	Path        string          `json:"path"`
	Pass        string          `json:"pass"`
	HTTPVersion string          `json:"http_version"`
	ClientIP    string          `json:"client_ip"`
	UserAgent   string          `json:"user_agent"`
	Captcha     bool            `json:"captcha"`
	Report      json.RawMessage `json:"report,omitempty"`
}

type visitAnswer struct {
	// Available without a reason: the page must not learn whether the check
	// is off, the Resource is unknown or the pass is not valid.
	Available bool `json:"available"`
	// Consent asks the page to wait until the visitor agreed.
	Consent bool `json:"consent,omitempty"`
}

type browserVisitReport struct {
	Path    string          `json:"path"`
	Captcha bool            `json:"captcha"`
	Report  json.RawMessage `json:"report"`
}

func validVisitPath(path string) bool {
	return len(path) >= 1 && len(path) <= 2048 && strings.HasPrefix(path, "/") &&
		!strings.HasPrefix(path, "//") && !strings.ContainsAny(path, "\x00\r\n\\?")
}

// visitInput collects what both requests send, or false without a pass. Such
// a visitor needs no answer from the Agent.
func visitInput(request *http.Request, path string, captcha bool, clientIP net.IP) (visitRequest, bool) {
	cookie, err := request.Cookie(defaultTrustCookieName)
	if err != nil || cookie.Value == "" || len(cookie.Value) > maximumPassBytes || !validVisitPath(path) {
		return visitRequest{}, false
	}
	return visitRequest{
		Host: request.Host, Path: path, Pass: cookie.Value, HTTPVersion: request.Proto,
		ClientIP: clientIP.String(), UserAgent: boundedUserAgent(request), Captcha: captcha,
	}, true
}

func (m *Middleware) visitAvailable(
	writer http.ResponseWriter,
	request *http.Request,
	requestID string,
	clientIP net.IP,
) {
	var output visitAnswer
	query := request.URL.Query()
	if !crossSiteFetch(request) {
		if input, ok := visitInput(request, query.Get("path"), query.Get("captcha") == "1", clientIP); ok {
			// Everything that goes wrong means unavailable, which is unknown.
			if m.agent.challengeRequest(request.Context(), m.agent.visitCheckURL, requestID, input, &output) != nil {
				output = visitAnswer{}
			}
		}
	}
	writeEvidenceJSON(writer, http.StatusOK, output)
}

func (m *Middleware) visitReport(
	writer http.ResponseWriter,
	request *http.Request,
	requestID string,
	clientIP net.IP,
) {
	if !sameOriginSubmission(request, m.runtime.trusted) {
		writeEvidenceJSON(writer, http.StatusForbidden, map[string]interface{}{"received": false})
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, maximumVisitBodyBytes)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var body browserVisitReport
	var extra interface{}
	if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(&extra), io.EOF) || len(body.Report) < 2 {
		writeEvidenceJSON(writer, http.StatusBadRequest, map[string]interface{}{"received": false})
		return
	}
	if input, ok := visitInput(request, body.Path, body.Captcha, clientIP); ok {
		input.Report = body.Report
		var ignored visitAnswer
		_ = m.agent.challengeRequest(request.Context(), m.agent.visitReportURL, requestID, input, &ignored)
	}
	// The page learns only that something arrived, never whether it counted.
	writeEvidenceJSON(writer, http.StatusAccepted, map[string]interface{}{"received": true})
}
