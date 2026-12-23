package sokol_traefik_plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

const maximumAgentResponseBytes = 32 << 10

// agentFeaturesHeader announces optional response fields this plugin decodes.
// Agents that predate it never send them; newer Agents omit them for plugins
// that do not ask, because older plugins decode responses strictly.
const (
	agentFeaturesHeader = "X-Sokol-Features"
	agentFeatures       = "retry-after,robots,browser-evidence"
	// evidencePageFeature tells the Agent that this request would receive an
	// HTML Sokol page, so a block or rate-limit page may carry a reference.
	evidencePageFeature = "evidence-page"
	maximumRetryAfter   = 86_400
	// robotsPath is the only path for which an Agent may answer "robots".
	robotsPath = "/robots.txt"
	// maximumRobotsBytes bounds the robots.txt body read from the Agent: the
	// 500 KiB crawlers read plus room for the managed rules.
	maximumRobotsBytes = 512<<10 + 64<<10
)

type evaluationRequest struct {
	RequestID      string            `json:"request_id"`
	ClientIP       string            `json:"client_ip"`
	ClientIPSource string            `json:"client_ip_source,omitempty"`
	Method         string            `json:"method"`
	Scheme         string            `json:"scheme"`
	Host           string            `json:"host"`
	Path           string            `json:"path"`
	Query          string            `json:"query"`
	Headers        map[string]string `json:"headers"`
	Cookies        map[string]string `json:"cookies"`
	// HeaderMode/CookieMode are "all" when every value was forwarded and are
	// omitted for allowlist forwarding, which older Agents understand. In
	// "all" mode the Allowlisted* names identify previously visible data.
	HeaderMode         string   `json:"header_mode,omitempty"`
	CookieMode         string   `json:"cookie_mode,omitempty"`
	AllowlistedHeaders []string `json:"allowlisted_headers,omitempty"`
	AllowlistedCookies []string `json:"allowlisted_cookies,omitempty"`
	HeadersTruncated   bool     `json:"headers_truncated,omitempty"`
	CookiesTruncated   bool     `json:"cookies_truncated,omitempty"`
	ProtocolType       string   `json:"protocol_type"`
	HTTPVersion        string   `json:"http_version,omitempty"`
	Body               []byte   `json:"body,omitempty"`
	BodyTruncated      bool     `json:"body_truncated,omitempty"`
	ResourceHint       string   `json:"resource_hint,omitempty"`
}

type evaluationResponse struct {
	Decision           string `json:"decision"`
	Status             int    `json:"status"`
	RequestID          string `json:"request_id"`
	PublicReason       string `json:"public_reason"`
	CacheTTLMS         int    `json:"cache_ttl_ms"`
	ResourceID         string `json:"resource_id,omitempty"`
	SiteID             string `json:"site_id,omitempty"`
	ChallengeURL       string `json:"challenge_url,omitempty"`
	ChallengeToken     string `json:"challenge_token,omitempty"`
	ChallengeAutoStart bool   `json:"challenge_auto_start,omitempty"`
	Cacheable          bool   `json:"cacheable,omitempty"`
	CacheKey           string `json:"cache_key,omitempty"`
	CacheKeyScope      string `json:"cache_key_scope,omitempty"`
	DecisionScope      string `json:"decision_scope,omitempty"`
	PolicyRevision     uint64 `json:"policy_revision,omitempty"`
	RetryAfterSeconds  int    `json:"retry_after_seconds,omitempty"`
	// EvidenceToken is an opaque, single-use browser evidence reference for
	// a challenge page. It never grants clearance.
	EvidenceToken string `json:"evidence_token,omitempty"`
	// EvidenceURL is the same-origin report endpoint, set by the middleware
	// for the page template; it never comes from the Agent.
	EvidenceURL string `json:"-"`
}

type agentErrorKind int

const (
	agentUnavailable agentErrorKind = iota
	agentMalformed
)

type agentError struct {
	kind agentErrorKind
	err  error
}

func (e *agentError) Error() string {
	return e.err.Error()
}

type agentClient struct {
	client                 *http.Client
	evaluateURL            string
	robotsURL              string
	challengeCreateURL     string
	challengeVerifyURL     string
	challengeInstrumentURL string
	evidenceContextURL     string
	evidenceReportURL      string
	visitCheckURL          string
	visitReportURL         string
	token                  string
	timeout                time.Duration
	challengeTimeout       time.Duration
}

func newAgentClient(
	endpoint, token string,
	connectTimeout, requestTimeout, challengeTimeout time.Duration,
) (*agentClient, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialLocalAgent(ctx, dialer, network, address)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   connectTimeout,
		ExpectContinueTimeout: 100 * time.Millisecond,
	}
	base := strings.TrimSuffix(endpoint, "/")
	if parsed.Scheme == "unix" {
		socketPath := filepath.Clean(parsed.Path)
		transport.ForceAttemptHTTP2 = false
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		}
		base = "http://sokol-edge-agent"
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("agent redirects are forbidden")
		},
	}
	return &agentClient{
		client: client, evaluateURL: base + "/v1/evaluate", robotsURL: base + "/v1/robots",
		challengeCreateURL: base + "/v1/challenge/create", challengeVerifyURL: base + "/v1/challenge/verify",
		challengeInstrumentURL: base + "/v1/challenge/instrument",
		evidenceContextURL:     base + "/v1/evidence/context", evidenceReportURL: base + "/v1/evidence/report",
		visitCheckURL: base + "/v1/visit/check", visitReportURL: base + "/v1/visit/report",
		token: token, timeout: requestTimeout, challengeTimeout: challengeTimeout,
	}, nil
}

func dialLocalAgent(ctx context.Context, dialer *net.Dialer, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("local agent dial address is invalid")
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if !localAgentIP(ip) {
			return nil, errors.New("local agent resolved to a public address")
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve local agent: %w", err)
	}
	if len(addresses) > 16 {
		addresses = addresses[:16]
	}
	var lastError error
	for _, candidate := range addresses {
		if !localAgentIP(candidate.IP) {
			continue
		}
		connection, err := dialer.DialContext(
			ctx, network, net.JoinHostPort(candidate.IP.String(), port),
		)
		if err == nil {
			return connection, nil
		}
		lastError = err
	}
	if lastError != nil {
		return nil, fmt.Errorf("connect to local agent: %w", lastError)
	}
	return nil, errors.New("local agent DNS name did not resolve to a local address")
}

func (c *agentClient) evaluate(parent context.Context, input evaluationRequest, page bool) (evaluationResponse, error) {
	encoded, err := json.Marshal(input)
	if err != nil {
		return evaluationResponse{}, &agentError{kind: agentMalformed, err: errors.New("encode local evaluation")}
	}
	ctx, cancel := context.WithTimeout(parent, c.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.evaluateURL, bytes.NewReader(encoded))
	if err != nil {
		return evaluationResponse{}, &agentError{kind: agentMalformed, err: errors.New("construct local evaluation")}
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	features := agentFeatures
	if page {
		features += "," + evidencePageFeature
	}
	request.Header.Set(agentFeaturesHeader, features)

	response, err := c.client.Do(request)
	if err != nil {
		return evaluationResponse{}, &agentError{kind: agentUnavailable, err: fmt.Errorf("local agent request: %w", err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return evaluationResponse{}, &agentError{kind: agentUnavailable, err: fmt.Errorf("local agent status %d", response.StatusCode)}
	}
	contentType := strings.ToLower(response.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "application/json") {
		return evaluationResponse{}, &agentError{kind: agentMalformed, err: errors.New("local agent returned a non-JSON response")}
	}
	limited := &io.LimitedReader{R: response.Body, N: maximumAgentResponseBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var output evaluationResponse
	if err := decoder.Decode(&output); err != nil {
		return evaluationResponse{}, &agentError{kind: agentMalformed, err: errors.New("decode local agent response")}
	}
	if limited.N <= 0 {
		return evaluationResponse{}, &agentError{kind: agentMalformed, err: errors.New("local agent response exceeds limit")}
	}
	var extra interface{}
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return evaluationResponse{}, &agentError{kind: agentMalformed, err: errors.New("local agent response has trailing data")}
	}
	if err := validateEvaluationResponse(input.RequestID, output); err != nil {
		return evaluationResponse{}, &agentError{kind: agentMalformed, err: err}
	}
	return output, nil
}

func validateEvaluationResponse(requestID string, response evaluationResponse) error {
	if response.RequestID != requestID {
		return errors.New("local agent response request ID mismatch")
	}
	expectedStatus := 0
	switch response.Decision {
	case "allow", "observe", "robots":
		expectedStatus = http.StatusOK
	case "block", "challenge":
		expectedStatus = http.StatusForbidden
	case "rate_limit":
		expectedStatus = http.StatusTooManyRequests
	case "error":
		if response.Status < 400 || response.Status > 599 {
			return errors.New("local agent error status is invalid")
		}
	default:
		return errors.New("local agent decision is invalid")
	}
	if expectedStatus != 0 && response.Status != expectedStatus {
		return errors.New("local agent status does not match decision")
	}
	if !validPublicReason(response.PublicReason) || len(response.ResourceID) > 128 ||
		len(response.SiteID) > 128 {
		return errors.New("local agent public fields are invalid")
	}
	if response.RetryAfterSeconds < 0 || response.RetryAfterSeconds > maximumRetryAfter ||
		(response.RetryAfterSeconds > 0 && response.Decision != "rate_limit" && response.Decision != "block") {
		return errors.New("local agent retry-after is invalid")
	}
	if response.CacheTTLMS < 0 || response.CacheTTLMS > int(maximumCacheTTL/time.Millisecond) {
		return errors.New("local agent cache TTL is invalid")
	}
	if response.ChallengeURL != "" &&
		(!strings.HasPrefix(response.ChallengeURL, "/") || strings.HasPrefix(response.ChallengeURL, "//") ||
			len(response.ChallengeURL) > 2048 || strings.ContainsAny(response.ChallengeURL, "\r\n")) {
		return errors.New("local agent challenge URL is invalid")
	}
	if len(response.ChallengeToken) > 4096 || strings.ContainsAny(response.ChallengeToken, "\r\n") {
		return errors.New("local agent challenge token is invalid")
	}
	if response.EvidenceToken != "" && (!evidenceDecisions[response.Decision] ||
		!validEvidenceToken(response.EvidenceToken)) {
		return errors.New("local agent evidence reference is invalid")
	}
	if response.Decision == "challenge" &&
		(response.ChallengeURL == "" || response.ChallengeToken == "" ||
			response.ResourceID == "" || response.SiteID == "") {
		return errors.New("local agent challenge response is incomplete")
	}
	if response.Cacheable {
		if response.Decision != "block" && response.Decision != "rate_limit" {
			return errors.New("only local deny decisions may be cached")
		}
		if response.CacheTTLMS <= 0 || len(response.CacheKey) != 64 ||
			response.CacheKeyScope != "request" ||
			len(response.DecisionScope) < 1 || len(response.DecisionScope) > 256 ||
			response.PolicyRevision == 0 ||
			!lowerHex(response.CacheKey) ||
			strings.ContainsAny(response.DecisionScope, "\r\n\x00") {
			return errors.New("local agent cache authorization is invalid")
		}
	} else if response.CacheKey != "" || response.CacheKeyScope != "" ||
		response.DecisionScope != "" || response.PolicyRevision != 0 {
		return errors.New("non-cacheable local response contains cache metadata")
	}
	return nil
}

// robots fetches the robots.txt the Agent serves for host. found is false
// when the Agent serves nothing (404), so the request belongs to the origin.
// The body is small and read completely within the Agent timeout, so a slow
// client can never hold the Agent connection or truncate the response.
func (c *agentClient) robots(parent context.Context, host, scheme string) (body []byte, found bool, err error) {
	ctx, cancel := context.WithTimeout(parent, c.timeout)
	defer cancel()
	query := url.Values{"host": {host}, "scheme": {scheme}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.robotsURL+"?"+query.Encode(), nil)
	if err != nil {
		return nil, false, err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Accept", "text/plain")
	response, err := c.client.Do(request)
	if err != nil {
		return nil, false, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil, false, nil
	}
	if response.StatusCode != http.StatusOK ||
		!strings.HasPrefix(strings.ToLower(response.Header.Get("Content-Type")), "text/plain") ||
		response.ContentLength > maximumRobotsBytes {
		return nil, false, fmt.Errorf("local agent robots status %d", response.StatusCode)
	}
	body, err = io.ReadAll(io.LimitReader(response.Body, maximumRobotsBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(body) > maximumRobotsBytes {
		return nil, false, errors.New("local agent robots.txt exceeds limit")
	}
	return body, true, nil
}

type challengeContext struct {
	ResourceID string `json:"resource_id"`
	SiteID     string `json:"site_id"`
	ClientIP   string `json:"client_ip"`
	UserAgent  string `json:"user_agent"`
	Path       string `json:"path"`
}

type challengeCreateRequest struct {
	ChallengeToken string           `json:"challenge_token"`
	Context        challengeContext `json:"context"`
}

type challengeVerifyRequest struct {
	Token   string           `json:"challenge_token"`
	Payload json.RawMessage  `json:"payload"`
	Context challengeContext `json:"context"`
}

type challengeVerifyResponse struct {
	Verified     bool   `json:"verified"`
	PublicReason string `json:"public_reason"`
	CookieName   string `json:"cookie_name,omitempty"`
	CookieValue  string `json:"cookie_value,omitempty"`
	CookieMaxAge int    `json:"cookie_max_age,omitempty"`
}

func (c *agentClient) challengeCreate(
	parent context.Context,
	requestID string,
	input challengeCreateRequest,
) (json.RawMessage, error) {
	var output json.RawMessage
	if err := c.challengeRequest(parent, c.challengeCreateURL, requestID, input, &output); err != nil {
		return nil, err
	}
	if len(output) == 0 {
		return nil, &agentError{kind: agentMalformed, err: errors.New("local challenge response is empty")}
	}
	return output, nil
}

func (c *agentClient) challengeVerify(
	parent context.Context,
	requestID string,
	input challengeVerifyRequest,
) (challengeVerifyResponse, error) {
	var output challengeVerifyResponse
	if err := c.challengeRequest(parent, c.challengeVerifyURL, requestID, input, &output); err != nil {
		return challengeVerifyResponse{}, err
	}
	if !validPublicReason(output.PublicReason) || output.CookieMaxAge < 0 ||
		output.CookieMaxAge > 604800 || len(output.CookieValue) > 4096 {
		return challengeVerifyResponse{}, &agentError{
			kind: agentMalformed, err: errors.New("local challenge verification response is invalid"),
		}
	}
	if output.Verified && (output.CookieName != "__Host-sokol_trust" ||
		output.CookieValue == "" || output.CookieMaxAge == 0) {
		return challengeVerifyResponse{}, &agentError{
			kind: agentMalformed, err: errors.New("local challenge cookie response is invalid"),
		}
	}
	return output, nil
}

// maximumInstrumentBytes bounds the instrumentation document: an 8 KiB
// program plus its small wrapper.
const maximumInstrumentBytes = 16 << 10

// instrumentFeatures tells the Agent which document policies the plugin
// passes through: "worker" is the strict policy plus "worker-src blob:",
// which lets the program start its comparison worker. Agents that predate
// it ignore the header and keep sending the strict policy. It is set only on
// this request to the Agent, which carries no browser headers.
const instrumentFeatures = "worker"

// challengeInstrument fetches the instrumentation iframe document and its
// Content-Security-Policy. The policy must be the Agent's strict one: no
// sources besides a script nonce (and, optionally, Blob workers), framed only
// by the same origin.
func (c *agentClient) challengeInstrument(
	parent context.Context,
	requestID string,
	input challengeCreateRequest,
) ([]byte, string, error) {
	encoded, err := json.Marshal(input)
	if err != nil {
		return nil, "", &agentError{kind: agentMalformed, err: errors.New("encode local instrumentation request")}
	}
	ctx, cancel := context.WithTimeout(parent, c.challengeTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.challengeInstrumentURL, bytes.NewReader(encoded))
	if err != nil {
		return nil, "", &agentError{kind: agentMalformed, err: errors.New("construct local instrumentation request")}
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Request-ID", requestID)
	request.Header.Set("X-Sokol-Instrument-Features", instrumentFeatures)
	response, err := c.client.Do(request)
	if err != nil {
		return nil, "", &agentError{kind: agentUnavailable, err: fmt.Errorf("local instrumentation request: %w", err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil, "", &agentError{kind: agentUnavailable, err: fmt.Errorf("local instrumentation status %d", response.StatusCode)}
	}
	policy := response.Header.Get("Content-Security-Policy")
	if !strings.HasPrefix(strings.ToLower(response.Header.Get("Content-Type")), "text/html") ||
		!validInstrumentPolicy(policy) {
		return nil, "", &agentError{kind: agentMalformed, err: errors.New("local instrumentation response is invalid")}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumInstrumentBytes+1))
	if err != nil {
		return nil, "", &agentError{kind: agentUnavailable, err: errors.New("read local instrumentation response")}
	}
	if len(body) == 0 || len(body) > maximumInstrumentBytes {
		return nil, "", &agentError{kind: agentMalformed, err: errors.New("local instrumentation response size is invalid")}
	}
	return body, policy, nil
}

// validInstrumentPolicy accepts exactly the Agent's document policy with a
// base64url nonce, with or without "worker-src blob:".
func validInstrumentPolicy(policy string) bool {
	const prefix = "default-src 'none'; script-src 'nonce-"
	const suffix = "'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
	const workerSuffix = "'; worker-src blob:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
	if !strings.HasPrefix(policy, prefix) {
		return false
	}
	var nonce string
	switch {
	case strings.HasSuffix(policy, workerSuffix):
		nonce = policy[len(prefix) : len(policy)-len(workerSuffix)]
	case strings.HasSuffix(policy, suffix):
		nonce = policy[len(prefix) : len(policy)-len(suffix)]
	default:
		return false
	}
	if len(nonce) < 16 || len(nonce) > 64 {
		return false
	}
	for _, character := range nonce {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func (c *agentClient) challengeRequest(
	parent context.Context,
	endpoint string,
	requestID string,
	input interface{},
	output interface{},
) error {
	encoded, err := json.Marshal(input)
	if err != nil {
		return &agentError{kind: agentMalformed, err: errors.New("encode local challenge request")}
	}
	ctx, cancel := context.WithTimeout(parent, c.challengeTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return &agentError{kind: agentMalformed, err: errors.New("construct local challenge request")}
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Request-ID", requestID)
	response, err := c.client.Do(request)
	if err != nil {
		return &agentError{kind: agentUnavailable, err: fmt.Errorf("local challenge request: %w", err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return &agentError{kind: agentUnavailable, err: fmt.Errorf("local challenge status %d", response.StatusCode)}
	}
	contentType := strings.ToLower(response.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "application/json") {
		return &agentError{kind: agentMalformed, err: errors.New("local challenge returned non-JSON")}
	}
	limited := &io.LimitedReader{R: response.Body, N: maximumAgentResponseBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil || limited.N <= 0 {
		return &agentError{kind: agentMalformed, err: errors.New("decode local challenge response")}
	}
	var extra interface{}
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return &agentError{kind: agentMalformed, err: errors.New("local challenge response has trailing data")}
	}
	return nil
}

func lowerHex(value string) bool {
	for _, character := range value {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validPublicReason(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
}
