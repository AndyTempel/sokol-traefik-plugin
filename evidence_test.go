package sokol_traefik_plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type evidenceAgent struct {
	server   *httptest.Server
	contexts chan evidenceContextRequest
	reports  chan evidenceReportRequest
	evaluate atomic.Int64
}

func newEvidenceAgent(t *testing.T, evidenceToken string) *evidenceAgent {
	t.Helper()
	agent := &evidenceAgent{
		contexts: make(chan evidenceContextRequest, 4),
		reports:  make(chan evidenceReportRequest, 4),
	}
	agent.server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(writer, "unauthorized", http.StatusUnauthorized)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/evaluate":
			agent.evaluate.Add(1)
			var input evaluationRequest
			_ = json.NewDecoder(request.Body).Decode(&input)
			if !strings.Contains(request.Header.Get(agentFeaturesHeader), "browser-evidence") {
				t.Error("plugin must announce browser-evidence")
			}
			writeAgentResponse(writer, evaluationResponse{
				Decision: "challenge", Status: 403, RequestID: input.RequestID,
				PublicReason: "challenge_required", ResourceID: "resource-1",
				SiteID: "site-1", ChallengeURL: "/.sokol/challenge",
				ChallengeToken: strings.Repeat("challenge-state-", 4), EvidenceToken: evidenceToken,
			})
		case "/v1/evidence/context":
			var input evidenceContextRequest
			_ = json.NewDecoder(request.Body).Decode(&input)
			agent.contexts <- input
			_ = json.NewEncoder(writer).Encode(evidenceContextResponse{
				Available: true, Reason: "issued", EvidenceToken: strings.Repeat("A", 48), ExpiresIn: 120,
			})
		case "/v1/evidence/report":
			var input evidenceReportRequest
			_ = json.NewDecoder(request.Body).Decode(&input)
			agent.reports <- input
			_ = json.NewEncoder(writer).Encode(evidenceReportResponse{Accepted: false, Reason: "replayed"})
		default:
			http.Error(writer, "unexpected", http.StatusNotFound)
		}
	}))
	t.Cleanup(agent.server.Close)
	return agent
}

func evidenceHandler(t *testing.T, agent *evidenceAgent) http.Handler {
	t.Helper()
	config := testConfig(t, &agentFixture{server: agent.server})
	return newMiddleware(t, config, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		t.Error("evidence endpoints must never reach the origin")
		writer.WriteHeader(http.StatusTeapot)
	}))
}

func TestEvidenceContextForwardsOnlyBoundedSameSiteRequests(t *testing.T) {
	agent := newEvidenceAgent(t, "")
	handler := evidenceHandler(t, agent)
	request := httptest.NewRequest("GET", "https://shop.test/.sokol/evidence/context?action=login&path=%2Faccount%2Flogin", nil)
	request.RemoteAddr = "198.51.100.7:1234"
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("User-Agent", "Mozilla/5.0 test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"available":true`) {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") == "" {
		t.Fatal("evidence responses must not be cached")
	}
	forwarded := <-agent.contexts
	if forwarded.Host != "shop.test" || forwarded.Path != "/account/login" || forwarded.Action != "login" ||
		forwarded.ClientIP != "198.51.100.7" || forwarded.RequestID == "" {
		t.Fatalf("%+v", forwarded)
	}
	if agent.evaluate.Load() != 0 {
		t.Fatal("context requests must not be evaluated as application traffic")
	}
	for name, target := range map[string]string{
		"cross-site":    "https://shop.test/.sokol/evidence/context?action=login&path=%2F",
		"bad action":    "https://shop.test/.sokol/evidence/context?action=profile&path=%2F",
		"query in path": "https://shop.test/.sokol/evidence/context?action=login&path=%2Fa%3Fb",
	} {
		request := httptest.NewRequest("GET", target, nil)
		request.RemoteAddr = "198.51.100.7:1234"
		if name == "cross-site" {
			request.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code == http.StatusOK {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestEvidenceReportRequiresSameOriginAndHidesValidation(t *testing.T) {
	agent := newEvidenceAgent(t, "")
	handler := evidenceHandler(t, agent)
	body := `{"evidence_token":"` + strings.Repeat("B", 48) + `","report":{"schema":1}}`
	request := httptest.NewRequest("POST", "https://shop.test/.sokol/evidence", strings.NewReader(body))
	request.RemoteAddr = "198.51.100.7:1234"
	request.Header.Set("Origin", "https://shop.test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || strings.Contains(response.Body.String(), "replayed") {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	forwarded := <-agent.reports
	if forwarded.Context.Host != "shop.test" || string(forwarded.Report) != `{"schema":1}` {
		t.Fatalf("%+v", forwarded)
	}
	cases := map[string]func(*http.Request){
		"other origin": func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		"no origin":    func(r *http.Request) { r.Header.Del("Origin") },
	}
	for name, mutate := range cases {
		request := httptest.NewRequest("POST", "https://shop.test/.sokol/evidence", strings.NewReader(body))
		request.RemoteAddr = "198.51.100.7:1234"
		request.Header.Set("Origin", "https://shop.test")
		mutate(request)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s: %d", name, response.Code)
		}
	}
	large := `{"evidence_token":"` + strings.Repeat("B", 48) + `","report":{"x":"` + strings.Repeat("y", 9000) + `"}}`
	request = httptest.NewRequest("POST", "https://shop.test/.sokol/evidence", strings.NewReader(large))
	request.RemoteAddr = "198.51.100.7:1234"
	request.Header.Set("Origin", "https://shop.test")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: %d", response.Code)
	}
	select {
	case extra := <-agent.reports:
		t.Fatalf("rejected submissions were forwarded: %+v", extra)
	default:
	}
}

func TestEvidenceTokenValidationAndPageRendering(t *testing.T) {
	base := evaluationResponse{
		Decision: "allow", Status: 200, RequestID: "r", PublicReason: "request_allowed",
		EvidenceToken: strings.Repeat("C", 48),
	}
	if validateEvaluationResponse("r", base) == nil {
		t.Fatal("an evidence reference is only valid on a challenge")
	}
	challenge := evaluationResponse{
		Decision: "challenge", Status: 403, RequestID: "r", PublicReason: "challenge_required",
		ResourceID: "res", SiteID: "site", ChallengeURL: "/.sokol/challenge",
		ChallengeToken: strings.Repeat("t", 40), EvidenceToken: "has spaces and <script>",
	}
	if validateEvaluationResponse("r", challenge) == nil {
		t.Fatal("unsafe evidence reference accepted")
	}
	challenge.EvidenceToken = strings.Repeat("C", 48)
	if err := validateEvaluationResponse("r", challenge); err != nil {
		t.Fatal(err)
	}
	challenge.EvidenceURL = "/.sokol/evidence"
	if evidenceReportURL(challenge) != "/.sokol/evidence" || evidenceKind(challenge) != "challenge" {
		t.Fatal(evidenceReportURL(challenge))
	}
	challenge.EvidenceToken = ""
	if evidenceReportURL(challenge) != "" {
		t.Fatal("no reference means no report endpoint on the page")
	}
}

func TestResponsePageEvidenceRules(t *testing.T) {
	block := evaluationResponse{
		Decision: "block", Status: 403, RequestID: "r", PublicReason: "blocked",
		ResourceID: "res", SiteID: "site", EvidenceToken: strings.Repeat("B", 48),
	}
	if err := validateEvaluationResponse("r", block); err != nil {
		t.Fatalf("block reference rejected: %v", err)
	}
	allow := block
	allow.Decision, allow.Status, allow.PublicReason = "allow", 200, "allowed"
	if validateEvaluationResponse("r", allow) == nil {
		t.Fatal("an allow decision must not carry a reference")
	}
	block.EvidenceURL = "/.sokol/evidence"
	if evidenceKind(block) != "block" || evidenceReportURL(block) != "/.sokol/evidence" {
		t.Fatal(evidenceKind(block), evidenceReportURL(block))
	}
	cases := []struct {
		method, accept, destination string
		page                        bool
	}{
		{"GET", "text/html,application/xhtml+xml", "document", true},
		{"GET", "text/html", "", true},
		{"GET", "application/json", "", false},
		{"HEAD", "text/html", "document", false},
		{"GET", "text/html", "image", false},
		{"GET", "*/*", "script", false},
		{"GET", "*/*", "", false},
		{"GET", "", "", false},
	}
	for _, item := range cases {
		request := httptest.NewRequest(item.method, "https://example.test/", nil)
		request.Header.Set("Accept", item.accept)
		if item.destination != "" {
			request.Header.Set("Sec-Fetch-Dest", item.destination)
		}
		if got := evidencePageRequest(request, "html"); got != item.page {
			t.Fatalf("%+v: got %v", item, got)
		}
	}
}

func TestResponsesWithReferencesAreNeverCached(t *testing.T) {
	cache := newDecisionCache(10, time.Minute)
	request := evaluationRequest{Method: "GET", Host: "example.test", Path: "/", ClientIP: "203.0.113.9"}
	response := evaluationResponse{
		Decision: "block", Status: 403, RequestID: "r", PublicReason: "blocked",
		Cacheable: true, CacheTTLMS: 60_000, CacheKey: "k", CacheKeyScope: "request",
		DecisionScope: "ip", PolicyRevision: 3, EvidenceToken: strings.Repeat("B", 48),
	}
	now := time.Now()
	cache.put(request, response, now)
	if _, ok := cache.get(request, "r2", now); ok {
		t.Fatal("a response carrying a single-use reference was cached")
	}
	response.EvidenceToken = ""
	cache.put(request, response, now)
	if _, ok := cache.get(request, "r2", now); !ok {
		t.Fatal("control: an ordinary block should be cacheable")
	}
}

func TestNoPageHintWhenLocalDeniesPassThrough(t *testing.T) {
	fixture := newAgentFixture(t)
	features := make(chan string, 1)
	fixture.handler.Store(agentHandler(func(writer http.ResponseWriter, request *http.Request, input evaluationRequest) {
		features <- request.Header.Get(agentFeaturesHeader)
		writeAgentResponse(writer, evaluationResponse{
			Decision: "block", Status: 403, RequestID: input.RequestID, PublicReason: "request_blocked",
		})
	}))
	config := testConfig(t, fixture)
	config.FailureMode.ExplicitLocalDeny = "allow"
	handler := newMiddleware(t, config, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest("GET", "http://shop.test/", nil)
	request.RemoteAddr = "198.51.100.2:1234"
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Sec-Fetch-Dest", "document")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if got := <-features; strings.Contains(got, evidencePageFeature) {
		t.Fatalf("features = %q", got)
	}
}
