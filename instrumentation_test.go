package sokol_traefik_plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

const testInstrumentPolicy = "default-src 'none'; script-src 'nonce-AbCdEf0123456789_-xyzABC'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"

// testWorkerPolicy is what an Agent sends when the plugin announces
// "worker": the same policy plus Blob workers for the comparison worker.
const testWorkerPolicy = "default-src 'none'; script-src 'nonce-AbCdEf0123456789_-xyzABC'; worker-src blob:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"

type instrumentAgent struct {
	policy      string
	contentType string
	status      int
	body        string
	inputs      chan challengeCreateRequest
	features    chan string
}

func (a *instrumentAgent) server(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(writer, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch request.URL.Path {
		case "/v1/evaluate":
			var input evaluationRequest
			_ = json.NewDecoder(request.Body).Decode(&input)
			writer.Header().Set("Content-Type", "application/json")
			writeAgentResponse(writer, evaluationResponse{
				Decision: "challenge", Status: 403, RequestID: input.RequestID,
				PublicReason: "challenge_required", ResourceID: "resource-1",
				SiteID: "site-1", ChallengeURL: "/.sokol/challenge",
				ChallengeToken: strings.Repeat("challenge-state-", 4),
			})
		case "/v1/challenge/instrument":
			if request.Method != http.MethodPost {
				t.Errorf("instrument method %s", request.Method)
			}
			var input challengeCreateRequest
			_ = json.NewDecoder(request.Body).Decode(&input)
			a.inputs <- input
			a.features <- strings.Join(request.Header.Values("X-Sokol-Instrument-Features"), "|")
			writer.Header().Set("Content-Type", a.contentType)
			writer.Header().Set("Content-Security-Policy", a.policy)
			writer.WriteHeader(a.status)
			_, _ = writer.Write([]byte(a.body))
		default:
			http.Error(writer, "unexpected", http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func newInstrumentAgent() *instrumentAgent {
	return &instrumentAgent{
		policy: testInstrumentPolicy, contentType: "text/html; charset=utf-8", status: http.StatusOK,
		body:     `<!doctype html><script nonce="AbCdEf0123456789_-xyzABC">__sokolInstrument({})</script>`,
		inputs:   make(chan challengeCreateRequest, 4),
		features: make(chan string, 4),
	}
}

func instrumentURL(token string) string {
	return "https://shop.test/.sokol/challenge/instrument?token=" + url.QueryEscape(token) +
		"&resource=resource-1&site=site-1&path=%2Faccount"
}

func TestInstrumentationDocumentIsForwardedFromTheLocalAgent(t *testing.T) {
	agent := newInstrumentAgent()
	config := testConfig(t, &agentFixture{server: agent.server(t)})
	handler := newMiddleware(t, config, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the instrumentation endpoint must never reach the origin")
	}))
	token := strings.Repeat("challenge-state-", 4)
	request := httptest.NewRequest("GET", instrumentURL(token), nil)
	request.RemoteAddr = "198.51.100.7:1234"
	request.Header.Set("User-Agent", "Mozilla/5.0 test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != agent.body {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	header := response.Header()
	if header.Get("Content-Security-Policy") != testInstrumentPolicy ||
		header.Get("Content-Type") != "text/html; charset=utf-8" ||
		!strings.HasPrefix(header.Get("Cache-Control"), "no-store") ||
		header.Get("Referrer-Policy") != "no-referrer" || header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers %v", header)
	}
	forwarded := <-agent.inputs
	if forwarded.ChallengeToken != token || forwarded.Context.ClientIP != "198.51.100.7" ||
		forwarded.Context.ResourceID != "resource-1" || forwarded.Context.SiteID != "site-1" ||
		forwarded.Context.Path != "/account" || forwarded.Context.UserAgent != "Mozilla/5.0 test" {
		t.Fatalf("%+v", forwarded)
	}

	post := httptest.NewRequest("POST", instrumentURL(token), nil)
	post.RemoteAddr = "198.51.100.7:1234"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	if response.Code != http.StatusNotFound {
		t.Fatalf("POST must not be forwarded: %d", response.Code)
	}
	bad := httptest.NewRequest("GET", "https://shop.test/.sokol/challenge/instrument?token=short&resource=resource-1&site=site-1&path=%2F", nil)
	bad.RemoteAddr = "198.51.100.7:1234"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, bad)
	if response.Code != http.StatusBadRequest || len(agent.inputs) != 0 {
		t.Fatalf("invalid fields must not reach the Agent: %d", response.Code)
	}
}

func TestInstrumentationRejectsUnexpectedAgentResponses(t *testing.T) {
	for name, mutate := range map[string]func(*instrumentAgent){
		"loose policy":   func(a *instrumentAgent) { a.policy = "default-src *; script-src 'unsafe-inline'" },
		"framed by any":  func(a *instrumentAgent) { a.policy = strings.Replace(testInstrumentPolicy, "'self'", "*", 1) },
		"nonce with gap": func(a *instrumentAgent) { a.policy = strings.Replace(testInstrumentPolicy, "AbCd", "Ab d", 1) },
		"any worker":     func(a *instrumentAgent) { a.policy = strings.Replace(testWorkerPolicy, "blob:", "*", 1) },
		"worker script": func(a *instrumentAgent) {
			a.policy = strings.Replace(testWorkerPolicy, "blob:", "blob: 'unsafe-eval'", 1)
		},
		"worker data":  func(a *instrumentAgent) { a.policy = strings.Replace(testWorkerPolicy, "blob:", "blob: data:", 1) },
		"worker self":  func(a *instrumentAgent) { a.policy = strings.Replace(testWorkerPolicy, "blob:", "'self'", 1) },
		"worker first": func(a *instrumentAgent) { a.policy = "worker-src blob:; " + testInstrumentPolicy },
		"reordered": func(a *instrumentAgent) {
			a.policy = "script-src 'nonce-AbCdEf0123456789_-xyzABC'; default-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
		},
		"worker nonce short": func(a *instrumentAgent) {
			a.policy = strings.Replace(testWorkerPolicy, "AbCdEf0123456789_-xyzABC", "short", 1)
		},
		"worker framed": func(a *instrumentAgent) { a.policy = strings.Replace(testWorkerPolicy, "'self'", "*", 1) },
		"worker moved": func(a *instrumentAgent) {
			a.policy = strings.Replace(testWorkerPolicy, "; worker-src blob:", "", 1) + "; worker-src blob:"
		},
		"json":        func(a *instrumentAgent) { a.contentType = "application/json" },
		"older agent": func(a *instrumentAgent) { a.status = http.StatusNotFound },
		"too large":   func(a *instrumentAgent) { a.body = strings.Repeat("a", maximumInstrumentBytes+1) },
		"empty":       func(a *instrumentAgent) { a.body = "" },
	} {
		t.Run(name, func(t *testing.T) {
			agent := newInstrumentAgent()
			mutate(agent)
			config := testConfig(t, &agentFixture{server: agent.server(t)})
			handler := newMiddleware(t, config, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			request := httptest.NewRequest("GET", instrumentURL(strings.Repeat("challenge-state-", 4)), nil)
			request.RemoteAddr = "198.51.100.7:1234"
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusForbidden || strings.Contains(response.Body.String(), "<script") ||
				!strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("%d %v %s", response.Code, response.Header(), response.Body.String())
			}
		})
	}
}

func TestChallengePageAllowsTheSameOriginInstrumentationFrame(t *testing.T) {
	agent := newInstrumentAgent()
	config := testConfig(t, &agentFixture{server: agent.server(t)})
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	config.Responses.Root = root
	config.Responses.ChallengeFile = "pages/challenge.html"
	handler := newMiddleware(t, config, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	request := httptest.NewRequest("GET", "https://shop.test/account", nil)
	request.RemoteAddr = "198.51.100.7:1234"
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	csp := response.Header().Get("Content-Security-Policy")
	if response.Code != http.StatusForbidden || !strings.Contains(csp, "; frame-src 'self'; ") ||
		!strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("%d %q", response.Code, csp)
	}
}

func TestInstrumentationAnnouncesAndPassesTheWorkerPolicy(t *testing.T) {
	for _, policy := range []string{testInstrumentPolicy, testWorkerPolicy} {
		agent := newInstrumentAgent()
		agent.policy = policy
		config := testConfig(t, &agentFixture{server: agent.server(t)})
		handler := newMiddleware(t, config, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		request := httptest.NewRequest("GET", instrumentURL(strings.Repeat("challenge-state-", 4)), nil)
		request.RemoteAddr = "198.51.100.7:1234"
		// A browser can't speak for the plugin: its own header is never
		// forwarded; the Agent sees exactly the plugin's single value.
		request.Header.Add("X-Sokol-Instrument-Features", "evil")
		request.Header.Add("X-Sokol-Instrument-Features", "worker, other")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Security-Policy") != policy {
			t.Fatalf("%q: %d %v", policy, response.Code, response.Header())
		}
		if features := <-agent.features; features != "worker" {
			t.Fatalf("features header %q", features)
		}
	}
}
