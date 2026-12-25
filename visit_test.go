package sokol_traefik_plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func visitHandler(t *testing.T, status int, answer string) (http.Handler, chan visitRequest) {
	t.Helper()
	seen := make(chan visitRequest, 8)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/visit/check" && request.URL.Path != "/v1/visit/report" {
			t.Errorf("unexpected Agent request %s", request.URL.Path)
		}
		var input visitRequest
		if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
			t.Error(err)
		}
		seen <- input
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		_, _ = writer.Write([]byte(answer))
	}))
	t.Cleanup(server.Close)
	config := testConfig(t, &agentFixture{server: server})
	return newMiddleware(t, config, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		t.Error("the visit check must never reach the origin")
	})), seen
}

func visitCall(handler http.Handler, method, target, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.RemoteAddr = "198.51.100.7:1234"
	request.Header.Set("Origin", "https://shop.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Cookie", "other=1; __Host-sokol_trust=the-pass")
	if change != nil {
		change(request)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestVisitCheckSendsThePassAndGivesNoReason(t *testing.T) {
	const page = "https://shop.test/.sokol/visit?path=%2Flogin"
	handler, seen := visitHandler(t, 200, `{"available":true,"consent":true}`)
	response := visitCall(handler, "GET", page+"&captcha=1", "", nil)
	if response.Code != 200 || strings.TrimSpace(response.Body.String()) != `{"available":true,"consent":true}` ||
		!strings.Contains(response.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("%d %s %v", response.Code, response.Body.String(), response.Header())
	}
	if input := <-seen; input.Host != "shop.test" || input.Path != "/login" || input.Pass != "the-pass" ||
		!input.Captcha || input.HTTPVersion != "HTTP/1.1" || input.ClientIP != "198.51.100.7" || input.Report != nil {
		t.Fatalf("%+v", input)
	}
	const unavailable = `{"available":false}`
	for name, change := range map[string]func(*http.Request){
		"no pass":       func(r *http.Request) { r.Header.Set("Cookie", "other=1") },
		"huge pass":     func(r *http.Request) { r.Header.Set("Cookie", "__Host-sokol_trust="+strings.Repeat("a", 5000)) },
		"cross-site":    func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"foreign path":  func(r *http.Request) { r.URL.RawQuery = "path=%2F%2Fevil.test" },
		"path missing":  func(r *http.Request) { r.URL.RawQuery = "" },
		"query in path": func(r *http.Request) { r.URL.RawQuery = "path=%2Fa%3Fb" },
	} {
		response := visitCall(handler, "GET", page, "", change)
		if response.Code != 200 || strings.TrimSpace(response.Body.String()) != unavailable || len(seen) != 0 {
			t.Errorf("%s: %d %s, Agent asked: %d", name, response.Code, response.Body.String(), len(seen))
		}
	}
	// An older Agent, and one that answers something else.
	for _, answer := range []struct {
		status int
		body   string
	}{{404, `{}`}, {200, `{"available":true,"extra":1}`}, {200, `nonsense`}} {
		handler, _ := visitHandler(t, answer.status, answer.body)
		if response := visitCall(handler, "GET", page, "", nil); response.Code != 200 ||
			strings.TrimSpace(response.Body.String()) != unavailable {
			t.Errorf("%v: %d %s", answer, response.Code, response.Body.String())
		}
	}
}

func TestVisitReportIsBoundedAndSameOrigin(t *testing.T) {
	handler, seen := visitHandler(t, 200, `{"available":false}`)
	const target, body = "https://shop.test/.sokol/visit", `{"path":"/login","captcha":false,"report":{"v":1}}`
	response := visitCall(handler, "POST", target, body, nil)
	if response.Code != 202 || strings.TrimSpace(response.Body.String()) != `{"received":true}` {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	if input := <-seen; input.Path != "/login" || string(input.Report) != `{"v":1}` || input.Pass != "the-pass" {
		t.Fatalf("%+v", input)
	}
	for name, attempt := range map[string]struct {
		body   string
		status int
		change func(*http.Request)
	}{
		"no pass":       {body, 202, func(r *http.Request) { r.Header.Del("Cookie") }},
		"other origin":  {body, 403, func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") }},
		"no origin":     {body, 403, func(r *http.Request) { r.Header.Del("Origin") }},
		"too large":     {`{"path":"/","report":{"v":"` + strings.Repeat("a", 3000) + `"}}`, 400, nil},
		"unknown field": {`{"path":"/","report":{"v":1},"id":"x"}`, 400, nil},
		"trailing data": {body + body, 400, nil},
		"no report":     {`{"path":"/"}`, 400, nil},
	} {
		response := visitCall(handler, "POST", target, attempt.body, attempt.change)
		if response.Code != attempt.status || len(seen) != 0 {
			t.Errorf("%s: %d, Agent asked: %d", name, response.Code, len(seen))
		}
	}
}
