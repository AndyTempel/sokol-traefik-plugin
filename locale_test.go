package sokol_traefik_plugin

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVisitorLanguage(t *testing.T) {
	for header, want := range map[string]string{
		"":                               "en",
		"sl-SI,sl;q=0.9,en;q=0.8":        "sl",
		"en-US,en;q=0.9,sl;q=0.8":        "en",
		"fr-FR,de;q=0.7,it;q=0.9":        "it",
		"sr-Latn-RS":                     "hr",
		"bs,en;q=0.5":                    "hr",
		"DE-at":                          "de",
		"sl;q=0,de;q=0.1":                "de",
		"fr,ja":                          "en",
		"it;q=abc,de;q=0.5":              "de",
		"de;q=0.8,hr;q=0.8":              "de",
		"*;q=0.5, hr ; q=0.6":            "hr",
		strings.Repeat("xx,", 40) + "sl": "en",
	} {
		if got := visitorLanguage(header); got != want {
			t.Errorf("visitorLanguage(%q) = %q, want %q", header, got, want)
		}
	}
}

func TestLocalizedPageName(t *testing.T) {
	for _, tc := range []struct{ name, language, want string }{
		{"block.html", "en", "block.html"},
		{"block.html", "sl", "block.sl.html"},
		{"custom/rate-limit.html", "de", "custom/rate-limit.de.html"},
		{"v1.2/page", "it", "v1.2/page.it"},
	} {
		if got := localizedPageName(tc.name, tc.language); got != tc.want {
			t.Errorf("localizedPageName(%q, %q) = %q, want %q", tc.name, tc.language, got, tc.want)
		}
	}
}

func TestShippedPagesFollowAcceptLanguage(t *testing.T) {
	store := newPageStore(CreateConfig().Responses, "pages", time.Second)
	for _, tc := range []struct{ decision, header, lang, text string }{
		{"block", "sl-SI,sl;q=0.9", "sl", "Tokrat pa ne."},
		{"rate_limit", "de-DE", "de", "Immer mit der Ruhe."},
		{"challenge", "hr", "hr", "Čovjek, valjda."},
		{"error", "it-IT", "it", "La guardia è in pausa."},
		{"block", "fr-FR", "en", "Not on the list."},
	} {
		req := httptest.NewRequest("GET", "https://example.test/", nil)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Accept-Language", tc.header)
		writer := httptest.NewRecorder()
		store.write(writer, req, evaluationResponse{Decision: tc.decision, RequestID: "r-1", RetryAfterSeconds: 30})
		body := writer.Body.String()
		if !strings.Contains(body, `lang="`+tc.lang+`"`) || !strings.Contains(body, tc.text) || strings.Contains(body, "{{SOKOL_") {
			t.Fatalf("%s/%s: wrong page: %s", tc.decision, tc.header, body)
		}
		if writer.Header().Get("Content-Language") != tc.lang || writer.Header().Get("Vary") != "Accept-Language" {
			t.Fatalf("%s/%s: headers %v", tc.decision, tc.header, writer.Header())
		}
		if tc.decision == "rate_limit" && !strings.Contains(body, "Warten Sie mindestens 30 Sekunden") {
			t.Fatalf("retry guidance not localized: %s", body)
		}
	}
}

func TestUntranslatedCustomPagesAndFallbacksStillWork(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "block.html"), []byte("custom {{SOKOL_REQUEST_ID}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := CreateConfig().Responses
	store := newPageStore(config, root, time.Second)
	for decision, want := range map[string]string{
		"block":     "custom r-1",
		"challenge": "Potrebno preverjanje",
		"error":     "Varnostnik je na odmoru.",
	} {
		req := httptest.NewRequest("GET", "https://example.test/", nil)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Accept-Language", "sl")
		writer := httptest.NewRecorder()
		store.write(writer, req, evaluationResponse{Decision: decision, RequestID: "r-1"})
		body := writer.Body.String()
		if !strings.Contains(body, want) || strings.Contains(body, "{{SOKOL_") {
			t.Fatalf("%s: %s", decision, body)
		}
	}
	// A translation added later is picked up after the reload interval.
	if err := os.WriteFile(filepath.Join(root, "block.sl.html"), []byte("prevod"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, language := store.page("block", "sl", time.Now().Add(2*time.Second)); string(got) != "prevod" || language != "sl" {
		t.Fatalf("translation not loaded: %q %s", got, language)
	}
}

func pageText(content []byte, _ string) string { return string(content) }

// An untranslated page keeps English runtime text, so it is never half
// translated, and says so in Content-Language.
func TestUntranslatedPageGetsEnglishRuntimeText(t *testing.T) {
	root := t.TempDir()
	page := []byte(`<html lang="en"><h1>{{SOKOL_RESPONSE_TITLE}}</h1><p>{{SOKOL_RESPONSE_STEP_1}}</p><p>{{SOKOL_RETRY_GUIDANCE}}</p></html>`)
	if err := os.WriteFile(filepath.Join(root, "unavailable.html"), page, 0o600); err != nil {
		t.Fatal(err)
	}
	store := newPageStore(CreateConfig().Responses, root, time.Second)
	req := httptest.NewRequest("GET", "https://example.test/", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "sl")
	writer := httptest.NewRecorder()
	store.write(writer, req, evaluationResponse{Decision: "error", RequestID: "r-1", RetryAfterSeconds: 5})
	body := writer.Body.String()
	if !strings.Contains(body, "Guard stepped away.") || !strings.Contains(body, "Wait at least 5 seconds") ||
		strings.Contains(body, "Varnostnik") || writer.Header().Get("Content-Language") != "en" {
		t.Fatalf("mixed-language page: %s %v", body, writer.Header())
	}
}
