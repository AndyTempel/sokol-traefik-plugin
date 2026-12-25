package sokol_traefik_plugin

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestSecureDefaultsAndLocalAgentEndpointValidation(t *testing.T) {
	config := CreateConfig()
	if config.RequestBody.Enabled || config.FailureMode.ExplicitLocalDeny != "deny" ||
		config.Responses.AllowSymlinks || config.Agent.RequestTimeout != "500ms" ||
		config.Challenge.RequestTimeout != "2s" {
		t.Fatalf("unexpected defaults: %#v", config)
	}
	for _, endpoint := range []string{
		"https://sokol.example",
		"http://agent.example.internal:8080",
		"http://8.8.8.8:8080",
		"http://user:password@localhost:8080",
		"http://localhost:8080/path",
	} {
		if err := validateAgentEndpoint(endpoint); err == nil {
			t.Fatalf("accepted non-local or malformed endpoint %q", endpoint)
		}
	}
	for _, endpoint := range []string{
		"http://sokol-edge-agent:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"unix:///run/sokol-edge/agent.sock",
	} {
		if err := validateAgentEndpoint(endpoint); err != nil {
			t.Fatalf("rejected local endpoint %q: %v", endpoint, err)
		}
	}
}

func TestDialGuardRejectsResolvedPublicAddress(t *testing.T) {
	if _, err := dialLocalAgent(
		context.Background(), &net.Dialer{}, "tcp", "8.8.8.8:80",
	); err == nil {
		t.Fatal("public resolved Agent address was accepted")
	}
}

func TestTokenFileRejectsWorldReadableAndShortValues(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "token")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 40)), 0o604); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenFile(path); err == nil {
		t.Fatal("world-readable token was accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenFile(path); err == nil {
		t.Fatal("short token was accepted")
	}
}

func TestCookieHeaderCannotBeSelectedAsAHeader(t *testing.T) {
	for _, name := range []string{"Cookie", "set-cookie"} {
		config := CreateConfig()
		config.Request.Headers = append(config.Request.Headers, name)
		if _, err := validateConfig(config); err == nil {
			t.Fatalf("%s header selection was accepted", name)
		}
	}
	config := CreateConfig()
	config.Request.HeaderMode = "allowlist"
	config.Request.Headers = append(config.Request.Headers, "Authorization", "Referer")
	if _, err := validateConfig(config); err != nil {
		t.Fatalf("allowlisting Authorization and Referer was rejected: %v", err)
	}
}

func TestRequestForwardingModesAreValidated(t *testing.T) {
	config := CreateConfig()
	if config.Request.HeaderMode != "all" || config.Request.CookieMode != "all" {
		t.Fatalf("default forwarding modes = %q/%q", config.Request.HeaderMode, config.Request.CookieMode)
	}
	if config.RequestBody.Enabled {
		t.Fatal("request body capture must remain opt-in")
	}
	for _, change := range []func(*Config){
		func(config *Config) { config.Request.HeaderMode = "" },
		func(config *Config) { config.Request.HeaderMode = "everything" },
		func(config *Config) { config.Request.CookieMode = "ALL" },
	} {
		config := CreateConfig()
		change(config)
		if _, err := validateConfig(config); err == nil {
			t.Fatalf("invalid forwarding mode accepted: %#v", config.Request)
		}
	}
}

func TestLegacyProviderModesDoNotRequireManualCIDRs(t *testing.T) {
	for _, strategy := range []string{"cloudflare", "bunny"} {
		config := CreateConfig()
		config.ClientIP.Strategy = strategy
		config.ClientIP.CloudflareCIDRs = []string{"ignored-invalid-value"}
		config.ClientIP.BunnyCIDRs = []string{"also-ignored"}
		if _, err := validateConfig(config); err != nil {
			t.Fatalf("%s mode rejected without obsolete provider CIDRs: %v", strategy, err)
		}
	}
}

func TestConfigurationCollectionsAndBodyAreBounded(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Config)
	}{
		{
			name: "trusted proxies",
			change: func(config *Config) {
				config.TrustedProxies = make([]string, 129)
				for index := range config.TrustedProxies {
					config.TrustedProxies[index] = "127.0.0.1/32"
				}
			},
		},
		{
			name: "request headers",
			change: func(config *Config) {
				config.Request.Headers = make([]string, 65)
				for index := range config.Request.Headers {
					config.Request.Headers[index] = "X-Sokol-Test"
				}
			},
		},
		{
			name: "request cookies",
			change: func(config *Config) {
				config.Request.Cookies = make([]string, 65)
				for index := range config.Request.Cookies {
					config.Request.Cookies[index] = "sokol_test"
				}
			},
		},
		{
			name: "body content types",
			change: func(config *Config) {
				config.RequestBody.ContentTypes = make([]string, 33)
				for index := range config.RequestBody.ContentTypes {
					config.RequestBody.ContentTypes[index] = "application/json"
				}
			},
		},
		{
			name: "body bypass paths",
			change: func(config *Config) {
				config.RequestBody.BypassPathPrefix = make([]string, 33)
				for index := range config.RequestBody.BypassPathPrefix {
					config.RequestBody.BypassPathPrefix[index] = "/upload"
				}
			},
		},
		{
			name: "body size",
			change: func(config *Config) {
				config.RequestBody.MaximumBytes = maximumBodyBytes + 1
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := CreateConfig()
			test.change(config)
			if _, err := validateConfig(config); err == nil {
				t.Fatal("unbounded configuration was accepted")
			}
		})
	}
}

func TestChallengeTimeoutIsBoundedAndCoversConnectionTimeout(t *testing.T) {
	for _, value := range []string{"0s", "6s", "invalid"} {
		config := CreateConfig()
		config.Challenge.RequestTimeout = value
		if _, err := validateConfig(config); err == nil {
			t.Fatalf("accepted invalid challenge timeout %q", value)
		}
	}
	config := CreateConfig()
	config.Agent.ConnectTimeout = "1s"
	config.Challenge.RequestTimeout = "500ms"
	if _, err := validateConfig(config); err == nil {
		t.Fatal("challenge timeout shorter than connection timeout was accepted")
	}
}

func TestShippedSokolPagesAreBoundedAndUseOnlyStaticCDNAssets(t *testing.T) {
	const fontStylesheet = "https://sokol-static.my-k.cloud/v1/sokol-fonts.css"
	const noticeScript = "https://sokol-static.my-k.cloud/v1/error-notices.iife.js"
	const evidenceScript = "https://sokol-static.my-k.cloud/v1/evidence.iife.js"
	for _, name := range []string{
		"block.html",
		"challenge.html",
		"rate-limit.html",
		"unavailable.html",
	} {
		content, err := os.ReadFile(filepath.Join("pages", name))
		if err != nil {
			t.Fatalf("read shipped page %s: %v", name, err)
		}
		if len(content) == 0 || len(content) > 512<<10 {
			t.Fatalf("shipped page %s has invalid size %d", name, len(content))
		}
		for _, expected := range [][]byte{
			[]byte("Sokol"),
			[]byte("{{SOKOL_REQUEST_ID}}"),
			[]byte("data-sokol-system-page"),
			[]byte(fontStylesheet),
			[]byte("font-family:Rubik Dirt"),
		} {
			if !bytes.Contains(content, expected) {
				t.Fatalf("shipped page %s is missing %q", name, expected)
			}
		}
		if bytes.Contains(content, []byte("http://")) {
			t.Fatalf("shipped page %s contains an insecure dependency", name)
		}
		withoutStaticAssets := bytes.ReplaceAll(content, []byte(fontStylesheet), nil)
		withoutStaticAssets = bytes.ReplaceAll(withoutStaticAssets, []byte(noticeScript), nil)
		withoutStaticAssets = bytes.ReplaceAll(withoutStaticAssets, []byte(evidenceScript), nil)
		if name == "unavailable.html" && bytes.Contains(content, []byte("<script")) {
			t.Fatalf("unavailable page %s unexpectedly contains a script", name)
		}
		if name != "challenge.html" && bytes.Contains(withoutStaticAssets, []byte("https://")) {
			t.Fatalf("shipped page %s contains a non-static-CDN remote dependency", name)
		}
		for _, removed := range [][]byte{
			[]byte("{{SOKOL_HOST}}"),
			[]byte("{{SOKOL_TIMESTAMP}}"),
			[]byte(">Host<"),
			[]byte(">Path<"),
			[]byte(">Time<"),
		} {
			if bytes.Contains(content, removed) {
				t.Fatalf("shipped page %s exposes removed diagnostic metadata %q", name, removed)
			}
		}
	}
	challenge, err := os.ReadFile(filepath.Join("pages", "challenge.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(challenge, []byte("{{SOKOL_CHALLENGE_URL}}")) {
		t.Fatal("shipped challenge page is missing the challenge URL placeholder")
	}
	if !bytes.Contains(challenge, []byte("{{SOKOL_PATH}}")) {
		t.Fatal("shipped challenge page is missing its operational redirect placeholder")
	}
	for _, expected := range [][]byte{
		[]byte("https://sokol-static.my-k.cloud/v1/sokol.iife.js"),
		[]byte("https://sokol.my-k.cloud/api/tools/identity"),
		[]byte(`credentials:"include"`),
		[]byte("{{SOKOL_CHALLENGE_AUTO_START}}"),
		[]byte("disable"),
		[]byte("ad blocker"),
	} {
		if !bytes.Contains(bytes.ToLower(challenge), bytes.ToLower(expected)) {
			t.Fatalf("shipped challenge page is missing %q", expected)
		}
	}
	if !bytes.Contains(challenge, []byte(`data-sokol-site="{{SOKOL_CHALLENGE_SITE_ID}}"`)) ||
		!bytes.Contains(challenge, []byte(`<sokol-captcha id="captcha" name="sokol" challenge-url="{{SOKOL_CHALLENGE_URL}}" gate-submit="false" auto="off"`)) {
		t.Fatal("shipped challenge page does not use the Sokol CAPTCHA component")
	}
	for _, legacy := range [][]byte{[]byte("challengeurl="), []byte("challengejson=")} {
		if bytes.Contains(bytes.ToLower(challenge), legacy) {
			t.Fatalf("shipped challenge page uses legacy ALTCHA attribute %q", legacy)
		}
	}
	for _, unminified := range [][]byte{
		[]byte("const root ="),
		[]byte("dependencyTimer"),
		[]byte("showDependencyWarning"),
	} {
		if bytes.Contains(challenge, unminified) {
			t.Fatalf("shipped challenge controller was not identifier-mangled: found %q", unminified)
		}
	}
}

// After a pass the visitor must return to the full address: searches, login
// return links and password-reset tokens live in the query string.
func TestChallengePagesKeepTheQueryAfterAPass(t *testing.T) {
	pages := map[string][]byte{"fallback": []byte(fallbackChallengePage)}
	shipped, err := filepath.Glob(filepath.Join("pages", "challenge*.html"))
	if err != nil || len(shipped) != 5 {
		t.Fatalf("expected five shipped challenge pages, got %v (%v)", shipped, err)
	}
	for _, path := range shipped {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		pages[path] = content
	}
	for name, content := range pages {
		if !regexp.MustCompile(`location\.assign\(\w+\.href\)`).Match(content) {
			t.Fatalf("%s challenge page no longer returns the visitor after a pass", name)
		}
		if regexp.MustCompile(`\w+\.search=`).Match(content) {
			t.Fatalf("%s challenge page changes the query string after a pass", name)
		}
	}
}
