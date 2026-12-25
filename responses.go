package sokol_traefik_plugin

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Inline the Dive artwork for installations without a mounted pages directory.
const fallbackLogo = `<svg width="156" height="44" viewBox="200 330 1126 318" role="img" aria-label="Sokol">
<defs><linearGradient id="sokol-dive-wing" gradientUnits="userSpaceOnUse" x1="202" y1="331" x2="619" y2="641"><stop offset="0" stop-color="#8066fb"/><stop offset="0.54" stop-color="#607dfd"/><stop offset="1" stop-color="#409cff"/></linearGradient></defs>
  <g id="dive">
    <path fill="#16abfd" d="M263 541.5Q329.5 548.2 384.5 548.5L349.5 507.5C428 555 509 595 563.5 606.8L579 609L593 621.8C555 611 543 630 500 628.5C470 627.5 447 616 425 599C391 573 343 576 263 541.5Z"/>
    <path fill="url(#sokol-dive-wing)" d="M202 331C269 402.8 370.4 463.4 484 491C542.4 506.1 562.1 530.7 579 565C589 583 617.2 588.6 624 610C627 620 623 623 625 631Q626.3 639 617.5 646.5C616 633.6 605.6 627.1 593 621.5C549.7 601.7 512.7 572.8 421 529C321.7 483.6 250 414.3 202 331Z"/>
  </g>
  <g id="wordmark" fill="#ffffff" fill-rule="evenodd">
    <path d="M839 436.5L823.5 467C806 455.9 790 450.5 773 450.5C756 450.5 746 456.7 746 467.5C746 479 757 482 780 488C814 497 841.5 504 841.5 541C841.5 576 814 595.7 773 595.7C743 595.7 716 586.6 698 571L715 540.5C732 553 752 562 773 562C792 562 802.5 556 802.5 544C802.5 532 792 529 767 522C733 513 707 505 707 470C707 437 733.5 417 774 417C797.5 417 822 424 839 436.5Z"/>
    <path d="M923.5 459C964.5 459 994 487.5 994 527C994 567 964.5 595.5 923.5 595.5C882 595.5 853 567 853 527C853 487.5 882 459 923.5 459ZM923.5 491.5C903 491.5 889 506 889 527C889 548 903 562.5 923.5 562.5C944 562.5 958 548 958 527C958 506 944 491.5 923.5 491.5Z"/>
    <path d="M1010 409H1047V512L1094 462H1138.5L1080.5 524L1141 593H1095L1047 537V593H1010Z"/>
    <path transform="translate(278.5 0)" d="M923.5 459C964.5 459 994 487.5 994 527C994 567 964.5 595.5 923.5 595.5C882 595.5 853 567 853 527C853 487.5 882 459 923.5 459ZM923.5 491.5C903 491.5 889 506 889 527C889 548 903 562.5 923.5 562.5C944 562.5 958 548 958 527C958 506 944 491.5 923.5 491.5Z"/>
    <path d="M1288.5 419.5L1324 414V593H1288.5Z"/>
  </g>
</svg>`
const fallbackIcon = `<link rel="icon" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAEzUlEQVRYw72XS2wbVRSGv3PHY884seM4D6t20qSPJNCQij4o6UNQJNQKBBUSG0CsWbCBFawquilLxLZdIiHBrhIFsalKgaoPoA/1IUB90FfSJE4dp3aceGbuZeFJIG1T0uLmSKPRaEZzPv33nHvPL25qFWFEgFeB94DNQDMg1CcMUACOA/uBbwEfwLKdNEAj8AnwKTAAuHVMTvgvF+gBXgESwAmgatlOOhIm/xhw6ph0oXCArYACjli2k34d2LtEyf+tyABw3rKd9Gfhw1KHAyQVMCiisCMuBrPUEJsV0GyMprWpl3RiBcYESwnQrAAxGCZK11nTvYtlreuWEkIs20nvEQTPLxNony3PfsiMV6IweRWDQerajfeHZTvpPQAiisnyEMqKsm39RyjLJl/4nSCYRkQ9eYAaBOQLfxKLJdi49n3SzT1MTF6jPDUavq+/GvMAQDBoRvJniUWT9PW+SWfniygrQnHyGp5XCiHqB3IPAAhCEHgMj53CtuPkslvIdWwls2wjga5SLg3he5Xal3VQ5D6AWamDoMrwyC8g0No2QLKpi47l22lbth5EqFTyeF4Z0P9LlQcC/APhcXvkVyqVPC2t/UTdFI1NneS6X2JZ5zachjZ8r0K1Oon2q2DCrnkEZRYEmIUwJmBs7DxjY+doTHYST2QRK4LT2E6mY5CO1Ttpy23CSWRAhCCYIfCnMTpYlDLiplYtav81JsCNt9PX/w6r+9/CTWQIMBgBowQtMONNUrp7k/HhM9y+cpjxGyfxZu4+tI0fqsB8NRS+aPJWkZGrPyCBJt7UgRV10GLQYlB2jFiinVR2gEzvDpqya6lMDjFdHFpwWR4OoDXooDbQGAOBh2rvwhvcydCl7xm9+B3GaNxkFisWxwhoAQ1IxCbe1k165TbKhWuUxy8/sGsWABBUaydW3ybU8n5UayeSakclWzDVKaxsL9E3PqBsa4ZOf1UDweCmOrBiLloELbXlicQTJHMD3PnrONVy/j6IhWsgEkVluoj0DWI9NYjK9iCNKRALMEg8CUqhx4fxjh8gOHGQlCToWvc27b0vo9wGNAatwFjCzd++5vdvdocHnfyXAoAOMMU8wZUz+GcPEZz/EX39ImaqiNgxxGlAog4STxDpeQ5r7XYqls/I2QNMXP4Z22ki1pyFiIUWcFq7mCmNUbr9Bxg9VxOL7gKMrtWEspB4EpVdTWT9DuzndyHNmdrcK2CKY3gXfkIuHKPNydKx5jXc9pWYiEW1Wmbo5JfcOLIPf2oCRBbfBYiAUrW7N4MZv0Vw8SjBldOodA7VkgOlEKcBa/nTqGdeYKolTaEyjI7GiMaT2NEoiRUbENuleOkoGPMIAPfCSA3GjN/CP3cEXRhGYg215QmnCIm6+MZn4tYpJq6exC+MEm1oIdqUIX/2IHpmighz4j1mKAtTKuAd+gL/2AGkJYc0pgGDKRUwhduYyl0qOqBg2SS7N5DZ8u7cwoqbWjUOpB8bYF6dhPvF3HAbngvzWs8QTeXwJkcx2r+jQrtUn5itE2WFl3rADihUC7cw2gc4pkKvVqwbxGJBazn3W7aTvhx6ta119oMPCwN8PgugQ6OoQof0pC1aMUy+F5iedcdV4AhwHkgCrSFIve35YWA3sA+YBvgbSCjGi7ZmGKAAAAAASUVORK5CYII=">`

const fallbackPage = `<!doctype html>
<html lang="{{SOKOL_LANG}}" data-sokol-system-page="edge-response"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="robots" content="noindex,nofollow,noarchive">
<title>{{SOKOL_RESPONSE_TITLE}} | Sokol</title>
` + fallbackIcon + `
<style>body{margin:0;background:#091023;color:#eef6f7;font:1rem/1.6 system-ui,sans-serif}main{max-width:42rem;margin:8vh auto;padding:1.5rem;overflow-wrap:anywhere}a{color:#7dd3fc}</style>
</head><body><main>` + fallbackLogo + `<h1>{{SOKOL_RESPONSE_TITLE}}</h1>
<p>{{SOKOL_RESPONSE_MESSAGE}}</p><ol><li>{{SOKOL_RESPONSE_STEP_1}}</li><li>{{SOKOL_RESPONSE_STEP_2}}</li></ol><p>{{SOKOL_RETRY_GUIDANCE}}</p>
<p><a href="{{SOKOL_HELP_URL}}" rel="noreferrer">{{SOKOL_TEXT_HELP}}</a></p>
<p>{{SOKOL_TEXT_REQUEST_ID}}: {{SOKOL_REQUEST_ID}}</p>
<p>{{SOKOL_RESPONSE_FOOTNOTE}}</p></main></body></html>`

const fallbackChallengePage = `<!doctype html>
<html lang="{{SOKOL_LANG}}" data-sokol-system-page="challenge"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="robots" content="noindex,nofollow"><title>{{SOKOL_TEXT_CHALLENGE_TITLE}} | Sokol</title>
` + fallbackIcon + `
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#091023;color:#eef6f7;font-family:system-ui,sans-serif}main{width:min(36rem,calc(100% - 2rem));padding:2rem}button{padding:.7rem 1rem}a{color:#7dd3fc}#warning{color:#fde68a}</style></head>
<body><main id="challenge" data-url="{{SOKOL_CHALLENGE_URL}}" data-token="{{SOKOL_CHALLENGE_TOKEN}}" data-resource="{{SOKOL_CHALLENGE_RESOURCE_ID}}" data-site="{{SOKOL_CHALLENGE_SITE_ID}}" data-path="{{SOKOL_PATH}}" data-auto="{{SOKOL_CHALLENGE_AUTO_START}}" data-ready="{{SOKOL_TEXT_CHALLENGE_READY}}" data-running="{{SOKOL_TEXT_CHALLENGE_RUNNING}}" data-finishing="{{SOKOL_TEXT_CHALLENGE_FINISHING}}" data-failed="{{SOKOL_TEXT_CHALLENGE_FAILED}}">
` + fallbackLogo + `
<h1>{{SOKOL_TEXT_CHALLENGE_TITLE}}</h1><p>{{SOKOL_TEXT_CHALLENGE_LEAD}}</p>
<sokol-captcha id="widget" name="sokol" challenge-url="{{SOKOL_CHALLENGE_URL}}" gate-submit="false" auto="off"></sokol-captcha>
<p id="status" role="status"></p>
<p id="warning" hidden>{{SOKOL_TEXT_CHALLENGE_WARNING}}</p>
<noscript><p>{{SOKOL_TEXT_CHALLENGE_NOSCRIPT}}</p></noscript>
<p>{{SOKOL_RETRY_GUIDANCE}}</p><p><a href="{{SOKOL_HELP_URL}}" rel="noreferrer">{{SOKOL_TEXT_CHALLENGE_HELP}}</a></p>
<p>{{SOKOL_TEXT_REQUEST_ID}}: {{SOKOL_REQUEST_ID}}</p>
<p>{{SOKOL_TEXT_CHALLENGE_FOOTNOTE}}</p></main>
<script nonce="{{SOKOL_CSP_NONCE}}" data-sokol-site="{{SOKOL_CHALLENGE_SITE_ID}}" src="https://sokol-static.my-k.cloud/v1/sokol.iife.js" defer></script>
<script nonce="{{SOKOL_CSP_NONCE}}">(()=>{const r=document.getElementById('challenge'),w=document.getElementById('widget'),s=document.getElementById('status'),n=document.getElementById('warning');let q=false;const blocked=()=>{n.hidden=false};const fail=()=>{blocked();s.textContent=r.dataset.failed;q=false};const payload=x=>x&&x.payload||r.querySelector('input[name="sokol"]')?.value;const complete=async x=>{if(q)return;q=true;s.textContent=r.dataset.finishing;try{const p=payload(x);if(!p)throw Error('payload');const u=new URL(r.dataset.url,location.href),z=await fetch(u.pathname+'/verify',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','Accept':'application/json'},body:JSON.stringify({challenge_token:r.dataset.token,resource_id:r.dataset.resource,site_id:r.dataset.site,path:r.dataset.path,payload:p})}),j=await z.json();if(!z.ok||!j.verified)throw Error('rejected');const d=new URL(location.href);d.pathname=r.dataset.path;d.hash='';location.assign(d.href)}catch(e){fail()}};w.addEventListener('verified',e=>complete(e.detail));w.addEventListener('statechange',e=>{if(e.detail&&e.detail.state==='verified')complete(e.detail)});const run=async()=>{s.textContent=r.dataset.running;try{await complete(await w.verify({timeout:180000}))}catch(e){fail()}};const t=setTimeout(fail,8000);customElements.whenDefined('sokol-captcha').then(()=>{clearTimeout(t);if(r.dataset.auto==='true')run();else s.textContent=r.dataset.ready}).catch(fail);fetch('https://sokol.my-k.cloud/api/tools/identity',{mode:'cors',cache:'no-store',credentials:'include'}).catch(blocked)})()</script>
</body></html>`

type pageEntry struct {
	content   []byte
	nextCheck time.Time
}

type pageStore struct {
	mu             sync.Mutex
	config         ResponsesConfig
	root           string
	reloadInterval time.Duration
	cache          map[string]pageEntry
}

func newPageStore(config ResponsesConfig, root string, reloadInterval time.Duration) *pageStore {
	return &pageStore{
		config: config, root: root, reloadInterval: reloadInterval,
		cache: make(map[string]pageEntry),
	}
}

func (p *pageStore) write(writer http.ResponseWriter, request *http.Request, response evaluationResponse) {
	setEnforcementHeaders(writer.Header())
	status := enforcementStatus(response)
	if response.RetryAfterSeconds > 0 &&
		(status == http.StatusTooManyRequests || status == http.StatusForbidden) {
		writer.Header().Set("Retry-After", strconv.Itoa(response.RetryAfterSeconds))
	}
	if prefersJSON(request.Header.Get("Accept"), p.config.DefaultFormat) {
		setJSONCORSHeaders(writer.Header(), request.Header.Get("Origin"))
		writer.Header().Set("Content-Type", "application/json; charset=utf-8")
		writer.WriteHeader(status)
		_ = json.NewEncoder(writer).Encode(map[string]interface{}{
			"decision":      response.Decision,
			"status":        status,
			"request_id":    response.RequestID,
			"public_reason": response.PublicReason,
		})
		return
	}
	// Runtime text follows the page actually served: an untranslated base
	// or custom page gets English runtime text, not a mixed-language page.
	content, language := p.page(response.Decision, visitorLanguage(request.Header.Get("Accept-Language")), time.Now())
	text := textFor(language)
	nonce := randomNonce()
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Content-Language", language)
	writer.Header().Add("Vary", "Accept-Language")
	writer.Header().Set("Content-Security-Policy",
		"default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "+
			// The widget runs the instrumentation program in a same-origin
			// frame served under the challenge prefix.
			"frame-src 'self'; "+
			"img-src 'self' data: https://sokol-static.my-k.cloud; "+
			"style-src 'unsafe-inline' https://sokol-static.my-k.cloud; "+
			"font-src https://sokol-static.my-k.cloud; "+
			"script-src 'nonce-"+nonce+"' 'wasm-unsafe-eval' https://sokol-static.my-k.cloud; "+
			"worker-src blob:; connect-src 'self' https://sokol-static.my-k.cloud https://sokol.my-k.cloud")
	challengeCreateURL := response.ChallengeURL + "?token=" +
		url.QueryEscape(response.ChallengeToken) + "&resource=" +
		url.QueryEscape(response.ResourceID) + "&site=" +
		url.QueryEscape(response.SiteID) + "&path=" +
		url.QueryEscape(request.URL.Path)
	template := string(content)
	pageCopy := responsePageCopy(response, text)
	retryGuidance := ""
	if response.RetryAfterSeconds > 0 {
		retryGuidance = text.retryGuidance(response.RetryAfterSeconds)
	}
	replacements := map[string]string{
		"{{SOKOL_RESPONSE_STATUS}}":          strconv.Itoa(status),
		"{{SOKOL_HELP_URL}}":                 html.EscapeString(responseHelpURL(response)),
		"{{SOKOL_RESPONSE_TITLE}}":           html.EscapeString(pageCopy.Title),
		"{{SOKOL_RESPONSE_MESSAGE}}":         html.EscapeString(pageCopy.Message),
		"{{SOKOL_RESPONSE_STEP_1}}":          html.EscapeString(pageCopy.Step1),
		"{{SOKOL_RESPONSE_STEP_2}}":          html.EscapeString(pageCopy.Step2),
		"{{SOKOL_RESPONSE_FOOTNOTE}}":        html.EscapeString(pageCopy.Footnote),
		"{{SOKOL_LANG}}":                     language,
		"{{SOKOL_TEXT_HELP}}":                html.EscapeString(text.Help),
		"{{SOKOL_TEXT_REQUEST_ID}}":          html.EscapeString(text.RequestID),
		"{{SOKOL_TEXT_CHALLENGE_TITLE}}":     html.EscapeString(text.ChallengeTitle),
		"{{SOKOL_TEXT_CHALLENGE_LEAD}}":      html.EscapeString(text.ChallengeLead),
		"{{SOKOL_TEXT_CHALLENGE_HELP}}":      html.EscapeString(text.ChallengeHelp),
		"{{SOKOL_TEXT_CHALLENGE_FOOTNOTE}}":  html.EscapeString(text.ChallengeFootnote),
		"{{SOKOL_TEXT_CHALLENGE_READY}}":     html.EscapeString(text.ChallengeReady),
		"{{SOKOL_TEXT_CHALLENGE_RUNNING}}":   html.EscapeString(text.ChallengeRunning),
		"{{SOKOL_TEXT_CHALLENGE_FINISHING}}": html.EscapeString(text.ChallengeFinishing),
		"{{SOKOL_TEXT_CHALLENGE_FAILED}}":    html.EscapeString(text.ChallengeFailed),
		"{{SOKOL_TEXT_CHALLENGE_WARNING}}":   html.EscapeString(text.ChallengeWarning),
		"{{SOKOL_TEXT_CHALLENGE_NOSCRIPT}}":  html.EscapeString(text.ChallengeNoScript),
		"{{SOKOL_RETRY_GUIDANCE}}":           html.EscapeString(retryGuidance),
		"{{SOKOL_REQUEST_ID}}":               html.EscapeString(response.RequestID),
		"{{SOKOL_HOST}}":                     html.EscapeString(request.Host),
		"{{SOKOL_PATH}}":                     html.EscapeString(request.URL.EscapedPath()),
		"{{SOKOL_TIMESTAMP}}":                html.EscapeString(time.Now().UTC().Format(time.RFC3339)),
		"{{SOKOL_CHALLENGE_URL}}":            html.EscapeString(challengeCreateURL),
		"{{SOKOL_CHALLENGE_TOKEN}}":          html.EscapeString(response.ChallengeToken),
		"{{SOKOL_CHALLENGE_RESOURCE_ID}}":    html.EscapeString(response.ResourceID),
		"{{SOKOL_CHALLENGE_SITE_ID}}":        html.EscapeString(response.SiteID),
		"{{SOKOL_CHALLENGE_AUTO_START}}":     strconv.FormatBool(response.ChallengeAutoStart),
		"{{SOKOL_CSP_NONCE}}":                html.EscapeString(nonce),
		"{{SOKOL_EVIDENCE_TOKEN}}":           html.EscapeString(response.EvidenceToken),
		"{{SOKOL_EVIDENCE_URL}}":             html.EscapeString(evidenceReportURL(response)),
		"{{SOKOL_EVIDENCE_KIND}}":            html.EscapeString(evidenceKind(response)),
	}
	for placeholder, value := range replacements {
		template = strings.ReplaceAll(template, placeholder, value)
	}
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, template)
}

// Help destinations contain only a fixed category, never request URLs, IDs,
// client addresses, challenge tokens, or arbitrary agent-provided reasons.
func responseHelpURL(response evaluationResponse) string {
	topic, category := "block", "policy"
	switch response.Decision {
	case "challenge":
		topic = "challenge"
	case "rate_limit":
		topic, category = "rate-limit", "rate-limit"
	case "error":
		topic, category = "unavailable", "unavailable"
	}
	switch response.PublicReason {
	case "rate_limit_block", "rate_limit_exceeded", "rate_limited", "behavioral_rate_limit":
		topic, category = "rate-limit", "rate-limit"
	case "rate_limit_challenge":
		category = "rate-limit"
	case "waf_blocked":
		category = "firewall"
	case "bad_actor_drop", "bad_actor_challenge", "bad_actor_challenge_unavailable":
		category = "reputation"
	case "behavioral_block", "behavioral_challenge":
		category = "behavior"
	case "invalid_request", "request_body_too_large":
		topic, category = "block", "request"
	}
	return "https://sokol.my-k.cloud/help/" + topic + "?type=" + category
}

// responsePageCopy is the runtime copy for the unavailable page (which also
// answers rejected requests) and the built-in fallback pages.
func responsePageCopy(response evaluationResponse, text visitorText) responseText {
	switch response.PublicReason {
	case "invalid_request":
		return text.InvalidRequest
	case "request_body_too_large":
		return text.TooLarge
	}
	switch response.Decision {
	case "block":
		return text.Block
	case "rate_limit":
		return text.RateLimit
	default:
		return text.Unavailable
	}
}

func setJSONCORSHeaders(header http.Header, origin string) {
	origin = strings.TrimSpace(origin)
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || parsed.User != nil ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return
	}
	header.Set("Access-Control-Allow-Origin", origin)
	header.Set("Access-Control-Allow-Credentials", "true")
	header.Set("Access-Control-Expose-Headers", "Retry-After")
	header.Add("Vary", "Origin")
}

// page returns the configured page for decision in language (block.sl.html),
// falling back to the configured page itself (block.html), then to the
// built-in page. Custom page sets without translations keep working. The
// second result is the language of the returned page: English for the
// configured page, the requested language for a translation or built-in page.
func (p *pageStore) page(decision, language string, now time.Time) ([]byte, string) {
	name := p.config.UnavailableFile
	switch decision {
	case "block":
		name = p.config.BlockFile
	case "challenge":
		name = p.config.ChallengeFile
	case "rate_limit":
		name = p.config.RateLimitFile
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if localized := localizedPageName(name, language); localized != name {
		if content := p.cached(localized, now); content != nil {
			return content, language
		}
	}
	if content := p.cached(name, now); content != nil {
		return content, defaultVisitorLanguage
	}
	if decision == "challenge" {
		return []byte(fallbackChallengePage), language
	}
	return []byte(fallbackPage), language
}

// cached returns a copy of the named page, or nil when it cannot be loaded.
// Misses are cached too, so absent translations cost no filesystem checks
// per request. The caller holds p.mu.
func (p *pageStore) cached(name string, now time.Time) []byte {
	entry, ok := p.cache[name]
	if !ok || !now.Before(entry.nextCheck) {
		content, err := p.load(name)
		if err != nil {
			content = nil
		}
		entry = pageEntry{content: content, nextCheck: now.Add(p.reloadInterval)}
		p.cache[name] = entry
	}
	if entry.content == nil {
		return nil
	}
	return append([]byte(nil), entry.content...)
}

func (p *pageStore) load(name string) ([]byte, error) {
	if err := validateRelativePagePath(p.root, name); err != nil {
		return nil, err
	}
	candidate := filepath.Clean(filepath.Join(p.root, name))
	resolvedRoot, err := filepath.EvalSymlinks(p.root)
	if err != nil {
		return nil, err
	}
	resolvedCandidate, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, err
	}
	resolvedRoot = filepath.Clean(resolvedRoot)
	resolvedCandidate = filepath.Clean(resolvedCandidate)
	if !pathWithin(resolvedRoot, resolvedCandidate) {
		return nil, errors.New("page resolves outside root")
	}
	if !p.config.AllowSymlinks && (resolvedRoot != filepath.Clean(p.root) || resolvedCandidate != candidate) {
		return nil, errors.New("page symlinks are disabled")
	}
	file, err := os.Open(resolvedCandidate)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > p.config.MaximumFileBytes {
		return nil, errors.New("page must be a bounded regular file")
	}
	limited := &io.LimitedReader{R: file, N: p.config.MaximumFileBytes + 1}
	content, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if limited.N <= 0 {
		return nil, errors.New("page exceeds maximum size")
	}
	if !utf8.Valid(content) {
		return nil, errors.New("page must use valid UTF-8")
	}
	return content, nil
}

func pathWithin(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func setEnforcementHeaders(header http.Header) {
	header.Set("Cache-Control", "no-store, private")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
}

func enforcementStatus(response evaluationResponse) int {
	switch response.Decision {
	case "block", "challenge":
		return http.StatusForbidden
	case "rate_limit":
		return http.StatusTooManyRequests
	case "error":
		if response.Status >= 400 && response.Status <= 599 {
			return response.Status
		}
		return http.StatusServiceUnavailable
	default:
		return http.StatusForbidden
	}
}

func prefersJSON(accept, defaultFormat string) bool {
	accept = strings.TrimSpace(strings.ToLower(accept))
	if accept == "" {
		return defaultFormat == "json"
	}
	jsonQuality, jsonOrder := mediaQuality(accept, "application/json")
	htmlQuality, htmlOrder := mediaQuality(accept, "text/html")
	if jsonQuality > htmlQuality {
		return true
	}
	if htmlQuality > jsonQuality {
		return false
	}
	if jsonQuality > 0 && htmlQuality > 0 && jsonOrder != htmlOrder {
		return jsonOrder < htmlOrder
	}
	return defaultFormat == "json"
}

func mediaQuality(accept, target string) (float64, int) {
	bestQuality := float64(-1)
	bestOrder := int(^uint(0) >> 1)
	targetParts := strings.Split(target, "/")
	for order, item := range strings.Split(accept, ",") {
		parts := strings.Split(item, ";")
		mediaType := strings.TrimSpace(parts[0])
		mediaParts := strings.Split(mediaType, "/")
		if len(mediaParts) != 2 ||
			mediaType != "*/*" &&
				mediaType != target &&
				!(mediaParts[0] == targetParts[0] && mediaParts[1] == "*") {
			continue
		}
		quality := 1.0
		for _, parameter := range parts[1:] {
			name, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if ok && strings.TrimSpace(name) == "q" {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					quality = 0
				} else {
					quality = parsed
				}
			}
		}
		if quality > bestQuality {
			bestQuality = quality
			bestOrder = order
		}
	}
	if bestQuality < 0 {
		return 0, bestOrder
	}
	return bestQuality, bestOrder
}

func randomNonce() string {
	value := make([]byte, 18)
	if _, err := rand.Read(value); err != nil {
		return base64.RawURLEncoding.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return base64.RawURLEncoding.EncodeToString(value)
}
