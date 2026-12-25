# Sokol Traefik plugin

Sokol's thin Traefik middleware sends bounded evaluation requests only to the
local native Sokol Edge Agent. It does not call the central Sokol backend,
synchronize policy, embed a WAF, or buffer downstream responses.

The runtime uses only the Go standard library and is tested with Traefik
`v3.7.9` and its embedded Yaegi `v0.16.1`.

## Versioned installation from Gitea

Every successful push to `main` creates the next stable Semantic Version tag
and a Gitea release. Releases begin at `v0.1.0` and increment the patch number
on every push. Each release contains a deterministic runtime-only archive and
its SHA-256 checksum.

Stock Traefik `v3.7.9` downloads remote plugins only through Traefik's public
plugin service, whose catalog accepts public GitHub repositories. It cannot be
pointed at an arbitrary Gitea server. For a self-hosted Gitea repository, use
the supported local-plugin loader with the versioned installer:

```bash
cd deploy/gitea
SOKOL_PLUGIN_VERSION=v0.1.0 docker compose up -d
```

The one-shot installer downloads the selected immutable release directly from
Gitea, verifies its checksum, and atomically installs it in the shared
`plugins-local` volume before Traefik starts. Set
`SOKOL_PLUGIN_RELEASE_BASE_URL` if the repository is exposed at a different
URL. See `deploy/gitea/compose.yml` and `deploy/gitea/traefik-static.yml`.

If native `experimental.plugins` catalog installation is wanted later, the
designated public mirror is
`github.com/AndyTempel/sokol-traefik-plugin`. Catalog publication requires a
deliberate module/import-path migration to that identity, a public repository
with the `traefik-plugin` topic, and mirrored SemVer tags. The Gitea installer
does not require that migration.

Changing `SOKOL_PLUGIN_VERSION` requires recreating the installer and restarting
Traefik because Traefik loads plugins only at startup:

```bash
docker compose run --rm plugin-install
docker compose restart traefik
```

The installer is idempotent for an already installed version. The Compose
example explicitly permits a different checksum-verified version to atomically
replace the previous one; the standalone installer fails closed unless
`SOKOL_PLUGIN_ALLOW_REPLACE=1` is set.

## Manual local installation

Place the checkout at:

```text
/plugins-local/src/git.ksoft.tech/ksoft/sokol-traefik-plugin
```

Enable it in Traefik's static configuration:

```yaml
experimental:
  abortOnPluginFailure: true
  localPlugins:
    sokol:
      moduleName: git.ksoft.tech/ksoft/sokol-traefik-plugin
```

The full dynamic configuration and security model are documented in the Sokol
backend repository under `docs/edge/traefik-plugin.md`.

## Request security

By default the plugin forwards every request header and cookie to the local
Agent so the WAF can inspect `Cookie`, `Referer`, `Authorization`,
`X-Forwarded-*`, and custom headers. Forwarding is bounded (128 headers and
128 cookies, 64 KiB of each, 4096 bytes per value, 128 bytes per name),
deterministic (configured names first, then sorted), and flagged with
`headers_truncated`/`cookies_truncated` instead of being rejected. The raw
`Cookie` header is sent only as parsed cookies.

```yaml
request:
  headerMode: all        # or allowlist
  headers: [Accept, Content-Type, User-Agent, Origin, Sec-Fetch-Dest,
            Sec-Fetch-Mode, Sec-Fetch-Site, Upgrade, Connection,
            Sec-WebSocket-Protocol, Sec-WebSocket-Version]
  cookieMode: all        # or allowlist
  cookies: [__Host-sokol_trust]
```

In `all` mode the listed names are the previously visible data whose WAF
matches keep enforcing; matches only on other headers or cookies follow the
WAF policy's `extended_data_mode` (`detect_only` by default) in the Agent.
`allowlist` forwards only the listed names, as before. Upgrade the Agent
before this plugin: older Agents reject the new fields and more than 64
headers. Request-body capture stays off by default because it buffers up to
`requestBody.maximumBytes` per request in memory and delays the upstream;
enable it per middleware deliberately.

Ordinary JSON, form, and XML requests remain body-inspectable when HTTP/1.1
uses chunked transfer encoding. Capture reads at most the configured maximum
plus one byte and restores the prefix plus unread remainder exactly.
WebSocket, SSE, streaming gRPC, WebDAV, and explicit upload bypasses are never
buffered.

The decision cache is deny-only. It accepts only Agent-authorized block or
rate-limit responses bound to the exact request, client, Resource, decision
scope, and policy revision. Allows and challenge tokens are never cached.

Evaluation requests carry `X-Sokol-Features: retry-after,robots`. Agents that
support `retry-after` may then return `retry_after_seconds` (1–86400, only on `rate_limit` and
`block` decisions), which the plugin sends as the `Retry-After` header on the
429 or 403 page and exposes to cross-origin JSON callers. Older Agents ignore
the header and never send the field. The header is set before the status is
written; downstream responses are still never buffered.

With `robots`, an Agent may answer `GET` or `HEAD /robots.txt` with the
decision `robots` (status 200). The plugin then reads the body from the
Agent's `GET /v1/robots?host=&scheme=` (same token and timeout), reads it
completely (it is small and bounded) and serves it
as `text/plain; charset=utf-8` with `Cache-Control: public, max-age=300`, up to
576 KiB. A `404` from the Agent, any error, or a `robots` decision for another
request sends the request to the origin unchanged. Robots decisions are never
cached and the origin's response is never buffered.

The immediate peer is checked automatically against Cloudflare's official IPv4
and IPv6 lists and Bunny's official edge and node lists. With the `forwarded`
strategy, a provider hop reached by right-to-left traversal through configured
trusted proxies is checked the same way. This supports Pangolin/Newt and other
sanitizing intermediaries without trusting provider headers from arbitrary
peers. A verified Cloudflare hop may supply `CF-Connecting-IP`; a verified
Bunny hop may supply `X-Real-IP`. CDN-backed and direct sites can therefore
share one plugin configuration.

When a verified provider hop arrives without its client header, or with a
header that names a provider node, the visitor address is unknown and the
request is reported with `client_ip_source` `cdn_unresolved`. The Agent then
skips per-address behavior scoring, because that node is shared by every
visitor routed through it; the WAF still inspects the request. The usual cause
is Traefik itself: an entry point whose `forwardedHeaders.trustedIPs` does not
cover the CDN strips the CDN's `X-Real-IP` and replaces it with the CDN node's
address. Either trust the provider ranges on that entry point, or have the CDN
send the visitor address in a custom header (for Bunny, an edge rule that sets
a request header to the user IP) and point `clientIP.bunnyHeader` or
`clientIP.cloudflareHeader` at it. Traefik does not rewrite custom headers.

The four fixed HTTPS sources refresh in the background every six hours. Failed
or malformed refreshes preserve the last-known-good source for at most 48
hours, after which it fails closed to ordinary direct/forwarded handling.
Redirects, environment proxies, non-public ranges, oversized responses, and
ambiguous provider overlap are rejected. No provider fetch occurs on a request
path. The old provider CIDR fields are accepted but ignored for configuration
compatibility.

## Default pages

The `pages/` directory contains self-contained Sokol-branded defaults for
block, challenge, rate-limit, and local-Agent-unavailable responses. Copy them
to the configured `responses.root`, which defaults to `/etc/traefik/sokol`.
Operators can replace any page with bounded custom HTML.

Updating the plugin does not update pages already copied to `responses.root`.
Copy them again after an update that changes `pages/`. The challenge page returns
visitors to the full address, including the query string, since the release that
added this note. Older copies, and custom pages derived from them, drop the
query: replace the file, or remove `search=''` from its redirect code.

### Languages

Each page ships in English (`block.html`) and in Slovenian, German, Croatian
and Italian (`block.sl.html`, `block.de.html`, `block.hr.html`,
`block.it.html`). The plugin picks the visitor's language from
`Accept-Language`, serves Croatian to Serbian, Bosnian and Montenegrin
browsers, and falls back to English. For a configured page such as
`responses.blockFile: custom.html` it first looks for `custom.<lang>.html`
next to it, then uses `custom.html` itself, so untranslated custom pages keep
working. Runtime text (the unavailable and rejected-request copy, retry
guidance and the built-in fallback pages) is translated in `locale.go` and
follows the page actually served: an untranslated page gets English runtime
text. Responses carry `Content-Language` for that page and
`Vary: Accept-Language`.

A translation wins over its base page. If you edit a copied `block.html` in
place, also edit or delete `block.sl.html`, `block.de.html`, `block.hr.html`
and `block.it.html`, or visitors in those languages keep seeing the stock page.

Upgrade the plugin before copying these pages: the shipped `unavailable.html`
uses `{{SOKOL_RESPONSE_STEP_1}}`, `{{SOKOL_RESPONSE_STEP_2}}` and
`{{SOKOL_RESPONSE_FOOTNOTE}}`, which older plugins leave unexpanded.

Every shipped page and built-in fallback links to public visitor guidance at
`https://sokol.my-k.cloud/help`. The plugin chooses block, challenge, rate-limit,
or unavailable guidance from the decision and an allowlisted public-reason
category. Rate-limit blocks (403) link to rate-limit help; rate-limit challenges
link to challenge help with rate-limit context. Links carry only that category,
never a request ID, client IP, protected URL, or challenge token. Visitors contact
the website owner first; the help pages explain self-service steps, what to
include in a report, and when to escalate through KSoft.TECH Helpdesk.

Custom templates can use `{{SOKOL_HELP_URL}}` (escaped absolute help link) and
`{{SOKOL_RETRY_GUIDANCE}}` (waiting guidance when the Agent provides a delay,
otherwise empty), alongside `{{SOKOL_REQUEST_ID}}`. The unavailable page also
uses `{{SOKOL_RESPONSE_TITLE}}`, `{{SOKOL_RESPONSE_MESSAGE}}`,
`{{SOKOL_RESPONSE_STEP_1}}`, `{{SOKOL_RESPONSE_STEP_2}}` and
`{{SOKOL_RESPONSE_FOOTNOTE}}`, because it answers rejected requests (HTTP 400
and 413) as well as an unavailable Agent. Deploy the backend help
routes before distributing the updated plugin/pages. The static page source
must be built in the error-pages project and `dist/sokol-plugin/*.html` copied
into this repository's `pages/` directory.

These files are compiled from the `sokol-plugin` section of the KSoft error
pages project. Block, rate-limit, and unavailable pages contain no runtime
scripts. The challenge page initializes
`https://sokol-static.my-k.cloud/v1/sokol.iife.js` with the protected Site ID
and uses Sokol's `<sokol-captcha>` component with a same-origin local challenge
URL. It also performs a non-blocking credentialed diagnostic against the
DNT-compatible `https://sokol.my-k.cloud/api/tools/identity` endpoint. Local
challenge verification remains available when either central origin is
unreachable. All pages load Rubik and Rubik Dirt from the privacy-focused
Bunny Fonts service, and the plugin applies a narrowly scoped CSP. ALTCHA's
native widget is the only manual verification control; low-risk auto-start and
manual widget completion share the same local verification path. The CSP
permits `'wasm-unsafe-eval'` for ALTCHA v3 Argon2 WebAssembly without enabling
the broader `'unsafe-eval'` capability.

Challenge creation and verification reserve `/.sokol` by default. Configure a
different non-root prefix if the protected application already owns that
namespace:

```yaml
challenge:
  pathPrefix: /.sokol
  maximumBodyBytes: 65536
  requestTimeout: 2s
```

The component sends the proof only to the local Agent through the plugin. A
successful response sets the Agent-issued `__Host-sokol_trust` cookie with
`Secure`, `HttpOnly`, `SameSite=Lax`, and `Path=/`.
Challenge calls use their own deadline because successful verification includes
a durable local replay-protection write; ordinary request evaluation retains
the shorter Agent deadline.

The default pages embed the Sokol Dive logo and favicon from the error-pages build.

## Verification

```bash
./tests/release/run.sh

go test -race -count=1 -timeout=2m ./...

cd tests/yaegi
go mod verify
go test -count=1 -timeout=2m ./...

cd ../..
./tests/traefik/run.sh
```

## Release policy

`main` is the release branch. The Gitea Actions workflow runs all native,
Yaegi, and pinned Traefik compatibility tests before publishing a release.
Tags and release assets are created with the workflow's scoped
`code: write` and `releases: write` token permissions. Existing tags are never
moved or overwritten.

The release publisher handles concurrent pushes by fetching tags again and
retrying with the next patch version if another run created the same tag first.
Release archives exclude tests, fixtures, CI configuration, and development
scripts.
