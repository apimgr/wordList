# Security

WordList has no end-user accounts. Public word-list and passphrase endpoints are unauthenticated. Anonymous owners can issue a primary token and manage linked tokens on `/server/preferences/tokens` or through the corresponding versioned API. The primary token has `global` scope; linked tokens have immutable `read` or `read-write` scope, defaulting to `read-write`. Read-only linked tokens cannot mutate owner resources, and MCP omits write tools for them. The primary token is stored as a SHA-256 hash and an AES-256-GCM encrypted copy so it can be explicitly revealed; linked tokens have the same storage model. API token management accepts bearer credentials only. The browser token cookie is `HttpOnly`, `SameSite=Strict`, and scoped to token management forms. Passphrases are generated with Go's `crypto/rand`, returned to the caller, and not intentionally persisted by the application.

## Input and abuse controls

Passphrase count is bounded to 1–20 words, random-word count to 1–100, search query length to 100 characters, and request bodies to 1 MiB. Persistent SQLite sliding windows enforce read (120/60 seconds), write (10/60 seconds), health (120/60 seconds), and global (240/60 seconds) limits per normalized client IP or authenticated token. Strict token-management actions default to 10 per 900 seconds, and failed authentication defaults to 5 per IP per 900 seconds. Configure these classes under `server.rate_limit` in `server.yml`. Allowlisted IPs bypass rate limiting but still require authentication. Tor requests use the exported circuit identity when available; I2P requests share an overlay-wide rate-limit bucket instead of treating the local tunnel address as a visitor IP.

Request-flood detection counts every request, including those already answered with `429`, in the configured per-IP window. A count above 10 times its endpoint-class limit or the global burst triggers `abuse.request_flood`; when enabled, the server stores a temporary block and sends the operator a `security_alert` email. Valid-token requests also count in a separate 60-second token window and trigger `abuse.api_abuse` above 10 times the endpoint-class limit; they are rate-limited without blocking a shared IP. Allowlisted IPs are not counted or blocked. The non-disableable `ip_block_cleanup` task runs every minute to remove expired blocks and release blocks for allowlisted IPs, recording `security.ip_unblocked` for each release.

## Response and browser protections

The server sets content-type sniffing, framing, referrer, permissions, and content security policy headers. CORS defaults to `*` without credentials. Passphrase responses disable caching and referrer transmission.

Health routes check the SQLite connection and loaded word list. A failed core check reports `unhealthy` with HTTP `503`; enabled Tor or I2P services that are unavailable produce `degraded` with HTTP `200`. Checks expose public-safe status values without database paths or error details. Overlay addresses are included only when the matching `expose` setting is enabled.

The consent banner uses server-rendered, CSRF-protected POSTs and works without JavaScript. Its optional preferences link falls back to the Preferences page; with JavaScript, it opens a native dialog that saves granular categories through the same protected endpoint. Consent state is stored in the `cookie_consent` cookie, and the Preferences page updates `ccpa_opt_out` only when data sales are enabled.

CSRF protection applies to mutating browser requests to rendered frontend pages.
It uses a signed double-submit `csrf_token` cookie bound to the current owner
cookie; the cookie is readable by JavaScript and uses `SameSite=Strict`. API,
compatibility, bearer-token, WebSocket, and safe-method requests bypass this
frontend check. A failed frontend check returns HTTP `403` with the canonical
`CSRF_FAILED` JSON error and no token values.

The token-management page uses a separate 60-second, HttpOnly one-use view
cookie to reveal one primary or linked token after a form redirect. Its target
is authenticated with the rotating `cookie_signing_key`; the cookie is cleared
on the next token-page request, including requests with an invalid signature.

## Public security endpoints

- `/.well-known/security.txt` is the canonical RFC 9116 file. `/security.txt` returns `404`.
- `/.well-known/pgp-key.asc` is available while a security keypair exists. WKD paths under `/.well-known/openpgpkey/` are available only when a key and matching security-contact domain are configured.
- `/.well-known/llms.txt` and `/llms.txt` describe the public API and MCP entry point.
- The security.txt file publishes the configured private vulnerability reporting URL, an instance contact URL with a rolling identifier, the optional configured security email, the security policy URL, and the expiry from `web.security.expires` (default `{1year}`, renewed one year from each response). A future RFC3339 timestamp can pin the expiry. On Tor it uses onion URLs and publishes only `server.tor.contact_email` when configured; it never falls back to clearnet reporting or contact addresses. The identifier is derived from a persistent 32-byte installation secret stored in SQLite.
- `/server/healthz` and `/api/v1/server/healthz` expose service health and word count.
- Browser security reports use `/api/v1/server/reports/{name}` with `name` set to `csp`, `nel`, or `default`. The endpoint requires no credentials. `csp` accepts legacy `application/csp-report`; `nel` and `default` accept modern `application/reports+json`. Valid and malformed supported payloads return an empty `204`; unsupported media types return the canonical JSON `415` error. Shared HMAC-derived per-IP counters enforce the configured 60-per-minute and 10-per-10-second weighted sliding windows across all report routes before body parsing. A limit returns an empty `429` with `Retry-After`. CSP violations are logged as `security.csp_violation` after removing URL credentials, query strings, and fragments from `blocked-uri`; other accepted reports record only the route, media type, report count, and client IP in `security.browser_report`.
- `/server/security` and `/server/security/policy` publish security reporting information and policy. The policy page uses the built-in scope, out-of-scope, coordinated-disclosure, and safe-harbor sections unless `web.security.policy` replaces them with operator Markdown; the JSON API mirror returns the same policy text. Tor requests receive onion URLs and the configured Tor contact email only.
- `/server/contact` renders abuse, DMCA, privacy, or security report forms with CSRF and arithmetic challenge controls. A current or previous 48-hour security identifier opens the security reporting option in the contact chooser; choosing it opens security mode, which echoes the valid identifier only in the hidden revalidation field. Invalid identifiers fall back to the ordinary chooser. Every form uses a signed review step. Field descriptors drive conditional, enum, and length validation; report text links must point to an allowed host, and name/subject fields reject links. A confirmed security report is encrypted at rest and returns a tracking ID. When SMTP is ready, the maintainer receives only the encrypted report body and the researcher receives a content-free status link. Missing SMTP does not prevent secure storage. Use GitHub private vulnerability reporting as the primary reporting channel.
- Security report notification templates are `security_report.txt`, `security_ack.txt`, and `security_status.txt` in the email template directory. Their subjects and body text come from the `email.*` locale keys; custom templates may rearrange translated text and permitted values, but researcher acknowledgment and status messages must not include report content. Abuse, DMCA, and privacy confirmation emails use the independent `contact_abuse.txt`, `contact_dmca.txt`, and `contact_privacy.txt` templates.
- `/server/security/report/{tracking_id}?token=...` displays only the report's triage status, researcher-facing comment, and expected disclosure date. The SHA-256 token hash is stored; a valid token can read status once per UTC day and stops working 30 days after closure. The response is `no-store`, `no-referrer`, and `noindex`.
- `/server/security/thanks` lists credited researchers after disclosure, including the disclosure year and severity. `/api/v1/server/security` returns the same public entries in its `thanks` field. Hall-of-fame rows contain no contact information and outlive report retention.
- Closed reports are retained for `server.security.reports.retention_days` days (default 365). The non-disableable daily `security_cleanup` task deletes expired closed reports; open reports are retained.
- `/server/docs/swagger` publishes the OpenAPI documentation.

Unknown `/.well-known/*` paths return `404`; the namespace does not serve a directory listing or arbitrary configured files. The HTTP-01 ACME challenge path is served only while its challenge handler is active.

## Monitoring endpoints

Metrics are operational endpoints, not public discovery surfaces. `/server/metrics`, its Prometheus, Grafana, and Loki service paths, the `/api/v1/server/metrics` and `/api/metrics` aliases, and the default-enabled `/metrics` aliases require their own service bearer token from `secrets.yml`. The operator can disable root aliases with `server.metrics.root.enabled: false` or disable all metrics routes with `server.metrics.enabled: false`. `server.metrics.auth.allow_unauthenticated: true` removes token checks for every metrics service and is only appropriate behind network access controls.

The configured `server.token` is accepted as the operator Bearer credential for MCP. OpenAPI operations marked `x-operatorOnly` are hidden from other MCP callers and rejected when called with a non-operator token; no operations currently carry that marker. Repository vulnerabilities should be reported through [GitHub's private vulnerability reporting](https://github.com/apimgr/wordList/security/advisories/new). The instance form is the secondary disclosure channel for deployed-instance findings.
