# API reference

The public word-list and passphrase REST API is rooted at `/api/v1` by default. Set `server.api_version` to `v2` to use `/api/v2`; the server serves only the configured canonical version. Public data routes require no authentication; system routes list their required Bearer-token scope below. JSON success responses use `{"ok":true,"data":...}`. Errors use `{"ok":false,"error":"...","message":"..."}` with an optional `details` object when structured context is needed; the HTTP status carries the status code, and absent fields are omitted. Cookie credentials are ignored by API routes.

Failed Bearer authentication is limited by IP (5 failures per 15 minutes), by each existing owner-token prefix (20 failures per 15 minutes across IPs), and server-wide (1000 failures per 15 minutes). IP exhaustion returns `429` for all requests from that IP; prefix and global exhaustion return `429` only for further failed credentials, so valid tokens remain accepted. Counter keys are HMAC-SHA-256 values; raw IP addresses and credentials are not persisted.

## Response negotiation

For `/api/**`, a `.txt` suffix always selects text. Otherwise, explicit `Accept: application/json` wins over `Accept: text/plain`; media ranges are parsed exactly and case-insensitively, `q=0` is treated as absent, and parameters such as `charset` are ignored. `application/jsonp` and `application/json-seq` do not match JSON. Without an explicit choice, curl, wget, and httpie receive the route’s plain-text serialization, while browser and API clients receive JSON. API text is generated from the response data and ends with a newline.

Rendered frontend routes parse media ranges exactly and case-insensitively, treating `q=0` as absent and ignoring parameters such as `charset`. They honor `Accept` in this order: `application/json` returns the paired versioned API response, `text/html` returns the page, and `text/plain` returns a readable text rendering of the page. Without an explicit format, recognized HTTP tools such as curl and wget receive readable text; other clients receive HTML. `/server/healthz` and the optional `/healthz` alias use the dedicated human-readable health layout for text and the same bare JSON document as the versioned health API for JSON. `/server/preferences/tokens` returns `406` for JSON negotiation because its API operations require Bearer authentication.

## REST API

Every GET route also accepts HEAD through the same route and authentication checks, returns the GET status and representation headers without a body, and does not issue or refresh cookies or tokens. A 405 response includes an `Allow` header; CORS preflights include HEAD wherever GET is allowed.

| Method | Path | Parameters and behavior |
|---|---|---|
| GET | `/api/v1` | Service overview and endpoint list; `/api/v1/` redirects here |
| GET | `/api/v1/homepage` | Validated homepage title, description, and section data used by `/` |
| GET | `/api/v1/random` or `/api/v1/random/{count}` | Return 6 random words by default; count 1–100 |
| GET | `/api/v1/random.txt` or `/api/v1/random/{count}.txt` | Same as above in plain text |
| GET | `/api/v1/passphrase` or `/api/v1/passphrase/{count}` | Secure passphrase; count 1–20, default 6; words use `-` by default, with optional `separator` and `capitalize=false` |
| GET | `/api/v1/passphrase.txt` or `/api/v1/passphrase/{count}.txt` | Same passphrase as one plain-text line, with words joined by `-` by default; `separator` can override it |
| GET | `/api/v1/search/{query}` | Prefix or substring search; `page` defaults to 1 and `limit` to 250; JSON responses include top-level `pagination` metadata |
| GET | `/api/v1/search/{query}.txt` | The requested search-result page as plain text; `page` and `limit` use the same bounds as the JSON route |
| GET | `/api/v1/words` | Paginated list; `page` defaults to 1 and `limit` to 250. The response includes a top-level `pagination` object with `page`, `limit`, `total`, and `pages`. |
| GET | `/api/v1/words.txt` | The requested word-list page as plain text; `page` and `limit` use the same bounds as the JSON route |
| GET | `/api/v1/dice/{code}` | Look up a five-die code |
| GET | `/api/v1/dice/{code}.txt` | Word for a dice code as plain text |
| GET | `/api/v1/letters/{letter}` | Paginated words beginning with one ASCII letter; JSON includes top-level `pagination` metadata |
| GET | `/api/v1/letters/{letter}.txt` | The requested page of matching words as plain text |
| GET | `/api/v1/lengths/{length}` | Paginated words of the requested length (1–100); JSON includes top-level `pagination` metadata |
| GET | `/api/v1/lengths/{length}.txt` | The requested page of matching words as plain text |
| GET | `/api/v1/stats` | Dataset statistics |
| GET | `/api/v1/letters` | Paginated available starting letters; JSON includes top-level `pagination` metadata |
| GET | `/api/v1/count` | Word count as JSON |
| GET | `/api/v1/count.txt` | Word count as plain text |
| GET | `/api/v1/cli/binaries/{filename}` | Download an operator-provisioned CLI binary after checksum verification |

GeoIP `content_restrictions`, when configured, filter matching stable word IDs from list, search, dice, letter, length, statistics, random, and passphrase responses. The same request-specific policy applies to GraphQL, MCP tools, and browser search/generation. Restricted dice lookups return the normal not-found response; random or passphrase generation returns `503` if the policy leaves no words available. Lookup failures remain fail-open.

The homepage endpoint returns `{"ok":true,"data":{"title":"WordList API","description":"...","actions":[],"sections":[...]}}`. The `data` object always has exactly `title`, `description`, `actions`, and `sections`. Human-readable fields use the selected locale. This project declares one `word-tools` section with the Passphrase generator functional component and no actions in `IDEA.md`; its title and description are empty, so the `/` page renders the generator directly without a section card or heading. The generator submits to `POST /`; `/generate` remains available as a separate page. The HTML page renders the same localized, validated model. Each action, section, and item has a stable lowercase slug `id`; actions include a localized label, URL, and primary flag, with at most two actions and only the first primary. Sections with items have localized titles and descriptions; functional components may omit both to render directly. Items include a localized label and description plus a URL. URLs must be same-origin absolute paths or HTTPS URLs. Section IDs are unique in the response, and item IDs are unique within each section.

### Owner token management

The primary token creates an anonymous owner and has `global` scope. A primary token can create and manage linked tokens; linked tokens cannot manage tokens. Linked tokens have immutable `read` or `read-write` scope, defaulting to `read-write`. A `read` token may read owner resources through REST and MCP but cannot mutate them; MCP also omits write tools. `global` is reserved for the primary token and is rejected when creating a linked token. Every token metadata object includes `scope`; raw token values are returned only by create, reveal, and rotate operations. Store each raw value securely when it is returned.

Create a linked token with an explicit scope when needed:

```json
{"name":"automation","scope":"read","expires":"30d"}
```

Omitting `scope` creates a `read-write` token. Scope cannot be changed later; revoke and recreate the linked token to change it.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/server/preferences/tokens/primary` | Create an owner and primary token; returns `409` when the bearer token already identifies an owner |
| POST | `/api/v1/server/preferences/tokens/primary/reveal` | Reveal the caller's primary token |
| POST | `/api/v1/server/preferences/tokens/primary/rotate` | Replace the primary token without changing linked tokens |
| DELETE | `/api/v1/server/preferences/tokens/primary` | Delete the owner after last-four-character confirmation |
| GET | `/api/v1/server/preferences/tokens` | List masked token metadata |
| POST | `/api/v1/server/preferences/tokens` | Create a linked token |
| POST | `/api/v1/server/preferences/tokens/{id}/reveal` | Reveal a linked token |
| POST | `/api/v1/server/preferences/tokens/{id}/rotate` | Rotate a linked token |
| PATCH | `/api/v1/server/preferences/tokens/{id}` | Rename a linked token or change its expiry |
| DELETE | `/api/v1/server/preferences/tokens/{id}` | Revoke a linked token |

When `server.healthz.root.enabled` is `true`, `GET /healthz` mounts the same frontend health handler as `/server/healthz`. It negotiates HTML, text, or JSON without redirecting. The OpenAPI document, MCP tool list, and `llms.txt` endpoint catalog include the root alias only while this setting is enabled.

## Server routes

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/server/healthz` | Bare health payload with cached dependency checks, public-safe overlay state, restart/maintenance state, and persisted aggregate request statistics; unhealthy, maintenance, and shutdown states return `503` |
| GET | `/api/v1/server/auth/check` | Machine-only bearer-token validation; returns token kind without echoing the token and uses the same localized 401 message for missing and invalid credentials |
| POST | `/api/v1/server/reports/{name}` | Public intake: `csp` accepts `application/csp-report` and `application/reports+json`; `error` accepts `application/json`; `nel`, `default`, `deprecation`, `intervention`, and `crash` accept `application/reports+json`. Valid or malformed supported payloads return empty `204`; unsupported media types return `415` with the canonical error envelope. `web.csp.reports_sample_rate` controls processing of valid CSP violations; unsampled reports are silently discarded. Shared HMAC-derived IP counters enforce the 60-per-minute and 10-per-10-second weighted sliding windows across routes; limited requests return empty `429` with `Retry-After`. No authentication is required |
| GET | `/api/v1/server/about` | About title and Markdown content derived from IDEA.md, or the language-resolved `server.branding.content.about` source; `format` identifies Markdown, HTML, or text |
| GET | `/api/v1/server/help` | Localized help content and available help pages |
| GET | `/api/v1/server/privacy` | Privacy summary, cookie descriptions, sharing, retention, third-party services, CCPA state, localized collection/usage/security content, consent, and the language-resolved operator extension source/format |
| GET | `/server/tracking.js` | Same-origin provider JavaScript for server-rendered pages; uncached and available only when tracking is configured, analytics consent is accepted, and the request is not through Tor or I2P |
| GET | `/api/v1/server/terms` | Localized built-in Markdown terms, or the language-resolved `server.branding.content.terms` source; `format` identifies Markdown, HTML, or text |
| GET | `/api/v1/server/help/mcp` | Resolved MCP URL, aliases, authentication scheme, live tool names, and WordList guidance |
| GET | `/api/v1/server/contact` | Field descriptors with conditional requirements, one-use form token, selected CAPTCHA provider and simple no-JavaScript fallback challenge, security URL, and public abuse email fallback. Tor, I2P, and text-browser requests always receive the simple provider |
| POST | `/api/v1/server/contact` | Two-step JSON submission: submit checks the single-use form token, one CAPTCHA proof, rate limits, and content rules, then returns a review token without delivery. Confirm repeats every business field and requires `confirmed: true`; rate limits count at confirm and duplicate reports are silently dropped. Abuse, DMCA, and privacy reports require working SMTP; security reports are stored encrypted and return a tracking ID. When SMTP is ready, the configured security recipient receives the encrypted report; an empty security recipient sends only a summary to the admin fallback. Security notifications and status email contain no plaintext report content |
| GET, POST | `/api/v1/server/preferences` | Read or partially update `theme`, `lang`, and `wordList_pref_{key}` values; POST reports `applied` and `ignored`, and requires accepted Preferences-cookie consent to write cookies |
| GET | `/api/v1/server/preferences/sync` | Export effective theme/language and accepted app preference cookies as a URL and short code; consent and credential cookies are excluded |
| GET | `/api/v1/server/preferences/sync/import` | Import from a `code` or direct query parameters; direct values win and missing Preferences-cookie consent blocks writes without an error |
| GET | `/api/v1/server/dpo` | DPO name and configured DPO/general email fallback; Tor requests use only `server.tor.contact_email` and an onion privacy URL |
| GET | `/api/v1/server/security` | Ordered public reporting contacts, expiry, PGP availability, request-resolved policy/thanks/contact URLs, and contact-free researcher acknowledgments in `thanks` |
| GET | `/api/v1/server/security/policy` | Localized security policy as Markdown in the `policy` field |
| GET | `/api/v1/server/security/thanks` | Public researcher acknowledgment entries in the `entries` field |
| GET | `/api/v1/server/swagger` | OpenAPI JSON |
| GET, POST | `/api/v1/server/graphql` | Read-only GraphQL query endpoint; GET accepts `query`, optional `variables`, and optional `operationName` |
| POST | `/api/v1/server/mcp` | Stateless Streamable HTTP MCP endpoint (Bearer token required); tools include only explicitly eligible, non-sensitive API reads |

The unversioned compatibility paths `/api/healthz`, `/api/swagger`, `/api/graphql`, `/api/mcp`, and `/mcp` are also available. `/api/autodiscover` returns the current API version, request origin, configured `DOMAIN` origins, and hosts learned from trusted reverse-proxy traffic, plus the configured `cli_min_version`; `cli_versions` is empty until release binaries are provisioned in the server's distribution directory. It includes `onion` and `i2p` addresses only when their respective exposure settings are enabled. Requests to a Tor or I2P address return an empty `urls` list and include only the matching overlay address field, when that overlay is enabled and exposed.

`GET /api/{api_version}/cli/binaries/wordList-cli-{os}-{arch}[.exe]` streams an operator-provisioned client binary only when its SHA-256 matches the checksum manifest. Downloads are public unless `cli.binary_download.require_auth` is enabled, in which case a valid bearer token is required. See the [CLI guide](cli.md) for update behavior and the [configuration guide](configuration.md) for the distribution directory.

The privacy response uses the standard `{ "ok": true, "data": { ... } }` envelope. Its `ccpa.applicable` value follows `server.privacy.data.sold`, and `ccpa.user_opted_out` reflects the browser's `ccpa_opt_out` cookie. `tracking.enabled`, `tracking.type`, and `tracking.type_name` describe the configured analytics provider; `third_party.services` includes that active provider alongside configured services. `cookies.analytics.description` reflects the configured sold/not-sold privacy statement. `content.data_collection`, `content.data_usage`, and `content.data_security` provide localized policy sections matching the HTML page. `content.operator_extension` and `content.operator_format` expose the language-resolved `server.branding.content.privacy` source; an empty value means the built-in policy is used without an operator extension. Generated passphrases are never stored.

All health routes render from one shared snapshot, refreshed with cached checks. Uptime, timestamp, and aggregate request counters stay consistent across formats until that refresh; active connections are sampled per response. `/server/healthz` and the optional `/healthz` alias negotiate HTML, human-readable text for curl and other command-line clients, or JSON. The versioned and unversioned API routes return a bare JSON object by default; `.txt`, `Accept: text/plain`, and non-interactive API requests without an explicit format receive dot-notation machine text. API JSON/text use compact uptime and RFC 3339 UTC timestamps; frontend HTML/text localize labels and humanize durations, timestamps, and counts.

Health JSON fields follow a stable order: `project`, `status`, optional `pending_restart`, `restart_reason`, `degraded_reasons`, and `maintenance`, then version/build/runtime values, `features`, `checks`, and `stats`. `degraded_reasons` is present only when status is `degraded` and a component check does not carry the specific cause. It is a JSON array of stable codes such as `server_token_invalid` and `secrets_unreadable`; API text places the comma-separated codes directly after `status`, while localized HTML and frontend text show human-readable reason labels under the status. The component check remains generic (`checks.secrets: degraded`). `features.cache.fallback` reports whether rate-limit counters are using the persistent in-process fallback; during fallback the cache check remains `ok` and core health is not degraded. Dataset checks are cached and refreshed by the scheduler at most every 60 seconds and after data updates; health requests do not scan datasets or query the database for statistics. The core database, cache, disk, and scheduler probes also run outside request handling and report only `ok` or `error`. Missing optional GeoIP data reports its `geoip_{database}` check as `degraded`, including when no usable copy exists; because GeoIP is fail-open enrichment, it cannot make the service unhealthy. An unmigratable encrypted DNS credential is preserved, reported as `checks.configuration: degraded`, and marks overall health `degraded`. Health output contains only public-safe status values and aggregate counts. Maintenance messages and recovery guidance use the resolved request language, while reason/status values remain stable codes. The status is `503` only for `unhealthy`, `maintenance`, or `shutting_down`; `degraded` and `restart_required` remain `200`.

## Model Context Protocol

MCP uses the same bearer credentials as the REST API. Create one linked token per MCP client on `/server/preferences/tokens`; token creation, reveal, rotation, and revocation are never MCP tools. The endpoint is stateless and accepts JSON-RPC over HTTP `POST` using protocol version `2026-07-28`.

For example, verify a connection by listing tools:

```sh
export SERVER_URL='https://your-public-host.example'
curl -q -LSsf "$SERVER_URL/api/v1/server/mcp" \
  -H "Authorization: Bearer $MCP_TOKEN" \
  -H 'Accept: application/json, text/event-stream' \
  -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

MCP POST requests must use `Content-Type: application/json` (an optional charset is accepted); other or missing media types receive `415 Unsupported Media Type`.

The root alias is `/mcp`; `/api/mcp` is the unversioned API alias. Browser `Origin` headers must match the request's resolved public origin or an explicit configured CORS origin. The wildcard CORS default does not authorize MCP origins.

## Examples

```sh
curl -q -LSsf "$SERVER_URL/api/v1/passphrase/8"
curl -q -LSsf "$SERVER_URL/api/v1/dice/11111"
curl -q -LSsf "$SERVER_URL/api/v1/search/pass?mode=prefix&limit=20"
curl -q -LSsf "$SERVER_URL/api/v1/words?page=2&limit=100"
```

## GraphQL

The versioned endpoint and `/api/graphql` alias accept read-only queries over GET or POST. GET accepts `query`, optional JSON-object `variables`, and optional `operationName`; without `query`, it returns a usage message. POST accepts a JSON object containing `query` and optional `variables` and `operationName`.

The generated schema maps each eligible public OpenAPI GET operation to one query field. Field names, arguments, and result types follow the OpenAPI operation IDs and response schemas. Public dynamic maps use sorted `{ key, value }` entry lists, and health checks and stats use the same entry-list pattern. Binary, authenticated, internal, transport, cookie-writing, personalized, redirect-only, document, and stateful reads are excluded as specified by the API contract. Queries are limited to 4,096 characters, 250 fields, and 12 nested field levels. The endpoint is read-only; GraphQL mutations are not configured. For example:

```sh
curl -q -LSsf --get --data-urlencode 'query={ count { count } stats { totalWords averageLength lettersCount { key value } } words(page: 1, limit: 5) { words total pagination { page limit total pages } } }' \
  "$SERVER_URL/api/v1/server/graphql"
```

POST remains available for larger requests:

```sh
curl -q -LSsf -H 'Content-Type: application/json' \
  -d '{"query":"{ count { count } }"}' \
  "$SERVER_URL/api/v1/server/graphql"
```

Responses use the standard GraphQL shape (`{"data": {...}}`) without the REST `{ok, data}` envelope. Query parse and validation errors use `{"data": null, "errors": [...]}` with HTTP 200; malformed request bodies retain the API error shape and status. REST failures surfaced by a query appear in `errors` with `extensions.code` and `extensions.status`, and the failed field is `null`.

The resolved request language selects GraphQL schema descriptions and localized usage and validation messages, OpenAPI descriptions, MCP tool descriptions and JSON-RPC errors, and health maintenance messages and recovery guidance. Use `?lang=es` or the `Accept-Language` header to select a language for the response.

The interactive GraphiQL page is `/server/docs/graphql`. It uses locally served, pinned browser assets and follows the site’s dark, light, and automatic theme. Without JavaScript, the page links to the plain GraphQL endpoint and retains a POST form.

The interactive Swagger UI is `/server/docs/swagger`; the OpenAPI JSON remains at `/api/v1/server/swagger` with `/api/swagger` as the current-version alias. Its browser assets are also served locally and follow the site theme.
