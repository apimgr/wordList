## Project description

WordList is a full-stack Go web application serving the EFF Large Wordlist for Diceware passphrases through a versioned REST API, GraphQL endpoint, and a server-side rendered web UI. It provides the complete 7,776-word EFF Diceware list, cryptographically secure passphrase generation, and word lookup by dice roll code. All word data is embedded in the binary at build time. A companion CLI tool enables passphrase generation directly from the terminal. Deployed as a single self-contained static binary.

## Project variables

project_name: wordList
project_org: apimgr
internal_name: wordList
internal_org: apimgr
app_name: WordList API
repo: https://github.com/apimgr/wordList
license: MIT
binary: wordList
client_binary: wordList-cli
owner_token: wordList_owner_token_qwhzkfta

## Business logic

### Product scope & non-goals

**In scope:**
- EFF Large Wordlist: 7,776 words, each mapped to a 5-digit dice roll code (11111–66666)
- Cryptographically secure passphrase generation using `crypto/rand` (default: 6 words, ~77.5 bits of entropy)
- Configurable word count for passphrase generation
- Word lookup by 5-digit dice roll code
- Random word retrieval
- Full word list retrieval as JSON
- Word count (total words in dataset)
- Full web frontend (server-side Go templates, dark/light/auto theme, PWA, mobile-first) with interactive passphrase generator
- Server pages: `/server/about`, `/server/help`, `/server/healthz`, `/server/privacy`, `/server/terms`
- CLI client (`wordList-cli`) for terminal passphrase generation: `wordList-cli passphrase --words 8`
- OpenAPI/Swagger docs at `/api/{api_version}/server/swagger`
- GraphQL at `/api/{api_version}/server/graphql` (with `/api/graphql` alias)

**Non-goals:**
- No user accounts, registration, or login of any kind
- No admin web panel (server settings and page content are configured through files such as `server.yml` and `server.d/ drop-ins`)
- No user-submitted words (EFF Diceware dataset only, updated with EFF releases)
- No definitions, parts of speech, or etymology
- No paid tiers or API keys for the public word-list and passphrase features; required AI.md operator and owner token flows still apply to system functions
- No server-side passphrase storage (generated passphrases are never logged or retained)

### Roles & permissions

There are no end-user accounts or product roles. Public word-list and passphrase features require no authentication. Mandatory AI.md system functions use their specified operator or owner tokens; this does not add user registration or paid access tiers.

| Actor | Access |
|-------|--------|
| **Anonymous visitor (browser)** | Read public pages and use public word-list and passphrase features |
| **Anonymous API client (curl/CLI)** | Read public word-list data and generate passphrases without an API key |
| **Server operator** | Configures server through `server.yml` and file-based area settings such as `server.d/ drop-ins`; no web management interface |

### Data model & sensitivity

**Word record** (embedded at build time, no PII):

| Field | Type | Sensitivity |
|-------|------|-------------|
| `dice` | string — 5-digit dice roll code (e.g., `24146`) | Public |
| `word` | string — the corresponding Diceware word (e.g., `entail`) | Public |

**Passphrase response** (generated per-request, never stored):

| Field | Type | Sensitivity |
|-------|------|-------------|
| `passphrase` | string — space-separated words | **Sensitive** — never logged |
| `words` | string[] — individual words | **Sensitive** — never logged |
| `entropy` | float — entropy in bits | Public |

The passphrase and word-list features do not store PII. Generated passphrases are computed in memory, returned to the caller, and never logged or stored server-side. Mandatory AI.md system features may store operational records, owner/token metadata, and encrypted contact or security reports as specified there; that data is separate from passphrase generation and must follow the required retention, encryption, and privacy controls.

### Trust boundaries & external services

| Boundary | Trust level | Notes |
|----------|-------------|-------|
| EFF Diceware word dataset (embedded at build) | Fully trusted | Static, compiled into binary |
| Incoming HTTP requests | **Untrusted** | Word count parameter validated and bounded |
| System CSPRNG (`crypto/rand`) | Fully trusted | Used for all passphrase generation; no `math/rand` |

The passphrase and word-list features do not require external services. GeoIP is always active and attempts zero-configuration database downloads on first run; lookup remains available-but-degraded when a database cannot be obtained. Mandatory SMTP, Tor, I2P, update, and optional remote database capabilities follow their AI.md configuration and startup rules.

### Threat model & abuse cases

**Primary assets:** service availability; passphrase entropy integrity (ensuring generated passphrases are truly random).

**Attacker/abuser goals:**
- DoS via high-rate passphrase generation requests
- Bulk dump of the full word list
- Undermining passphrase randomness (requires compromising the OS CSPRNG — outside scope)

**Defenses:**
- Rate limiting on all endpoints
- Passphrase word count capped at a configurable maximum (default: 20 words) to prevent excessive entropy computation
- Passphrase and individual words are never logged — only path and status are recorded
- No user accounts eliminates credential stuffing and privilege escalation entirely

### Security decisions & exceptions

- **No end-user accounts or login**: intentional. Public word-list and passphrase routes remain open; AI.md-required operator and anonymous owner tokens apply only to system features and their API routes.
- **`crypto/rand` for passphrase generation**: mandatory. Using `math/rand` or any seeded PRNG for passphrase generation is a security defect; `crypto/rand` is the only acceptable source.
- **Passphrases never logged**: intentional. Logging a generated passphrase could expose it if a user uses it immediately after generation.
- **CORS follows AI.md configuration and origin resolution**: the public API is designed for cross-origin use, while credentials, MCP origin checks, and configured allow-lists follow the mandatory server security rules.

### API routes

Public word-list and passphrase routes are unauthenticated; mandatory AI.md system routes use their specified token requirements. The native API uses the `/api/v1` prefix. JSON endpoints return the documented response object; `.txt` endpoints return plain text. Requests that generate a passphrase accept a word count, optional separator, and optional capitalization setting. The server-rendered pages are listed separately because their HTML responses are the browser interface for these features.

| Method | Path | Auth | GraphQL field | Purpose and request/response summary |
|---|---|---|---|
| GET | `/api/v1` | None | versionedApiRoot | API summary, version, word count, and endpoint list; `/api/v1/` redirects permanently to this canonical path |
| GET | `/api/v1/passphrase` | None | passphrase | Generate a secure passphrase; `count` query defaults to 6 and must be 1–20; returns passphrase, words, entropy, and options |
| GET | `/api/v1/passphrase/{count}` | None | passphraseByCount | Generate a secure passphrase with 1–20 words; returns passphrase, words, entropy, and options |
| GET | `/api/v1/passphrase.txt` | None | passphraseTxt | Generate a six-word passphrase as plain text |
| GET | `/api/v1/passphrase/{count}.txt` | None | passphraseByCountTxt | Generate a 1–20 word passphrase as plain text |
| GET | `/api/v1/random` | None | random | Return 6 random words by default; query count must be 1–100 |
| GET | `/api/v1/random/{count}` | None | randomByCount | Return the requested 1–100 random words |
| GET | `/api/v1/random.txt` | None | randomTxt | Return 6 random words as plain text by default |
| GET | `/api/v1/random/{count}.txt` | None | randomByCountTxt | Return the requested 1–100 random words as plain text |
| GET | `/api/v1/search/{query}` | None | searchByQuery | Search by prefix or `mode=contains`; `page` defaults to 1 and `limit` to 250; returns matching words and top-level pagination metadata |
| GET | `/api/v1/search/{query}.txt` | None | searchByQueryTxt | Return the requested page of matching words as plain text |
| GET | `/api/v1/words` | None | words | Return a page of words; `page` defaults to 1, `limit` defaults to 250; pagination metadata is returned in the top-level `pagination` object |
| GET | `/api/v1/words.txt` | None | wordsTxt | Return the requested page of the word list as plain text |
| GET | `/api/v1/dice/{code}` | None | diceByCode | Resolve a five-digit dice code to its word |
| GET | `/api/v1/dice/{code}.txt` | None | diceByCodeTxt | Return the matching word as plain text |
| GET | `/api/v1/letters/{letter}` | None | lettersByLetter | Return a paginated list of words beginning with one ASCII letter and top-level pagination metadata |
| GET | `/api/v1/letters/{letter}.txt` | None | lettersByLetterTxt | Return the requested page of those words as plain text |
| GET | `/api/v1/lengths/{length}` | None | lengthsByLength | Return a paginated list of words with the requested length and top-level pagination metadata |
| GET | `/api/v1/lengths/{length}.txt` | None | lengthsByLengthTxt | Return the requested page of those words as plain text |
| GET | `/api/v1/stats` | None | stats | Return word-list statistics |
| GET | `/api/v1/letters` | None | letters | Return a paginated list of distinct starting letters and top-level pagination metadata |
| GET | `/api/v1/count` | None | count | Return the word count as JSON |
| GET | `/api/v1/count.txt` | None | countTxt | Return the word count as plain text |
| GET | `/api/v1/server/healthz` | Per AI.md | health | Return the public-safe service health response |
| GET | `/api/v1/server/metrics/loki` | Loki metrics bearer token | - (Authenticated) | Return read-only remote Loki delivery status JSON |
| GET | `/api/v1/server/auth/check` | Bearer token | - (Authenticated) | Machine-only token validation; return `operator` or `owner` kind without echoing the token |
| GET | `/api/v1/server/about` | None | serverAbout | Return About page data as JSON |
| GET | `/api/v1/server/help` | None | serverHelp | Return Help page data as JSON |
| GET | `/api/v1/server/help/mcp` | None | serverHelpMcp | Return resolved MCP connection details and the live tool registry |
| GET | `/api/v1/server/privacy` | None | serverPrivacy | Return Privacy page data as JSON |
| GET | `/api/v1/server/terms` | None | serverTerms | Return Terms page data as JSON |
| GET | `/api/v1/server/contact` | None | - (Stateful) | Return contact form types, field descriptors, and anti-spam requirements |
| POST | `/api/v1/server/contact` | Per AI.md | — | Submit or confirm a validated contact or security report |
| GET | `/api/v1/server/preferences` | None | - (Personalized) | Read browser preferences from visitor cookies |
| POST | `/api/v1/server/preferences` | Per AI.md | — | Save browser preferences |
| POST | `/api/v1/server/preferences/tokens/primary` | None; valid bearer token returns conflict | — | Issue a new anonymous owner and primary token; returns `owner_token` once |
| POST | `/api/v1/server/preferences/tokens/primary/reveal` | Primary bearer token | — | Decrypt and return the primary token |
| POST | `/api/v1/server/preferences/tokens/primary/rotate` | Primary bearer token | — | Replace the primary token in place and return its new value |
| DELETE | `/api/v1/server/preferences/tokens/primary` | Primary bearer token | — | Delete the owner after last-four-character confirmation; return deleted token/resource counts |
| GET | `/api/v1/server/preferences/tokens` | Primary bearer token | - (Authenticated) | List masked primary and linked-token metadata |
| POST | `/api/v1/server/preferences/tokens` | Primary bearer token | — | Create a named linked token with `read` or `read-write` scope (default `read-write`) and optional expiry; return the raw value once |
| POST | `/api/v1/server/preferences/tokens/{id}/reveal` | Primary bearer token | — | Reveal one linked token |
| POST | `/api/v1/server/preferences/tokens/{id}/rotate` | Primary bearer token | — | Rotate one linked token in place |
| PATCH | `/api/v1/server/preferences/tokens/{id}` | Primary bearer token | — | Rename a linked token or update its expiry |
| DELETE | `/api/v1/server/preferences/tokens/{id}` | Primary bearer token | — | Revoke a linked token |
| GET | `/api/v1/server/preferences/sync` | None | - (Personalized) | Export supported visitor preferences as a URL and code |
| GET | `/api/v1/server/preferences/sync/import` | None | - (Cookie write) | Import supported preferences from a URL |
| GET | `/api/v1/server/dpo` | None | serverDpo | Return data-protection contact information |
| GET | `/api/v1/server/security` | None | serverSecurity | Return public security policy and reporting information |
| POST | `/api/v1/server/mcp` | Bearer token | — | Streamable HTTP MCP endpoint; exposes the existing API operations as tools |
| GET | `/api/v1/server/swagger` | None | - (Document) | Return the OpenAPI document |
| GET, POST | `/api/v1/server/graphql` | Per AI.md | - (Transport) | Accept read-only GraphQL queries; GET accepts query parameters and POST accepts JSON |
| GET | `/api/healthz` | None | health | Unversioned health alias |
| GET | `/api/metrics/loki` | Loki metrics bearer token | - (Authenticated) | Unversioned Loki delivery-status alias |
| GET | `/metrics/loki` | Loki metrics bearer token | - (Authenticated) | Root Loki delivery-status alias when root metrics are enabled |
| GET | `/api/swagger` | None | - (Document) | Unversioned OpenAPI alias |
| GET, POST | `/api/graphql` | None | - (Transport) | Unversioned GraphQL alias; GET accepts queries only |
| POST | `/api/mcp` | Bearer token | — | Unversioned alias for the MCP endpoint |
| POST | `/mcp` | Bearer token | — | Root alias for the MCP endpoint |
| GET | `/api/autodiscover` | None or bearer | autodiscover | Unversioned discovery document with version, public origins, and CLI release metadata |

The browser surface includes `/`, `/generate`, `/search`, `/server/about`, `/server/help`, `/server/help/mcp`, `/server/privacy`, `/server/terms`, `/server/contact`, `/server/dpo`, `/server/security`, `/server/security/policy`, `/server/security/thanks`, `/server/preferences`, `/server/preferences/tokens`, `/server/preferences/sync`, `/server/healthz`, `/server/docs/swagger`, and `/server/docs/graphql`. The shared first-visit consent banner posts to `/server/consent`; when `server.privacy.data.sold` is enabled, the privacy page also includes the CSRF-protected `POST /server/ccpa` opt-out workflow. `/graphql` is not a supported route.

### Homepage

- **title:** WordList API
- **description:** Generate secure, memorable passphrases from 7,776 words.
- The passphrase generator is the homepage's main functional block; after submission, its result appears directly on the page.
- **sections:**
  - **id:** word-tools
    **component:** Passphrase generator

### Page routes

The public browser pages, form actions, and supporting browser resources are inventoried here. Page forms use ordinary HTTP requests and are paired with their API operations where applicable.

| Path | Method | Description |
|---|---|---|
| `/server` | GET | Permanently redirect to the About page |
| `/server/consent` | POST | Save cookie-consent choice and return to the originating page |
| `/server/ccpa` | POST | Save the CCPA opt-out preference and return to the originating page |
| `/server/announcements/dismiss` | POST | Dismiss a configured announcement for this browser |
| `/favicon.ico` | GET | Serve the configured favicon image |
| `/branding/logo` | GET | Serve the configured brand logo image |
| `/branding/og-image` | GET | Serve the configured Open Graph image |
| `/static/css/runtime.css` | GET | Serve request-specific CSS generated from the active theme palette |
| `/robots.txt` | GET | Return the robots policy document |
| `/sitemap.xml` | GET | Return the sitemap document |
| `/sitemap-{n}.xml` | GET | Return a split sitemap file when the sitemap index is active; otherwise return 404 |
| `/feed.xml` | GET | Return the Atom feed |
| `/rss.xml` | GET | Return the RSS feed |
| `/server/tracking.js` | GET | Serve the request-resolved tracking bootstrap script |
| `/static/css/swagger-theme.css` | GET | Serve the Swagger theme stylesheet |
| `/static/css/graphql-theme.css` | GET | Serve the GraphiQL theme stylesheet |
| `/static/graphql-themes.json` | GET | Serve the GraphiQL theme definitions |
| `/` | GET | Render the home page |
| `/` | POST | Generate a passphrase from the homepage tool |
| `/generate` | GET | Render the passphrase generation form |
| `/generate` | POST | Generate a passphrase using the server-rendered form |
| `/search` | GET | Render the word search form and results |
| `/server/about` | GET | Render the About page |
| `/server/help` | GET | Render the Help page |
| `/server/help/mcp` | GET | Render MCP connection guidance |
| `/server/privacy` | GET | Render the Privacy page |
| `/server/terms` | GET | Render the Terms page |
| `/server/contact` | GET | Render the contact and security-report form |
| `/server/contact` | POST | Submit or confirm a contact or security report |
| `/server/dpo` | GET | Render data-protection contact information |
| `/server/security` | GET | Render public security policy and reporting information |
| `/server/security/policy` | GET | Render the coordinated disclosure policy |
| `/server/security/thanks` | GET | Render security acknowledgments |
| `/server/security/report/{tracking_id}` | GET | Render the status of a security report |
| `/server/preferences` | GET | Render browser preferences |
| `/server/preferences` | POST | Save browser preferences |
| `/server/preferences/tokens` | GET | Render primary and linked-token metadata |
| `/server/preferences/sync` | GET | Render preference export and import tools |
| `/server/healthz` | GET | Render the public health page |
| `/healthz` | GET | Render the root health page when the configured alias is enabled |
| `/server/docs/swagger` | GET | Render interactive OpenAPI documentation with a plain JSON fallback |
| `/server/docs/graphql` | GET | Render interactive GraphQL documentation with a plain query fallback |
| `/static/*` | ALL | Serve public static assets |
| `/locales/{lang}.json` | GET | Return a localized message catalog |
| `/.well-known/llms.txt` | GET | Return the well-known agent guidance document |
| `/llms.txt` | GET | Return the agent guidance document |
| `/.well-known/security.txt` | GET | Return security contact metadata |
| `/.well-known/pgp-key.asc` | GET | Return the public PGP key when configured |
| `/.well-known/openpgpkey/hu/{hash}` | GET | Return a public OpenPGP key by its fingerprint hash |
| `/.well-known/openpgpkey/policy` | GET | Return OpenPGP key publication policy |
| `/manifest.json` | GET | Return the progressive web app manifest |
| `/sw.js` | GET | Return the service worker script |

### UI components

Project components use the shared CSS catalog's token, naming, layer, direction, and responsive rules. Shared components are listed in AI.md and appear on `/debug/components`; the project components below are also rendered there in both themes and directions.

| Component | Block and elements | Variants | States |
|---|---|---|---|
| Health page | `.page-header`, `.health-footer` | none | stacked page content; responsive status and detail components |
| Health status | `.status-banner`, `.status-icon`, `.status-text`, `.status-ok`, `.status-warning`, `.status-error` | ok, warning, error | each state includes an icon and text; page health reflects current service state |
| Health details | `.info-list`, `.info-label`, `.info-value`, `.stats-grid`, `.feature-list`, `.feature-enabled`, `.feature-disabled` | enabled, disabled | empty and populated values; status is conveyed by text as well as color |
| Contact review | `.contact-review`, `.contact-review-panel`, `.contact-review-email`, `.field-required` | review, required field | fixed, CSS-only review panel with prominent email and edit/confirm controls; required fields identify validation needs in text |
| Contact honeypot | `.honeypot` | hidden | inaccessible to assistive technology and keyboard navigation |
| Content navigation | `.breadcrumb` | none | linked parent and current page context |
| Markdown content | `.markdown-content` | none | long and wrapped content |
| Operator note | `.operator-note` | none | present when operator-provided content exists |
| Passphrase result | `.result-card`, `.copy-value` | generated result | empty before generation and populated after generation; generated passphrases are not logged or retained |
| Passphrase generator | `.form-group`, `.form-group-label`, `.input`, `.btn`, `.btn-primary` | default word count and separator | validates 1–20 words; the homepage submits to `POST /`, and the separate `/generate` page submits to `POST /generate` |
| Search results | `.words-results-grid` | populated | matching words; empty state uses the shared `.empty-state` component |
| Update notice | `.update-notice` | available | hidden until an update is available; status announced to assistive technology |
| Theme preference | `.theme-toggle-form` | light, dark, auto | current theme and next-theme action |
| GraphQL explorer | `.graphiql-mount` | interactive, text-browser link | mounted explorer or a non-JavaScript fallback |
