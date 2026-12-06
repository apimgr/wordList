# Project Audit

Started: 2026-12-02

## Pass 4: Documentation
- [x] Replaced the one-row license list with an inventory of 246 shipped Go modules generated from 260 third-party `go-licenses` package records. The scan reports no Unknown or copyleft licenses; three reviewed overrides document licenses that the scanner could not classify.

## Pass 5: Spec Compliance
- [x] PART 12 token audit metadata: issuance uses `details.source = issue`, and primary revocation records `cli|web|api` while preserving request source. Verified by the wrapped full `make test LIBSQL_TESTS=1` and browser-enabled gate on 2026-12-03.
- [x] PART 12 token delivery: signed reveal cookies use a persistent nonce claim, and cleanup removes expired claims. Database and server regressions passed in the wrapped full `make test LIBSQL_TESTS=1` and browser-enabled gate on 2026-12-03.
- [x] Route alignment: removed the legacy `/announcements/dismiss` registration and synchronized IDEA.md with AI.md's `/server/announcements/dismiss` route. Route-drift and server checks passed in the wrapped full gate on 2026-12-03.
- [x] PART 14 API documentation parity: `docs/api.md` lists the security policy/thanks routes and GraphQL schema fields. Strict MkDocs and the wrapped full gate passed on 2026-12-03.
- [x] PART 16 page conformance: consent modal fields and skip-link ordering match the spec; server tests and the three-tier Chromium E2E suite passed in the wrapped gate on 2026-12-03.
- [x] PART 16 contact form: text-browser requests now receive the built-in simple CAPTCHA challenge; a Lynx provider regression and `docs/api.md` describe the behavior. The wrapped `make test E2E=1 LIBSQL_TESTS=1` gate passed on 2026-12-03 at 63.3% coverage, including browser E2E.
- [x] PART 30 server/API error localization: direct error messages use translation keys across the affected server modules and About page. Translation regressions passed in the wrapped full gate on 2026-12-03.
- [x] `.gitignore` now starts with the required timestamp and `ignoredirmessage` lines; `.dockerignore` re-includes `README.md` after `*.md`.
- [x] Created all 13 required `.claude/rules/*.md` summaries and added the required YAML frontmatter to `.claude/memory/MEMORY.md`.
- [x] Removed generated `binaries/` and `site/` output from the checkout.
- [x] Renamed the generic application-mode API and its callers/tests to intent-revealing names; moved the inline comment above its declaration.

Full project verification and remaining AI.md alignment work are tracked in `TODO.AI.md`.

## Pass 6: Final verification
- [x] Wrapped `make test` passed on 2026-12-02 at 62.1% coverage (minimum 60%), including license verification, Go vet, staticcheck, golangci-lint (0 issues), govulncheck, shellcheck/shfmt, GUI tests, and Docker API/page/cache/restart integration.
- [x] Eight-platform `make build` passed for server, CLI, and GUI CLI targets on Linux, macOS, Windows, and FreeBSD for amd64/arm64.
- [x] GraphQL pagination largest-native-int regression passed on amd64 and 386; full Chromium E2E, strict MkDocs, and Incus systemd/OpenRC tiers passed earlier on 2026-12-02.
- [x] `git diff --check` passed; `AI.md` remains unchanged.
- [x] Wrapped `make test E2E=1` passed on 2026-12-02 at 62.3% coverage (minimum 60%), including zero lint findings, no reported vulnerabilities, GUI tests, containerized API/page/cache/restart checks, and the three-tier Chromium suite (206.980 seconds); a later full run is recorded below.
- [x] Wrapped `make test LIBSQL_TESTS=1` passed with remote LibSQL integration checks. The eight-platform debug `make build` and strict MkDocs container build passed after the latest API error/i18n changes.
- [x] API error localization regression tests passed for all tested routes; generic errors replace unrecognized internal details while configured blocklist messages remain verbatim. `git diff --check` passes and `AI.md`/`IDEA.md` remain unchanged.
- [x] GraphQL descriptions use locale keys for query/object types and fields, and schema instances are selected by request language. The wrapped full `make test E2E=1` passed at 62.3% coverage with Chromium E2E (218.497 seconds), and the eight-platform `make build` passed after the GraphQL change; a later full run is recorded below.
- [x] OpenAPI `summary`, `description`, and `x-description` fields, including runtime-added descriptions, now resolve through `swagger.*` keys for all six locales; language-sensitive responses vary by `Accept-Language` and `Cookie`. All six catalogs contain 179 matching keys with zero English-identical values. The wrapped `make test E2E=1` passed at 62.4% coverage with Chromium E2E (210.180 seconds); `make test LIBSQL_TESTS=1`, eight-platform `make build`, strict MkDocs, direct wrapped `golangci-lint` (0 issues), and `git diff --check` passed.
- [x] Follow-up API scan gaps are localized: MCP JSON-RPC fallback errors, Tor range-validation messages, maintenance-mode responses, health maintenance guidance, and health project copy use request-language catalogs. Focused regressions and the latest wrapped `make test E2E=1` passed at 62.4% coverage (Chromium E2E 206.614 seconds); the eight-platform build and remote LibSQL integration gate passed after these changes.
- [x] Maintenance entry and exhausted-recovery emails use customizable embedded templates with translations in all six locales. Known failure reasons are localized and unknown reason codes are not exposed. The wrapped full `make test E2E=1` passed at 62.4% coverage (Chromium E2E 204.266 seconds), the eight-platform build and strict MkDocs passed, and `git diff --check` passed.
- [x] PART 11/17 critical database-integrity alerts follow `events.security_alert` independently of the abuse-only `auto_alert` setting; SMTP regression coverage verifies delivery with abuse alerts disabled.
- [x] PART 11 PGP private-key export records the operator OS user and typed reason with no IP field, even when untrusted `SSH_CLIENT` or `SSH_CONNECTION` values are present, matching AI.md lines 16232 and 16563.
- [x] PART 8 startup URL resolution: `printStartup` no longer uses requestless `BuildURL` host/IP discovery; it uses the configured-origin-only builder, retains `server.baseurl`, and omits startup URLs when `DOMAIN` is unresolved. Focused tests passed in the wrapped full gate.
- [x] PART 32 CLI restore/password prompts, server-mode messages, and PGP sensitive-action prompts use the six locale catalogs with Spanish behavior regressions. Windows user-task lifecycle and system-service detection have command-level tests.
- [x] Final wrapped `make test LIBSQL_TESTS=1 DOCKER_CPUS=4 DOCKER_MEM=8g` passed on 2026-12-03 at 63.3% coverage, including license verification, vet/static analysis, tests, GUI test, Docker API/page/cache/restart checks, and remote libSQL integration. Standalone wrapped lint passed with 0 issues; eight-platform `make build` and Windows service test cross-compilation passed; `git diff --check` passed. Hosted CI and native macOS/Windows runtime checks remain tracked in `TODO.AI.md`.
- [x] Final post-slice verification: wrapped `make test LIBSQL_TESTS=1` passed at 63.4% coverage with remote libSQL, the focused PGP regression passed, standalone wrapped lint reported 0 issues, the eight-platform build and strict MkDocs passed, and `git diff --check` passed. Chromium E2E passed at 63.4% coverage after the page/localization slices; the later code change only removes untrusted IP data from a CLI audit event.

## Pass 7: AI.md update alignment
- [x] Synced the homepage tool to render its functional component directly, added no-JavaScript generation through `/`, and preserved the homepage API model.
- [x] Added the in-memory five-second duplicate POST guard keyed by owner/session or anonymous client address, method, path, and body hash; removed the superseded persistent submit-ID behavior and updated development documentation.
- [x] Added POST/Redirect/GET handling for completed contact submissions, exposed degraded health reasons across JSON, text, and HTML, and implemented accessible submit busy states with submitter-value preservation and BFCache recovery.
- [x] Fixed update-failure email fields across staging, apply, and rollback paths; localized templates include both versions, failure stage, and reason. SMTP, webhook, and audit delivery regressions pass.
- [x] Reconciled the current backlog against existing tests and narrowed it to specific coverage gaps and external runtime/hosted-runner verification. README.md and IDEA.md now describe homepage generation; AI.md remains unchanged.
- [x] Fixed the pre-commit review findings: panic recovery now releases duplicate submissions with the same fallback response, and contact receipt redirects preserve a validated `lang` selection.
- [x] Wrapped `make test E2E=1` passed on 2026-12-06 with zero lint findings, no reported vulnerabilities, GUI tests, API/page/cache/restart checks, 63.5% coverage, and Chromium E2E (209.413 seconds). The post-fix `make build` passed the configured server, CLI, and GUI CLI matrix for Linux, macOS, Windows, and FreeBSD on amd64/arm64; generated OpenAPI and GraphQL snapshots matched. Strict MkDocs passed to `/tmp/wordList-site`.

Remaining platform/provider and hosted-runner verification is tracked in `TODO.AI.md`; template contradictions remain in `TODO.API.md`.
