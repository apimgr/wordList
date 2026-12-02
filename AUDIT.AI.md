# Project Audit

Started: 2026-12-02

## Pass 4: Documentation
- [x] Replaced the one-row license list with an inventory of 246 shipped Go modules generated from 260 third-party `go-licenses` package records. The scan reports no Unknown or copyleft licenses; three reviewed overrides document licenses that the scanner could not classify.

## Pass 5: Spec Compliance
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
