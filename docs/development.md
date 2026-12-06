# Development

## Prerequisites

Docker is required for Go builds and tests. The project uses `casjaysdev/go:latest` and does not require a Go toolchain on the host.

## Build

```sh
make help
make build
make test
make release
make docker
make clean
make test E2E=1
```

`make build` creates debug binaries for the host and configured platform matrix in `$PROJECT_TMP_DIR/go/bin/`. It preserves debugging information and disables optimization and inlining. `make docker` builds and loads a host-platform image locally, verifies its required tools, and waits for healthy Tor bootstrap; it does not push or publish an image. CI/CD handles publishing. `make release` creates production binaries, a source archive, and checksums in `$PROJECT_TMP_DIR/go/release/`; it does not tag, push, or publish a release. Use `make clean` to remove those project-scoped temporary outputs.

The server and CLI version output includes the version, short commit ID, and localized build time. `BuildEpoch` is the single embedded timestamp; the server derives its RFC 3339 `BuildDate` at startup for machine-readable health and API output. An unconfigured development build reports `devel`, `N/A`, and `Built: N/A`.

Build and test workflows generate OpenAPI and GraphQL candidates under `$PROJECT_TMP_DIR/runs/{run-id}/generated-api/` and compare them with the committed snapshots. Drift fails the check without modifying the checkout. To intentionally update snapshots after changing API annotations, run `go run ./src/swagger/cmd/openapi-gen -output src/swagger/openapi.json`, then `go run ./src/graphql/cmd/schema-gen -input src/swagger/openapi.json -output src/graphql/schema.graphql` inside the documented Go container. Route drift tests compare both generated contracts with the router and the AI.md/IDEA.md inventories.

All Go build and test tooling runs in the `casjaysdev/go:latest` container through the Makefile; a host Go installation is not required.

The container resource limits are configurable with `DOCKER_MEM`, `DOCKER_CPUS`, `DOCKER_CPU_SHARES`, and `DOCKER_TIMEOUT`. `DOCKER_TMPFS_SIZE` sets the container's temporary workspace size for Go compilation. For example, use `make build DOCKER_MEM=12g DOCKER_TMPFS_SIZE=8g` when the default temporary workspace is too small.

## Run and test

Run the server binary produced by `make build`. Root `--help` accepts `--lang CODE` and otherwise follows `LC_ALL`, `LANG`, then English without loading configuration. Translated status and service-management output follows `--lang`, `server.i18n.default_language`, `LC_ALL`, `LANG`, then English. Server boolean flags accept the shared truthy and falsey vocabulary in both `--flag=value` and `--flag value` forms. The Makefile exposes only AI.md's six targets; `make test` runs the license verifier and its behavior tests, Go vet, staticcheck, golangci-lint, govulncheck, ShellCheck, shfmt, Go package tests with the configured minimum 60% coverage, and the basic binary/API checks in `tests/run_tests.sh`. CI workflow validation runs directly in the workflow's toolchain container.

Shared presentation helpers in `src/common/format` render localized durations, binary sizes, grouped counts, and user-facing timestamps using each locale's `format.datetime` layout and explicit IANA timezone. The server uses UTC for Tor requests and `TZ` (default `America/New_York`) otherwise; CLI output uses the selected CLI language and configured timezone. Human-readable pages use these helpers; machine-readable API responses preserve RFC 3339 values.

Server-rendered pages detect Lynx, w3m, Links, ELinks, Browsh, Carbonyl, and NetSurf user agents and serve a separate no-JavaScript layout with ordinary navigation and form submissions. Non-interactive HTTP tools receive a readable text conversion by default, including when they send `Accept: */*`; an explicit `Accept: text/html` keeps the HTML page. Responses vary on `User-Agent` so shared caches do not mix browser layouts.

State-changing server-rendered POST forms include a `submit_id` signed with HMAC and valid for 24 hours, bound to the CSRF session. The server stores the identifier as a SHA-256 digest and encrypts the saved outcome with the configured encryption key. Repeated submissions replay the outcome without repeating the action. In-flight duplicates wait for completion and return `409` if processing exceeds the wait. Contact review and edit steps do not commit state and remain repeatable; final contact confirmation redirects to the receipt page. Passphrase generation is non-persistent and does not use a submit ID. `app.js` shows a busy state, preserves the submit button's width and submitted name/value, and blocks repeated submits while the request is active. The same forms work without JavaScript.

The basic binary and HTTP API checks run in Docker:

```sh
./tests/run_tests.sh
```

`tests/run_tests.sh` runs the basic binary and HTTP API checks. The script exercises public JSON and text endpoints, API documentation and GraphQL routes, server information pages, content negotiation, overlay health, operator and owner token behavior, and CLI commands in a disposable Docker container. It starts the server with an empty configuration directory to check first-run configuration generation while `CACHE_URL` points to a disposable Valkey service. The suite verifies that rotating a cached primary token invalidates the old token without invalidating linked tokens. It also verifies rate limits with Valkey, then stops Valkey to check that persisted counters remain enforced by the fallback through a server restart. Overall health may be `healthy` or `degraded` when an optional GeoIP database is missing, while the core database, cache, disk, and scheduler checks must pass. Passphrases generated during checks remain in the test process. Temporary files and containers are removed when the script exits. Run `make test E2E=1` on demand for the standalone SSR, no-JavaScript, and full-browser checks in isolated containers; these browser checks do not run as part of `make test`. Run `./tests/incus.sh systemd` or `./tests/incus.sh openrc` for the respective init-system service checks. The systemd tier also covers user-service install, disable, re-enable, and uninstall lifecycle.

Set `WORDLIST_E2E_TEST_RUN` to a Go test-name regular expression to filter the browser suite; it defaults to `.` and runs all E2E tests. Set `WORDLIST_E2E_READY_TIMEOUT` to change the app and Chromium readiness timeout; it defaults to `90s`.

Run `make test LIBSQL_TESTS=1` through the standard test gate to include the remote-driver integration check against an isolated local sqld container. It verifies namespaced schema creation, both connection handles, application secrets, scheduler state, rate-limit counters, owner-token persistence, and installation-secret initialization; its temporary network, container, and files are removed when it exits. Run `./tests/incus.sh systemd` or `./tests/incus.sh openrc` for the corresponding isolated service lifecycle integration tier.

## Project layout

- `src/server/` contains the HTTP server, templates, static assets, and OpenAPI document.
- `src/words/` contains word lookup and secure passphrase generation.
- `src/config/` and `src/paths/` manage configuration and OS-specific paths.
- `src/client/` contains the companion CLI.
- `docker/` contains Docker and Compose definitions.

## Code changes

Keep API documentation, rendered pages, README, and this documentation aligned with the routes and behavior actually implemented. Do not log generated passphrases or use a non-cryptographic random source for them.
