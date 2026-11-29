# Development

## Prerequisites

Docker is required for Go builds and tests. The project uses `casjaysdev/go:latest` and does not require a Go toolchain on the host.

## Build

```sh
make help
make build
make format
make lint
make test
make test-e2e
make docker
```

`make build` creates debug binaries for the host and configured platform matrix in `$PROJECT_TMP_DIR/go/bin/`. It preserves debugging information and disables optimization and inlining. `make docker` builds and loads a host-platform image locally; it does not push or publish an image. CI/CD handles publishing. `make release` creates production binaries, a source archive, and checksums in `$PROJECT_TMP_DIR/go/release/`; it does not tag, push, or publish a release. Use `make clean` to remove those project-scoped temporary outputs.

Build and test workflows regenerate the embedded OpenAPI JSON with `go generate ./src/swagger` before compiling. The generated document is checked against the router and the AI.md/IDEA.md route inventories by the route-drift tests.

All Go build and test tooling runs in the `casjaysdev/go:latest` container through the Makefile; a host Go installation is not required.

The container resource limits are configurable with `DOCKER_MEM`, `DOCKER_CPUS`, `DOCKER_CPU_SHARES`, and `DOCKER_TIMEOUT`. `DOCKER_TMPFS_SIZE` sets the container's temporary workspace size for Go compilation. For example, use `make build DOCKER_MEM=12g DOCKER_TMPFS_SIZE=8g` when the default temporary workspace is too small.

## Run and test

Run the server binary produced by `make build`. `make format` runs gofmt over Go source and tests inside the project container. `make lint` runs Go vet, staticcheck, golangci-lint, govulncheck, ShellCheck, shfmt, and actionlint over GitHub Actions workflows. `make test` runs the Go and shell quality checks, Go package tests with the configured minimum 60% coverage, and the basic binary/API checks in `tests/run_tests.sh`.

Shared presentation helpers in `src/common/format` render localized durations, binary sizes, and grouped counts, plus user-facing timestamps with a zero-padded day and timezone. Human-readable pages use these helpers; machine-readable API responses preserve raw values.

Server-rendered pages detect Lynx, w3m, Links, ELinks, Browsh, Carbonyl, and NetSurf user agents and serve a separate no-JavaScript layout with ordinary navigation and form submissions. Non-interactive HTTP tools receive a readable text conversion by default, including when they send `Accept: */*`; an explicit `Accept: text/html` keeps the HTML page. Responses vary on `User-Agent` so shared caches do not mix browser layouts.

The basic binary and HTTP API checks run in Docker:

```sh
./tests/run_tests.sh
```

`tests/run_tests.sh` runs the basic binary and HTTP API checks. The script exercises public JSON and text endpoints, API documentation and GraphQL routes, server information pages, content negotiation, overlay health, operator and owner token behavior, and CLI commands in a disposable Docker container. It starts the server with an empty configuration directory to check first-run configuration generation while `CACHE_URL` points to a disposable Valkey service. The suite verifies that rotating a cached primary token invalidates the old token without invalidating linked tokens. It also verifies rate limits with Valkey, then stops Valkey to check that persisted counters remain enforced by the fallback through a server restart. Overall health may be `healthy` or `degraded` when an optional GeoIP database is missing, while the core database, cache, disk, and scheduler checks must pass. Passphrases generated during checks remain in the test process. Temporary files and containers are removed when the script exits. `make test-e2e` explicitly runs the standalone SSR, no-JavaScript, and full-browser checks in isolated containers; these browser checks do not run as part of `make test`. `./tests/incus.sh` runs systemd/OpenRC service checks; `INCUS_MODE=systemd` or `INCUS_MODE=openrc` selects an init system. Set `E2E_TEST_RUN` to a Go test-name regular expression to filter the browser suite; it defaults to `.` and runs all E2E tests.

## Project layout

- `src/server/` contains the HTTP server, templates, static assets, and OpenAPI document.
- `src/words/` contains word lookup and secure passphrase generation.
- `src/config/` and `src/paths/` manage configuration and OS-specific paths.
- `src/client/` contains the companion CLI.
- `docker/` contains Docker and Compose definitions.

## Code changes

Keep API documentation, rendered pages, README, and this documentation aligned with the routes and behavior actually implemented. Do not log generated passphrases or use a non-cryptographic random source for them.
