# Project identity follows IDEA.md, then the repository remote, then the directory.
PROJECT_ROOT := $(shell git rev-parse --show-toplevel 2>/dev/null || pwd)
PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)$$|\1|; s|\.git$$||' || basename "$$(pwd)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$$(dirname "$$(pwd)")")
endif

# The internal name is frozen in IDEA.md after first-time project setup.
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif
PROJECT_URL := $(shell sed -n 's/^repo:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1)

# Local builds use an explicit VERSION override, then non-empty release.txt, then the devel commit id.
VERSION ?= $(shell version=; [ ! -r release.txt ] || version=$$(tr -d '[:space:]' < release.txt); if [ -n "$$version" ]; then echo "$$version"; else git -C '$(CURDIR)' -c safe.directory='$(CURDIR)' rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
COMMIT_ID := $(shell git -C '$(CURDIR)' -c safe.directory='$(CURDIR)' rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
BUILD_EPOCH := $(shell date -u +%s)
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")

# Official site is operational configuration; never infer it from the repository or domain.
OFFICIAL_SITE := $(shell if [ -f site.txt ]; then cat site.txt; else printf '%s' "$${OFFICIAL_SITE:-}"; fi)

# Production linker flags strip symbols; debug flags preserve symbols and source paths.
LDFLAGS := -s -w -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_LDFLAGS := -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_GCFLAGS := all=-N -l

TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
BINDIR = $(PROJECT_TMP_DIR)/go/bin
RELDIR = $(PROJECT_TMP_DIR)/go/release
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build
PLATFORMS ?= linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64,windows/arm64,freebsd/amd64,freebsd/arm64
LOWER_INTERNAL_NAME := $(shell printf '%s' '$(INTERNAL_NAME)' | tr '[:upper:]' '[:lower:]')
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(LOWER_INTERNAL_NAME)
DOCKER_MEM ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
DOCKER_TMPFS_SIZE ?= 2g
COVERAGE_MINIMUM := $(shell sed -n 's/^[[:space:]]*coverage_minimum:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(strip $(COVERAGE_MINIMUM)),)
COVERAGE_MINIMUM := 60
endif

# One bounded, named container prefix is shared by every containerized phase.
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	--tmpfs /tmp:rw,exec,size=$(DOCKER_TMPFS_SIZE) \
	-v $(PWD):/app \
	-v "$(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR)" \
	-v "$(GO_CACHE):/usr/local/share/go/pkg/mod" \
	-v "$(GO_BUILD):/usr/local/share/go/cache" \
	-w /app \
	-e CGO_ENABLED=0 \
	-e GOFLAGS=-buildvcs=false \
	-e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod \
	-e GOCACHE=/usr/local/share/go/cache
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest

.DEFAULT_GOAL := help
.PHONY: build test release docker clean help

# Debug build: keep symbols and source paths, with optimization and inlining disabled.
build: clean
	@mkdir -p "$(BINDIR)" "$(GO_CACHE)" "$(GO_BUILD)"
	@echo "Building debug binaries, version $(VERSION)..."
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c ' \
		set -eu; \
		mkdir -p "$${TMPDIR:-/tmp}/$(PROJECT_ORG)"; \
		GOTMPDIR=$$(mktemp -d "$${TMPDIR:-/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)-XXXXXX"); \
		trap '\''rm -rf "$$GOTMPDIR"'\'' EXIT; \
		export GOTMPDIR; \
		go mod tidy; \
		go mod download; \
		bash ./scripts/verify-generated-api.sh; \
		echo "Building $(PROJECT_NAME) (local platform)..."; \
		GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)" ./src; \
		if [ -d src/client ]; then \
			echo "Building $(PROJECT_NAME)-cli (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-cli" ./src/client; \
			if [ -f src/client/gui_enabled.go ]; then \
				echo "Building $(PROJECT_NAME)-cli-gui (local platform)..."; \
				GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -tags gui -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-cli-gui" ./src/client; \
			fi; \
		fi; \
		if [ -d src/agent ]; then \
			echo "Building $(PROJECT_NAME)-agent (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-agent" ./src/agent; \
		fi; \
		for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do \
			OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; \
			if [ "$$OS" = windows ]; then EXT=.exe; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT" ./src; \
			if [ -d src/client ]; then \
				echo "Building CLI $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT" ./src/client; \
				case "$$OS" in linux|darwin|windows) if [ -f src/client/gui_enabled.go ]; then \
					echo "Building GUI CLI $$OS/$$ARCH..."; \
					GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -tags gui -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-cli-gui-$$OS-$$ARCH$$EXT" ./src/client; \
				fi ;; esac; \
			fi; \
			if [ -d src/agent ]; then \
				echo "Building agent $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT" ./src/agent; \
			fi; \
		done'
	@echo "Build complete: $(BINDIR)/"

# Production release artifacts are rebuilt fresh and never tagged, pushed, or published here.
release:
	@mkdir -p "$(RELDIR)" "$(GO_CACHE)" "$(GO_BUILD)"
	@find "$(RELDIR)" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
	@echo "Building production binaries, version $(VERSION)..."
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c ' \
		set -eu; \
		mkdir -p "$${TMPDIR:-/tmp}/$(PROJECT_ORG)"; \
		GOTMPDIR=$$(mktemp -d "$${TMPDIR:-/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)-XXXXXX"); \
		trap '\''rm -rf "$$GOTMPDIR"'\'' EXIT; \
		export GOTMPDIR; \
		go mod tidy; \
		go mod download; \
		bash ./scripts/verify-generated-api.sh; \
		for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do \
			OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; \
			if [ "$$OS" = windows ]; then EXT=.exe; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT" ./src; \
			if [ -d src/client ]; then \
				echo "Building CLI $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT" ./src/client; \
				case "$$OS" in linux|darwin|windows) if [ -f src/client/gui_enabled.go ]; then \
					echo "Building GUI CLI $$OS/$$ARCH..."; \
					GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -tags gui -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(PROJECT_NAME)-cli-gui-$$OS-$$ARCH$$EXT" ./src/client; \
				fi ;; esac; \
			fi; \
			if [ -d src/agent ]; then \
				echo "Building agent $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT" ./src/agent; \
			fi; \
		done'
	@printf '%s\n' "$(VERSION)" > "$(RELDIR)/version.txt"
	@tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='binaries' --exclude='releases' --exclude='*.tar.gz' -czf "$(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz" .
	@cd "$(RELDIR)" && files="$$(find . -maxdepth 1 -type f ! -name 'sha256.txt' ! -name 'sha512.txt' -printf '%f\n' | sort)" && printf '%s\n' "$$files" | xargs -r sha256sum > sha256.txt && printf '%s\n' "$$files" | xargs -r sha512sum > sha512.txt
	@echo "Release build complete: $(RELDIR)/"

# Build, load, and verify the host-platform image locally; publishing belongs to CI/CD.
docker:
	@echo "Building Docker image $(REGISTRY):$(VERSION)..."
	@docker buildx version >/dev/null 2>&1 || { echo "docker buildx is required" >&2; exit 1; }
	@docker buildx build -f docker/Dockerfile --load \
		--build-arg VERSION="$(VERSION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		-t "$(REGISTRY):$(VERSION)" -t "$(REGISTRY):latest" .
	@TMPDIR="$(PROJECT_TMP_DIR)" ./tests/image-contract.sh "$(REGISTRY):$(VERSION)"
	@echo "Docker build complete: $(REGISTRY):$(VERSION)"

# Run the containerized quality gate and the selected integration checks.
E2E ?= 0
test:
	@mkdir -p "$(GO_CACHE)" "$(GO_BUILD)"
	@echo "Running tests with coverage..."
	@$(GO_DOCKER) sh -c ' \
		set -eu; \
		mkdir -p "$${TMPDIR:-/tmp}/$(PROJECT_ORG)"; \
		COVDIR=$$(mktemp -d "$${TMPDIR:-/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)-XXXXXX"); \
		trap '\''rm -rf "$$COVDIR"'\'' EXIT; \
		GOTMPDIR="$$COVDIR/go-build"; mkdir -p "$$GOTMPDIR"; export GOTMPDIR; \
		go mod download; \
		bash ./tests/license-verifier.sh; \
		bash ./scripts/verify-licenses.sh; \
		bash ./scripts/verify-generated-api.sh; \
		go vet ./...; \
		staticcheck ./...; \
		golangci-lint run; \
		GOMEMLIMIT=4GiB govulncheck ./...; \
		if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh; shfmt -d -i 2 -ci tests/*.sh; fi; \
		mkdir -p "$$COVDIR/data"; \
		TMPDIR="$$COVDIR" GOMAXPROCS=1 go test -p=1 -v -cover ./... -args -test.gocoverdir="$$COVDIR/data"; \
		GOMAXPROCS=1 go test -p=1 -tags gui -run TestGUI ./src/client; \
		go tool covdata textfmt -i="$$COVDIR/data" -o="$$COVDIR/coverage.out"; \
		COVERAGE=$$(go tool cover -func="$$COVDIR/coverage.out" | awk '\''/^total:/ {gsub(/%/, "", $$3); print $$3}'\''); \
		echo "Coverage: $$COVERAGE% (minimum $(COVERAGE_MINIMUM)%)"; \
		awk -v coverage="$$COVERAGE" -v minimum="$(COVERAGE_MINIMUM)" '\''BEGIN { if (coverage + 0 < minimum) exit 1 }'\''; \
		echo "Tests complete - Coverage: $$COVERAGE% (minimum $(COVERAGE_MINIMUM)%) ✓"'
	@if [ "$(E2E)" = "1" ]; then ./tests/run_tests.sh e2e; else ./tests/run_tests.sh; fi

clean:
	@rm -rf "$(BINDIR)" "$(RELDIR)"

help:
	@echo "Targets:"
	@echo "  build    Debug binaries for all platforms to $(BINDIR)/"
	@echo "  test     Lint, vulnerability scan, unit tests, and integration checks (E2E=1 for browser checks)"
	@echo "  release  Production binaries, source archive, and checksums to $(RELDIR)/"
	@echo "  docker   Build and load the host-platform image locally (no push)"
	@echo "  clean    Remove $(BINDIR)/ and $(RELDIR)/"
	@echo "  help     Show this list"
