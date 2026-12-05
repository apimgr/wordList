#!/usr/bin/env bash
# @@License : WTFPL
set -Eeuo pipefail

if (($# > 0)); then
  echo "Usage: $0" >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  echo 'ERROR: docker is unavailable; tests/e2e.sh requires Docker.' >&2
  exit 69
fi

PROJECT_ROOT=$(git rev-parse --show-toplevel)
PROJECT_NAME=$(sed -n '/^project_name:[[:space:]]*/{s///;p;q;}' "$PROJECT_ROOT/IDEA.md" | tr -d '[:space:]')
PROJECT_ORG=$(sed -n '/^project_org:[[:space:]]*/{s///;p;q;}' "$PROJECT_ROOT/IDEA.md" | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n '/^internal_name:[[:space:]]*/{s///;p;q;}' "$PROJECT_ROOT/IDEA.md" | tr -d '[:space:]')
PROJECT_NAME=${PROJECT_NAME:-${PROJECT_ROOT##*/}}
PROJECT_PARENT=${PROJECT_ROOT%/*}
PROJECT_ORG=${PROJECT_ORG:-${PROJECT_PARENT##*/}}
INTERNAL_NAME=${INTERNAL_NAME:-$PROJECT_NAME}
TEMP_ROOT=${TMPDIR:-$HOME/.local/tmp}
PROJECT_TMP_DIR=${PROJECT_TMP_DIR:-$TEMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}
mkdir -p "$PROJECT_TMP_DIR/runs"
TASK_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")
chmod 700 "$TASK_DIR"
BIN_DIR=$TASK_DIR/bin
ARTIFACT_DIR=$TASK_DIR/artifacts
APP_TMP_DIR=$TASK_DIR/app-tmp
OPERATOR_TOKEN_FILE=$TASK_DIR/e2e-operator-token
GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD"
mkdir -m 700 "$ARTIFACT_DIR"
mkdir -m 700 "$APP_TMP_DIR"
chown 65534:65534 "$APP_TMP_DIR"
APP_CONFIG_DIR=$APP_TMP_DIR/wordlist-config
mkdir -m 700 "$APP_CONFIG_DIR"
chown 65534:65534 "$APP_CONFIG_DIR"
umask 077
E2E_OPERATOR_TOKEN=adm_$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
printf 'server:\n  token: %s\n' "$E2E_OPERATOR_TOKEN" >"$APP_CONFIG_DIR/secrets.yml"
printf '%s\n' "$E2E_OPERATOR_TOKEN" >"$OPERATOR_TOKEN_FILE"
chown 65534:65534 "$APP_CONFIG_DIR/secrets.yml"
cat >"$APP_CONFIG_DIR/server.yml" <<'YAML'
server:
  rate_limit:
    read: {requests: 1000000, window: 60}
    write: {requests: 1000000, window: 60}
    health: {requests: 1000000, window: 60}
    global_burst: 1000000
    strict: {requests: 1000000, window: 900}
    auth_failures: {requests: 1000000, window: 900}
  geoip:
    enabled: false
  security:
    blocklists:
      enabled: false
  scheduler:
    tasks:
      cve_update: {enabled: false}
      geoip_update: {enabled: false}
      blocklist_update: {enabled: false}
      ssl_renewal: {enabled: false}
      update_check: {enabled: false}
      keyserver_retry: {enabled: false}
YAML
chown 65534:65534 "$APP_CONFIG_DIR/server.yml"
unset E2E_OPERATOR_TOKEN
SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
NETWORK=${PROJECT_NAME}-e2e-net-$SUFFIX
APP_CONTAINER=${PROJECT_NAME}-e2e-app-$SUFFIX
CHROME_CONTAINER=${PROJECT_NAME}-e2e-chrome-$SUFFIX
GO_CONTAINER=${PROJECT_NAME}-e2e-go-$SUFFIX
E2E_HOST=wordlist.localhost
SUBNET_OCTET=$(od -An -N1 -tu1 /dev/urandom | tr -d ' ')
SUBNET_OCTET=$((SUBNET_OCTET % 200 + 40))
SUBNET=10.250.$SUBNET_OCTET.0/24
CHROME_IP=10.250.$SUBNET_OCTET.10
APP_IP=10.250.$SUBNET_OCTET.11
CREATED_NETWORK=0
CREATED_APP=0
CREATED_CHROME=0

__cleanup() {
  local status=$?
  if ((status != 0)); then
    if ((CREATED_APP)); then
      docker inspect --format 'app state={{.State.Status}} exit={{.State.ExitCode}} ' \
        'oom={{.State.OOMKilled}} error={{.State.Error}} ' \
        'entrypoint={{json .Config.Entrypoint}} cmd={{json .Config.Cmd}} ' \
        'networks={{json .NetworkSettings.Networks}}' \
        "$APP_CONTAINER" >&2 2>/dev/null || true
    fi
    if ((CREATED_APP)) && docker cp "$APP_CONTAINER:/tmp/wordlist-data" "$TASK_DIR/data-snapshot" >/dev/null 2>&1; then
      find "$TASK_DIR/data-snapshot" -type f -printf 'app data artifact: %P (%s bytes)\n' >&2
    fi
    if ((CREATED_CHROME)); then
      docker inspect --format 'Chromium state={{.State.Status}} exit={{.State.ExitCode}} ' \
        'oom={{.State.OOMKilled}} error={{.State.Error}} ' \
        'entrypoint={{json .Config.Entrypoint}} cmd={{json .Config.Cmd}} ' \
        'networks={{json .NetworkSettings.Networks}}' \
        "$CHROME_CONTAINER" >&2 2>/dev/null || true
    fi
    printf 'E2E failed with status %s; diagnostics are retained in %s.\n' "$status" "$TASK_DIR" >&2
  fi
  if ((CREATED_APP)); then docker rm -f "$APP_CONTAINER" >/dev/null 2>&1 || true; fi
  if ((CREATED_CHROME)); then docker rm -f "$CHROME_CONTAINER" >/dev/null 2>&1 || true; fi
  if ((CREATED_NETWORK)); then docker network rm "$NETWORK" >/dev/null 2>&1 || true; fi
  if ((status == 0)); then rm -rf -- "$TASK_DIR"; fi
}
trap __cleanup EXIT INT TERM

cd "$PROJECT_ROOT"
echo 'Building host-platform server and CLI binaries in the Go toolchain container.'
BUILD_CONTAINER=${PROJECT_NAME}-e2e-build-$SUFFIX
# shellcheck disable=SC2016
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck --name "$BUILD_CONTAINER" \
  --memory="${DOCKER_MEM:-4g}" --cpus="${DOCKER_CPUS:-2}" --tmpfs /tmp:rw,exec,size=2g \
  -v "$PROJECT_ROOT:/app" -v "$BIN_DIR:/build-output" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" -e PROJECT_ORG="$PROJECT_ORG" -e INTERNAL_NAME="$INTERNAL_NAME" \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  casjaysdev/go:latest sh -c 'set -eu; \
    mkdir -p "${TMPDIR:-/tmp}/$PROJECT_ORG"; \
    GOTMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/$PROJECT_ORG/$INTERNAL_NAME-XXXXXX"); \
    export GOTMPDIR; \
    go mod download; \
    go build -buildvcs=false -gcflags "all=-N -l" -o /build-output/wordList ./src; \
    go build -buildvcs=false -gcflags "all=-N -l" -o /build-output/wordList-cli ./src/client'
if [[ -z "$BIN_DIR" || ! -x "$BIN_DIR/wordList" || ! -x "$BIN_DIR/wordList-cli" ]]; then
  printf 'ERROR: the Go toolchain container did not produce server and client binaries.\n' >&2
  exit 1
fi

timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker network create --internal --subnet "$SUBNET" --label "project=$PROJECT_NAME" "$NETWORK" >/dev/null
CREATED_NETWORK=1
echo 'Starting the isolated headless Chromium sidecar.'
timeout -k 30 "${WORDLIST_DOCKER_PULL_TIMEOUT:-900}" docker pull chromedp/headless-shell:latest >/dev/null
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run -d --no-healthcheck \
  --name "$CHROME_CONTAINER" --network "$NETWORK" --ip "$CHROME_IP" \
  --network-alias wordlist-chrome --memory="${DOCKER_MEM:-4g}" \
  --cpus="${DOCKER_CPUS:-2}" --shm-size="${CHROME_SHM_SIZE:-2g}" \
  --entrypoint /bin/bash chromedp/headless-shell:latest \
  -c 'socat TCP4-LISTEN:9222,fork TCP4:127.0.0.1:9223 & exec /headless-shell/headless-shell --no-sandbox --use-gl=angle --use-angle=swiftshader --remote-debugging-address=0.0.0.0 --remote-debugging-port=9223 --user-data-dir=/tmp/wordlist-e2e-chrome "$@"' \
  wordlist-chrome "--host-resolver-rules=MAP $E2E_HOST $APP_IP" >/dev/null
CREATED_CHROME=1
echo 'Starting a fresh debug-enabled WordList server with external SMTP autodetection disabled.'
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run -d --no-healthcheck \
  --name "$APP_CONTAINER" --network "$NETWORK" --ip "$APP_IP" \
  --network-alias wordlist-app --network-alias "$E2E_HOST" --user 65534:65534 \
  --memory="${DOCKER_MEM:-4g}" --cpus="${DOCKER_CPUS:-2}" \
  -e HOME=/tmp -e DATABASE_DIR=/tmp/wordlist-data/db -e SMTP_HOST= \
  -e DOMAIN="$APP_IP,$E2E_HOST" -e container=docker -e INVOCATION_ID= -e RC_SVCNAME= \
  -v "$APP_TMP_DIR:/tmp" -v "$BIN_DIR/wordList:/usr/local/bin/wordList:ro" \
  --entrypoint /usr/local/bin/wordList casjaysdev/go:latest \
  --config /tmp/wordlist-config --data /tmp/wordlist-data \
  --cache /tmp/wordlist-cache --log /tmp/wordlist-log \
  --backup /tmp/wordlist-backup --address 0.0.0.0 --port 64817 \
  --mode development --debug >/dev/null
CREATED_APP=1

echo 'Running SSR, no-JavaScript, and full-browser tiers in the Go container.'
# The Go test filter expands inside the isolated container.
E2E_TEST_LOG=$ARTIFACT_DIR/go-test.log
# shellcheck disable=SC2016
if timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "$GO_CONTAINER" --network "$NETWORK" --memory="${DOCKER_MEM:-4g}" \
  --cpus="${DOCKER_CPUS:-2}" -v "$PROJECT_ROOT:/app" \
  -v "$BIN_DIR/wordList:/usr/local/bin/wordList:ro" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD:/usr/local/share/go/cache" -v "$ARTIFACT_DIR:/artifacts" \
  -v "$OPERATOR_TOKEN_FILE:/run/secrets/wordlist-e2e-operator-token:ro" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e E2E_OPERATOR_TOKEN_FILE=/run/secrets/wordlist-e2e-operator-token \
  -e E2E_BASE_URL="http://$APP_IP:64817" \
  -e E2E_BROWSER_BASE_URL="http://$E2E_HOST:64817" \
  -e E2E_CHROME_URL="ws://$CHROME_IP:9222" -e E2E_ARTIFACTS=/artifacts \
  -e WORDLIST_E2E_READY_TIMEOUT="${WORDLIST_E2E_READY_TIMEOUT:-90s}" \
  -e WORDLIST_E2E_TEST_RUN="${WORDLIST_E2E_TEST_RUN:-.}" casjaysdev/go:latest \
  sh -c 'go test -tags=e2e -count=1 -timeout=25m -run "$WORDLIST_E2E_TEST_RUN" ./tests/e2e/...' >"$E2E_TEST_LOG" 2>&1; then
  tail -n 5 "$E2E_TEST_LOG"
else
  status=$?
  rg '^--- FAIL:|^FAIL([[:space:]]|$)|^panic:' "$E2E_TEST_LOG" | tail -n 40 >&2 || true
  exit "$status"
fi
echo 'Browser E2E tiers passed.'
