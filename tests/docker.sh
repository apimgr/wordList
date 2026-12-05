#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_ROOT=$(git rev-parse --show-toplevel)
PROJECT_NAME=$(sed -n '/^project_name:[[:space:]]*/{s///;p;q;}' "$PROJECT_ROOT/IDEA.md" | tr -d '[:space:]')
PROJECT_ORG=$(sed -n '/^project_org:[[:space:]]*/{s///;p;q;}' "$PROJECT_ROOT/IDEA.md" | tr -d '[:space:]')
INTERNAL_NAME=$(sed -n '/^internal_name:[[:space:]]*/{s///;p;q;}' "$PROJECT_ROOT/IDEA.md" | tr -d '[:space:]')
PROJECT_NAME=${PROJECT_NAME:-${PROJECT_ROOT##*/}}
PROJECT_PARENT=${PROJECT_ROOT%/*}
PROJECT_ORG=${PROJECT_ORG:-${PROJECT_PARENT##*/}}
INTERNAL_NAME=${INTERNAL_NAME:-$PROJECT_NAME}
TMP_ROOT=${TMPDIR:-$HOME/.local/tmp}
PROJECT_TMP_DIR=${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}
mkdir -p "$PROJECT_TMP_DIR/runs"
TASK_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")
chmod 700 "$TASK_DIR"
BIN_DIR="$TASK_DIR/bin"
CONTAINER_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
CONTAINER_NAME="${PROJECT_NAME}-${CONTAINER_SUFFIX}"
CONTAINER_ID=
CACHE_CONTAINER_ID=
TEST_NETWORK="${PROJECT_NAME}-${CONTAINER_SUFFIX}-net"
WORDLIST_CACHE_IMAGE=${WORDLIST_CACHE_IMAGE:-valkey/valkey:alpine}
CACHE_OUTAGE_SIGNAL="$TASK_DIR/cache-outage"
CACHE_STOP_WATCHER=

__cleanup() {
  local status=$?
  if [[ -n "$CACHE_STOP_WATCHER" ]] && kill -0 "$CACHE_STOP_WATCHER" 2>/dev/null; then
    kill "$CACHE_STOP_WATCHER" 2>/dev/null || true
    wait "$CACHE_STOP_WATCHER" 2>/dev/null || true
  fi
  if [[ $status -ne 0 && -n "$CONTAINER_ID" ]]; then
    docker logs "$CONTAINER_ID" >&2 || true
  fi
  if [[ -n "$CONTAINER_ID" ]]; then
    docker rm -f "$CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$CACHE_CONTAINER_ID" ]]; then
    docker rm -f "$CACHE_CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  docker network rm "$TEST_NETWORK" >/dev/null 2>&1 || true
  rm -rf -- "$TASK_DIR"
}
trap __cleanup EXIT INT TERM

cd "$PROJECT_ROOT"
GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
DOCKER_MEM=${DOCKER_MEM:-4g}
DOCKER_CPUS=${DOCKER_CPUS:-2}
DOCKER_CPU_SHARES=${DOCKER_CPU_SHARES:-256}
DOCKER_TIMEOUT=${DOCKER_TIMEOUT:-3600}
DOCKER_TMPFS_SIZE=${DOCKER_TMPFS_SIZE:-2g}
mkdir -p "$GO_CACHE" "$GO_BUILD"
VERSION=${VERSION:-$(if [[ -r release.txt ]]; then
  version=$(tr -d '[:space:]' <release.txt)
  if [[ -n "$version" ]]; then printf '%s' "$version"; else git rev-parse --short=7 HEAD; fi
else git rev-parse --short=7 HEAD; fi)}
COMMIT_ID=$(git rev-parse --short=7 HEAD 2>/dev/null || printf 'N/A')
BUILD_EPOCH=$(date -u +%s)
if [[ -f site.txt ]]; then OFFICIAL_SITE=$(<site.txt); else OFFICIAL_SITE=${OFFICIAL_SITE:-}; fi
BUILD_LDFLAGS="-X 'main.Version=$VERSION' -X 'main.CommitID=$COMMIT_ID' -X 'main.BuildEpoch=$BUILD_EPOCH' -X 'main.OfficialSite=$OFFICIAL_SITE'"
BUILD_CONTAINER_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
BUILD_CONTAINER_NAME="${PROJECT_NAME}-${BUILD_CONTAINER_SUFFIX}"
BUILD_LOG="$TASK_DIR/build.log"
echo 'Building integration server and CLI in casjaysdev/go:latest.'
# Container-side variables must expand inside the Go toolchain container.
# shellcheck disable=SC2016
if ! timeout -k 30 "$DOCKER_TIMEOUT" docker run --rm --no-healthcheck --name "$BUILD_CONTAINER_NAME" \
  --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" --cpu-shares="$DOCKER_CPU_SHARES" \
  --tmpfs "/tmp:rw,exec,size=$DOCKER_TMPFS_SIZE" \
  -v "$PROJECT_ROOT:/app" -v "$BIN_DIR:/build" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  -e BUILD_LDFLAGS="$BUILD_LDFLAGS" \
  casjaysdev/go:latest sh -c 'set -eu; go mod download; \
    bash ./scripts/verify-generated-api.sh; \
    GOOS=$(go env GOOS) GOARCH=$(go env GOARCH) go build -buildvcs=false -gcflags "all=-N -l" -ldflags "$BUILD_LDFLAGS" -o /build/wordList ./src; \
    if [ -d src/client ]; then \
      GOOS=$(go env GOOS) GOARCH=$(go env GOARCH) \
        go build -buildvcs=false -gcflags "all=-N -l" \
        -ldflags "$BUILD_LDFLAGS" -o /build/wordList-cli ./src/client; \
    fi' >"$BUILD_LOG" 2>&1; then
  cat "$BUILD_LOG" >&2
  exit 1
fi
if [[ ! -x "$BIN_DIR/wordList" || ! -x "$BIN_DIR/wordList-cli" ]]; then
  printf '%s\n' "The toolchain container did not produce server and client binaries:" >&2
  cat "$BUILD_LOG" >&2
  exit 1
fi
echo 'Integration binaries built; preparing isolated Docker checks.'
timeout -k 30 "${WORDLIST_DOCKER_PULL_TIMEOUT:-900}" docker pull alpine:latest
timeout -k 30 "${WORDLIST_DOCKER_PULL_TIMEOUT:-900}" docker pull "$WORDLIST_CACHE_IMAGE"
docker network create "$TEST_NETWORK" >/dev/null
CACHE_CONTAINER_ID=$(timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run -d --rm \
  --no-healthcheck --name "${CONTAINER_NAME}-cache" --network "$TEST_NETWORK" \
  --network-alias wordlist-cache "$WORDLIST_CACHE_IMAGE" valkey-server --save "" --appendonly no)
CACHE_ADDRESS=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CACHE_CONTAINER_ID")
if [[ -z "$CACHE_ADDRESS" ]]; then
  echo 'The Valkey test container has no network address' >&2
  exit 1
fi
CONTAINER_ID=$(timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run -d --rm \
  --no-healthcheck --name "$CONTAINER_NAME" --network "$TEST_NETWORK" \
  --memory="${DOCKER_MEM:-4g}" --cpus="${DOCKER_CPUS:-2}" \
  --cpu-shares="${DOCKER_CPU_SHARES:-256}" -v "$TASK_DIR:/test-host" \
  -e PROJECT_ORG="$PROJECT_ORG" -e PROJECT_NAME="$PROJECT_NAME" \
  -e INTERNAL_NAME="$INTERNAL_NAME" -e CACHE_OUTAGE_SIGNAL=/test-host/cache-outage \
  -e CACHE_URL="valkey://$CACHE_ADDRESS:6379" \
  alpine:latest sh -c 'sleep 3600')
docker cp "$BIN_DIR/wordList" "$CONTAINER_ID:/usr/local/bin/wordList"
docker cp "$BIN_DIR/wordList-cli" "$CONTAINER_ID:/usr/local/bin/wordList-cli"
docker exec "$CONTAINER_ID" apk add --no-cache bash curl file jq tor i2pd tini tzdata ca-certificates

(
  for _ in $(seq 1 "${DOCKER_TIMEOUT:-3600}"); do
    if [[ -f "$CACHE_OUTAGE_SIGNAL" ]]; then
      docker stop "$CACHE_CONTAINER_ID" >/dev/null
      exit 0
    fi
    sleep 1
  done
) &
CACHE_STOP_WATCHER=$!

echo 'Running binary, API, cache-fallback, and restart checks.'
docker exec "$CONTAINER_ID" sh -ec '
  test_dir=
  __report_server_failure() {
    status=$?
    if test "$status" -ne 0 && test -n "$test_dir" && test -r "$test_dir/server.log"; then
      echo "Server log from failed Docker integration test:" >&2
      sed -E "s/(token[^:]*:).*/\\1 [REDACTED]/I" "$test_dir/server.log" | tail -n 80 >&2
    fi
  }
  trap __report_server_failure EXIT
  curl() {
    local target status
    target=URL_unavailable
    for argument in "$@"; do
      case "$argument" in
        http://*|https://*) target=${argument%%\?*} ;;
      esac
    done
    target=${target%%\?*}
    if command curl --connect-timeout 3 --max-time 15 "$@"; then
      return 0
    else
      status=$?
    fi
    printf "curl request failed (exit %s): %s\n" "$status" "$target" >&2
    return "$status"
  }
  for command in bash curl file jq tor i2pd tini; do command -v "$command" >/dev/null; done
  /usr/local/bin/wordList --version
  /usr/local/bin/wordList --help >/dev/null
  help=$(LC_ALL= LANG=de_DE.UTF-8 /usr/local/bin/wordList --help)
  case "$help" in *"Verwendung: wordList [Optionen]"*) ;; *) echo "server help did not follow LANG" >&2; exit 1 ;; esac
  help=$(LC_ALL= LANG=de_DE.UTF-8 /usr/local/bin/wordList --lang es --help)
  case "$help" in *"Uso: wordList [opciones]"*) ;; *) echo "server --lang did not override LANG" >&2; exit 1 ;; esac
  /usr/local/bin/wordList-cli --version
  /usr/local/bin/wordList-cli --help >/dev/null
  echo "Checking renamed binary"
  cp /usr/local/bin/wordList /usr/local/bin/renamed-wordlist
  /usr/local/bin/renamed-wordlist --help | grep -- renamed-wordlist >/dev/null
  mkdir -p "${TMPDIR:-/tmp}/$PROJECT_ORG"
  test_dir=$(mktemp -d "${TMPDIR:-/tmp}/$PROJECT_ORG/$INTERNAL_NAME-XXXXXX")
  mkdir -p "$test_dir/config/server.d" "$test_dir/data"
  printf "server:\n  tor:\n    expose: false\n  i2p:\n    expose: false\n" >"$test_dir/config/server.d/overlay-exposure.yml"
  # Keep the read-limit window open across deliberate snapshot and restart waits.
  printf "server:\n  rate_limit:\n    read:\n      window: 600\n" >"$test_dir/config/server.d/rate-limit-test.yml"
  chmod 0711 "$test_dir"
  echo "Starting server in $test_dir"
  GOTRACEBACK=all CACHE_URL="$CACHE_URL" I2P_ENABLED=true \
    /usr/local/bin/wordList --debug --config "$test_dir/config" \
    --data "$test_dir/data" --address 127.0.0.1 --port 18080 \
    --mode development >"$test_dir/server.log" 2>&1 &
  echo $! >"$test_dir/server.pid"
  ready=0
  for _ in $(seq 1 30); do
    if curl --fail --silent http://127.0.0.1:18080/api/v1/server/healthz >"$test_dir/health.json"; then ready=1; break; fi
    sleep 1
  done
  if test "$ready" -ne 1; then sed -E "s/(token[^:]*:).*/\\1 [REDACTED]/I" "$test_dir/server.log" | tail -n 40 >&2; fi
  test "$ready" -eq 1
  if ! jq -e "(.status == \"healthy\" or .status == \"degraded\") and
    .checks.database == \"ok\" and .checks.cache == \"ok\" and
    .checks.disk == \"ok\" and .checks.scheduler == \"ok\"" \
    "$test_dir/health.json" >/dev/null; then
    echo "Server health did not report a healthy or optional-degraded status with required checks passing:" >&2
    cat "$test_dir/health.json" >&2
    sed -E "s/(token[^:]*:).*/\\1 [REDACTED]/I" "$test_dir/server.log" | tail -n 40 >&2
    exit 1
  fi
  operator_token=$(awk "/^server:/ {inside=1; next} inside && /^[^ ]/ {inside=0}
    inside && /^    token:/ {sub(/^    token:[[:space:]]*/, \"\");
    gsub(/^\\\"|\\\"$/, \"\"); print; exit}" "$test_dir/config/secrets.yml")
  if test -z "$operator_token"; then
    echo "First-run setup did not create the operator token" >&2
    exit 1
  fi
  if ! grep -Fq "$CACHE_URL" "$test_dir/config/server.yml"; then
    echo "First-run setup did not persist CACHE_URL in server.yml" >&2
    exit 1
  fi
  api_base=http://127.0.0.1:18080/api/v1
  __check_status() {
    expected=$1
    shift
    target=${!#}
    actual=$(curl --silent --output /dev/null --write-out "%{http_code}" --max-time 30 "$@")
    if test "$actual" != "$expected"; then echo "Unexpected HTTP $actual (wanted $expected) for $target" >&2; exit 1; fi
  }
  __check_status 200 "$api_base/count"
  __check_status 200 "$api_base/count.txt"
  __check_status 200 "$api_base/random?count=2"
  __check_status 200 "$api_base/random/2.txt"
  __check_status 200 "$api_base/search/a?limit=5"
  __check_status 200 "$api_base/search/a.txt"
  __check_status 200 "$api_base/words?page=1&per_page=10"
  __check_status 200 "$api_base/words.txt"
  __check_status 200 "$api_base/dice/11111"
  __check_status 200 "$api_base/dice/11111.txt"
  __check_status 200 "$api_base/letters/a"
  __check_status 200 "$api_base/letters/a.txt"
  __check_status 200 "$api_base/lengths/5"
  __check_status 200 "$api_base/lengths/5.txt"
  __check_status 200 "$api_base/stats"
  __check_status 200 "$api_base/letters"
  echo "Checking API routes"
  for endpoint in /server/healthz /server/auth/check /server/about /server/help \
    /server/help/mcp /server/privacy /server/terms /server/contact \
    /server/preferences /server/preferences/sync /server/dpo /server/security \
    /server/swagger; do
    if test "$endpoint" = /server/auth/check; then
      __check_status 200 --header "Authorization: Bearer $operator_token" "$api_base$endpoint"
    else
      __check_status 200 "$api_base$endpoint"
    fi
  done
  __check_status 200 "$api_base/homepage"
  __check_status 200 http://127.0.0.1:18080/api/autodiscover
  __check_status 200 http://127.0.0.1:18080/api/swagger
  __check_status 200 "http://127.0.0.1:18080/api/graphql?query=%7BwordCount%7D"
  __check_status 200 "http://127.0.0.1:18080/api/v1/server/graphql?query=%7BwordCount%7D"
  __check_status 200 "$api_base"
  __check_status 301 "$api_base/"
  echo "Checking response formats"
  if ! curl --fail --silent "$api_base/count.txt" | grep -Eq -- "^[0-9]+$"; then
    echo "count.txt did not return a number" >&2
    exit 1
  fi
  if ! curl --fail --silent --header "Accept: text/plain" "$api_base/count" | grep -Eq -- "^[0-9]+$"; then
    echo "text-negotiated count did not return a number" >&2
    exit 1
  fi
  if ! curl --fail --silent --header "Accept: text/plain" "$api_base/server/healthz" | grep -Eq -- "^status: (healthy|degraded)$"; then
    echo "API health text did not report healthy or optional-degraded status" >&2
    exit 1
  fi
  if ! curl --fail --silent --header "Accept: application/json" \
    "$api_base/words?page=1&per_page=10" | jq -e ".ok == true and (.data.words | length) == 10" >/dev/null; then
    echo "words JSON response did not contain ten words" >&2
    exit 1
  fi
  if ! curl --fail --silent --header "Accept: application/json" "$api_base/passphrase/4" | \
    jq -e ".ok == true and (.data.words | length) == 4 and (.data.passphrase | type == \"string\")" >/dev/null; then
    echo "passphrase JSON response was invalid" >&2
    exit 1
  fi
  if ! curl --fail --silent "$api_base/passphrase/4.txt" | \
    awk -F- "NF == 4 { found=1 } END { if (!found) exit 1 }" >/dev/null; then
    echo "passphrase text response did not contain four hyphen-separated words" >&2
    exit 1
  fi

  echo "Checking all WordList server pages"
  for page in / /generate /search /server/about /server/help /server/help/mcp \
    /server/healthz /server/privacy /server/terms /server/contact /server/dpo \
    /server/security /server/security/policy /server/security/thanks \
    /server/preferences /server/preferences/tokens /server/preferences/sync \
    /server/docs/swagger /server/docs/graphql; do
    echo "Checking server page $page"
    __check_status 200 "http://127.0.0.1:18080$page"
  done
  browser_type=$(curl --silent --show-error --output /dev/null \
    --write-out "%{content_type}" --user-agent "Mozilla/5.0" \
    --header "Accept: text/html" http://127.0.0.1:18080/server/about)
  case "$browser_type" in text/html*) : ;; *) echo "Browser negotiation returned $browser_type" >&2; exit 1 ;; esac
  text_type=$(curl --silent --show-error --output /dev/null --write-out "%{content_type}" --user-agent "curl/8" --header "Accept: text/plain" http://127.0.0.1:18080/server/about)
  case "$text_type" in text/plain*) : ;; *) echo "Text negotiation returned $text_type" >&2; exit 1 ;; esac

  echo "Checking overlay health values"
  overlays_ready=0
  overlay_bootstrap_timeout=${OVERLAY_BOOTSTRAP_TIMEOUT:-600}
  for _ in $(seq 1 "$overlay_bootstrap_timeout"); do
    if curl --fail --silent http://127.0.0.1:18080/api/v1/server/healthz >"$test_dir/health.json" && \
      jq -e ".features.tor.enabled == true and .features.i2p.enabled == true and
        .features.tor.status == \"healthy\" and .features.tor.running == true and
        .features.i2p.status == \"healthy\" and .features.i2p.running == true" \
        "$test_dir/health.json" >/dev/null; then
      overlays_ready=1
      break
    fi
    sleep 1
  done
  if test "$overlays_ready" -ne 1; then
    echo "Tor and I2P did not bootstrap to healthy within ${overlay_bootstrap_timeout}s" >&2
    cat "$test_dir/health.json" >&2
    tail -n 80 "$test_dir/server.log" >&2
    exit 1
  fi
  if jq -e "(.features.tor.hostname | length) == 0 and (.features.i2p.hostname | length) == 0" "$test_dir/health.json" >/dev/null; then
    :
  else
    echo "Unexposed overlay hostnames appeared in health output" >&2
    cat "$test_dir/health.json" >&2
    exit 1
  fi
  if ! curl --fail --silent --header "Accept: application/json" http://127.0.0.1:18080/api/autodiscover >"$test_dir/autodiscover.json" || \
    ! jq -e "has(\"data\") and (.data | has(\"onion\") | not) and (.data | has(\"i2p\") | not)" "$test_dir/autodiscover.json" >/dev/null; then
    echo "Unexposed overlay addresses appeared in autodiscovery" >&2
    cat "$test_dir/autodiscover.json" >&2
    exit 1
  fi
  tor_hostname=$(tr -d "\\r\\n" <"$test_dir/data/tor/site/hostname")
  i2p_hostname=$(tr -d "\\r\\n" <"$test_dir/data/i2p/site/hostname")
  if ! printf "%s\\n" "$tor_hostname" | grep -Eq "^[a-z2-7]{56}\\.onion$"; then
    echo "Tor hostname file is invalid" >&2
    exit 1
  fi
  if ! printf "%s\\n" "$i2p_hostname" | grep -Eq "^[a-z2-7]{52}\\.b32\\.i2p$"; then
    echo "I2P hostname file is invalid" >&2
    exit 1
  fi
  if ! CONFIG_DIR="$test_dir/config" DATA_DIR="$test_dir/data" PORT=18080 \
    /usr/local/bin/wordList --status >"$test_dir/status.txt"; then
    echo "Server --status failed while overlays were healthy" >&2
    exit 1
  fi
  grep -F "Address: $tor_hostname" "$test_dir/status.txt" >/dev/null
  grep -F "Address: $i2p_hostname" "$test_dir/status.txt" >/dev/null

  echo "Checking operator-token and owner-token authentication"
  __check_status 401 http://127.0.0.1:18080/debug/memory
  __check_status 401 --header "Authorization: Bearer adm_invalid" http://127.0.0.1:18080/debug/memory
  __check_status 401 "http://127.0.0.1:18080/debug/memory?token=$operator_token"
  __check_status 200 --header "Authorization: Bearer $operator_token" http://127.0.0.1:18080/debug/memory
  __check_status 500 --header "Authorization: Bearer $operator_token" http://127.0.0.1:18080/debug/error500
  owner_response=$(curl --fail --silent --request POST "$api_base/server/preferences/tokens/primary")
  owner_token=$(printf "%s" "$owner_response" | jq -r ".data.owner_token")
  test -n "$owner_token" && test "$owner_token" != null
  __check_status 200 --header "Authorization: Bearer $owner_token" "$api_base/server/auth/check"
  __check_status 403 --header "Authorization: Bearer $owner_token" http://127.0.0.1:18080/debug/memory
  __check_status 200 --header "Authorization: Bearer $owner_token" "$api_base/server/preferences/tokens"
  linked_request=$(printf "%s" "{\"name\":\"basic-test\"}")
  linked_response=$(curl --fail --silent --request POST \
    --header "Authorization: Bearer $owner_token" \
    --header "Content-Type: application/json" --data "$linked_request" \
    "$api_base/server/preferences/tokens")
  linked_token=$(printf "%s" "$linked_response" | jq -r ".data.linked_token")
  test -n "$linked_token" && test "$linked_token" != null
  __check_status 403 --header "Authorization: Bearer $linked_token" "$api_base/server/preferences/tokens"
  rotate_response=$(curl --fail --silent --request POST --header "Authorization: Bearer $owner_token" "$api_base/server/preferences/tokens/primary/rotate")
  rotated_owner_token=$(printf "%s" "$rotate_response" | jq -r ".data.owner_token")
  test -n "$rotated_owner_token" && test "$rotated_owner_token" != null
  __check_status 401 --header "Authorization: Bearer $owner_token" "$api_base/server/auth/check"
  __check_status 200 --header "Authorization: Bearer $rotated_owner_token" "$api_base/server/auth/check"
  __check_status 200 --header "Authorization: Bearer $linked_token" "$api_base/server/auth/check"
  __check_status 401 --request POST --header "Content-Type: application/json" --data "{}" "$api_base/server/mcp"

  echo "Checking CLI against the running server"
  if ! cli_count=$(WORDLIST_OUTPUT_FORMAT=plain wordList-cli --server http://127.0.0.1:18080 count); then
    echo "CLI count command failed" >&2
    exit 1
  fi
  if test "$cli_count" != 7776; then printf "CLI count returned %s, wanted 7776\\n" "${cli_count-}" >&2; exit 1; fi
  if ! cli_words=$(WORDLIST_OUTPUT_FORMAT=plain wordList-cli --server http://127.0.0.1:18080 list); then
    echo "CLI list command failed" >&2
    exit 1
  fi
  if test -z "$cli_words"; then echo "CLI list returned no words" >&2; exit 1; fi
  if ! cli_phrase=$(WORDLIST_OUTPUT_FORMAT=plain wordList-cli --server http://127.0.0.1:18080 passphrase --words 4); then
    echo "CLI passphrase command failed" >&2
    exit 1
  fi
  if ! printf "%s\\n" "$cli_phrase" | awk -F- "NF == 4 { found=1 } END { if (!found) exit 1 }"; then
    printf "CLI passphrase did not contain four hyphen-separated words: %s\\n" "${cli_phrase-}" >&2
    exit 1
  fi
  if wordList-cli --server http://127.0.0.1:18080 --not-a-command >/dev/null 2>"$test_dir/cli-error"; then echo "Unknown CLI option unexpectedly succeeded" >&2; exit 1; fi
  if ! grep -qi -- "invalid command arguments" "$test_dir/cli-error" || ! grep -qi -- "usage" "$test_dir/cli-error"; then
    echo "Unknown CLI option did not return the expected invalid-arguments usage error:" >&2
    cat "$test_dir/cli-error" >&2
    exit 1
  fi

  echo "Checking Valkey-backed rate limits and persistent fallback"
  test_ip=10.254.254.251
  for attempt in $(seq 1 121); do
    status=$(curl --silent --output /dev/null --write-out "%{http_code}" --header "X-Forwarded-For: $test_ip" http://127.0.0.1:18080/api/v1/count)
    if test "$attempt" -le 120; then expected=200; else expected=429; fi
    if test "$status" != "$expected"; then echo "Valkey rate-limit request $attempt returned $status, wanted $expected" >&2; exit 1; fi
  done
  sleep 31
  touch "$CACHE_OUTAGE_SIGNAL"
  fallback_ready=0
  for _ in $(seq 1 45); do
    if curl --silent http://127.0.0.1:18080/api/v1/server/healthz \
      >"$test_dir/fallback-health.json" && \
      jq -e ".features.cache.fallback == true and .checks.cache == \"ok\"" \
        "$test_dir/fallback-health.json" >/dev/null; then
      fallback_ready=1
      break
    fi
    sleep 1
  done
  if test "$fallback_ready" -ne 1; then echo "External cache outage did not activate the healthy rate-limit fallback" >&2; cat "$test_dir/fallback-health.json" >&2; exit 1; fi
  status=$(curl --silent --output /dev/null --write-out "%{http_code}" --header "X-Forwarded-For: $test_ip" http://127.0.0.1:18080/api/v1/count)
  if test "$status" != 429; then echo "Persisted fallback counter returned $status, wanted 429" >&2; exit 1; fi
  for attempt in $(seq 1 120); do
    status=$(curl --silent --output /dev/null --write-out "%{http_code}" --header "X-Forwarded-For: $test_ip" http://127.0.0.1:18080/api/v1/count)
    if test "$status" != 429; then echo "Fallback rate-limit request $attempt returned $status, wanted 429" >&2; exit 1; fi
  done
  IFS= read -r server_pid <"$test_dir/server.pid"
  echo "Sending SIGTERM to server PID $server_pid"
  kill -TERM "$server_pid"
  server_stopped=0
  for _ in $(seq 1 60); do
    if ! kill -0 "$server_pid" 2>/dev/null; then
      if ! wait "$server_pid"; then
        echo "Server exited unsuccessfully after SIGTERM" >&2
        tail -n 80 "$test_dir/server.log" >&2
        exit 1
      fi
      server_stopped=1
      break
    fi
    sleep 1
  done
  if test "$server_stopped" -ne 1; then
    echo "Server did not finish graceful shutdown within 60 seconds" >&2
    ps -o pid,ppid,stat,args >&2
    echo "Timed-out server PID: $server_pid" >&2
    ps -ef | grep "[w]ordList" >&2 || true
    if kill -ABRT "$server_pid" 2>/dev/null; then sleep 1; fi
    tail -n 300 "$test_dir/server.log" >&2
    exit 1
  fi
  echo "Checking restart restoration while Valkey remains unavailable"
  GOTRACEBACK=all CACHE_URL="$CACHE_URL" I2P_ENABLED=true \
    /usr/local/bin/wordList --debug --config "$test_dir/config" \
    --data "$test_dir/data" --address 127.0.0.1 --port 18080 \
    --mode development >>"$test_dir/server.log" 2>&1 &
  echo $! >"$test_dir/server.pid"
  restarted=0
  for _ in $(seq 1 30); do
    if curl --silent http://127.0.0.1:18080/api/v1/server/healthz \
      >"$test_dir/restarted-health.json" && \
      jq -e ".features.cache.fallback == true and .checks.cache == \"ok\"" \
        "$test_dir/restarted-health.json" >/dev/null; then
      restarted=1
      break
    fi
    sleep 1
  done
  if test "$restarted" -ne 1; then echo "Restart did not restore counters into fallback mode" >&2; cat "$test_dir/restarted-health.json" >&2; exit 1; fi
  status=$(curl --silent --output /dev/null --write-out "%{http_code}" --header "X-Forwarded-For: $test_ip" http://127.0.0.1:18080/api/v1/count)
  if test "$status" != 429; then echo "Restarted fallback counter returned $status, wanted 429" >&2; exit 1; fi
  IFS= read -r server_pid <"$test_dir/server.pid"
  echo "Sending SIGTERM to restarted server PID $server_pid"
  kill -TERM "$server_pid"
  server_stopped=0
  for _ in $(seq 1 60); do
    if ! kill -0 "$server_pid" 2>/dev/null; then
      if ! wait "$server_pid"; then
        echo "Restarted server exited unsuccessfully after SIGTERM" >&2
        tail -n 80 "$test_dir/server.log" >&2
        exit 1
      fi
      server_stopped=1
      break
    fi
    sleep 1
  done
  if test "$server_stopped" -ne 1; then
    echo "Restarted server did not finish graceful shutdown within 60 seconds" >&2
    ps -o pid,ppid,stat,args >&2
    echo "Timed-out restarted server PID: $server_pid" >&2
    ps -ef | grep "[w]ordList" >&2 || true
    if kill -ABRT "$server_pid" 2>/dev/null; then sleep 1; fi
    tail -n 300 "$test_dir/server.log" >&2
    exit 1
  fi
  rm -rf "$test_dir"
'

echo "Basic Docker binary and API tests passed."
