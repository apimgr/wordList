#!/usr/bin/env bash
# @@License : WTFPL
set -Eeuo pipefail

__usage() { printf 'Usage: %s [systemd|openrc|all]\n' "$0" >&2; }
if (($# > 1)); then
  __usage
  exit 2
fi
MODE=${1:-${INCUS_MODE:-all}}
case "$MODE" in
  systemd | openrc) MODES=$MODE ;;
  all) MODES='systemd openrc' ;;
  *)
    __usage
    exit 2
    ;;
esac
if ! command -v incus >/dev/null 2>&1; then
  echo 'ERROR: incus is unavailable; install Incus to run the full-app check.' >&2
  exit 69
fi
if ! command -v docker >/dev/null 2>&1; then
  echo 'ERROR: docker is unavailable; tests/incus.sh builds with casjaysdev/go:latest.' >&2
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
TMP_ROOT=${TMPDIR:-$HOME/.local/tmp}
PROJECT_TMP_DIR=${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}
mkdir -p "$PROJECT_TMP_DIR/runs"
TASK_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")
chmod 700 "$TASK_DIR"
BIN_DIR=$TASK_DIR/binaries
GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
DOCKER_MEM=${DOCKER_MEM:-4g}
DOCKER_CPUS=${DOCKER_CPUS:-2}
DOCKER_CPU_SHARES=${DOCKER_CPU_SHARES:-256}
DOCKER_TIMEOUT=${DOCKER_TIMEOUT:-3600}
DOCKER_TMPFS_SIZE=${DOCKER_TMPFS_SIZE:-2g}
mkdir -p "$GO_CACHE" "$GO_BUILD" "$BIN_DIR"
SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
INSTANCE_PREFIX=${PROJECT_NAME}-${SUFFIX}
TEST_NETWORK=${PROJECT_NAME:0:5}-${SUFFIX}
INSTANCES=()
NETWORK_CREATED=0
INCUS_CPUS=${INCUS_CPUS:-2}
INCUS_MEM=${INCUS_MEM:-4GiB}
INCUS_OP_TIMEOUT=${INCUS_OP_TIMEOUT:-60}
INCUS_INSTALL_TIMEOUT=${INCUS_INSTALL_TIMEOUT:-900}
INCUS_RUN_TIMEOUT=${INCUS_RUN_TIMEOUT:-3600}
INCUS_IMAGE_SYSTEMD=${INCUS_IMAGE_SYSTEMD:-images:debian/trixie}
INCUS_IMAGE_OPENRC=${INCUS_IMAGE_OPENRC:-images:alpine/3.25}

__cleanup() {
  local status=$?
  local instance
  for instance in "${INSTANCES[@]}"; do
    if ((status != 0)); then
      timeout 30 incus exec "$instance" -- journalctl -u wordList --no-pager -n 100 >&2 2>/dev/null || true
      incus info "$instance" >&2 2>/dev/null || true
      if [[ ${KEEP_INCUS_ON_FAILURE:-0} == 1 ]]; then
        printf 'Preserving failed Incus instance for inspection: %s\n' "$instance" >&2
        continue
      fi
    fi
    incus delete "$instance" --force >/dev/null 2>&1 || true
  done
  if ((NETWORK_CREATED)); then
    incus network delete "$TEST_NETWORK" >/dev/null 2>&1 || true
  fi
  if ((status != 0)); then
    printf 'Incus checks failed with status %s.\n' "$status" >&2
  fi
  rm -rf -- "$TASK_DIR"
}
trap __cleanup EXIT INT TERM

cd "$PROJECT_ROOT"
incus network create "$TEST_NETWORK"
NETWORK_CREATED=1
echo 'Building host-platform server and CLI with casjaysdev/go:latest.'
VERSION=${VERSION:-$(if [[ -r release.txt ]]; then
  version=$(tr -d '[:space:]' <release.txt)
  if [[ -n "$version" ]]; then printf '%s' "$version"; else git rev-parse --short=7 HEAD; fi
else git rev-parse --short=7 HEAD; fi)}
COMMIT_ID=$(git rev-parse --short=7 HEAD 2>/dev/null || printf 'N/A')
BUILD_EPOCH=$(date -u +%s)
if [[ -f site.txt ]]; then OFFICIAL_SITE=$(cat site.txt); else OFFICIAL_SITE=${OFFICIAL_SITE:-}; fi
BUILD_LDFLAGS="-X 'main.Version=$VERSION' -X 'main.CommitID=$COMMIT_ID' -X 'main.BuildEpoch=$BUILD_EPOCH' -X 'main.OfficialSite=$OFFICIAL_SITE'"
BUILD_CONTAINER_NAME=${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
BUILD_LOG=$TASK_DIR/build.log
# Build only the host-platform server and client with the project debug flags.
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
  printf 'Toolchain container did not produce server and client binaries.\n' >&2
  cat "$BUILD_LOG" >&2
  exit 1
fi
for binary in "$BIN_DIR/wordList" "$BIN_DIR/wordList-cli"; do
  if [[ ! -x "$binary" ]]; then
    printf 'ERROR: required binary was not built: %s\n' "$binary" >&2
    exit 1
  fi
done

__remote_test() {
  local instance=$1 init_mode=$2
  timeout "$INCUS_RUN_TIMEOUT" incus exec "$instance" -- env INIT_MODE="$init_mode" bash -s <<'REMOTE'
set -Eeuo pipefail
FAILURES=0
__pass() { printf 'PASS: %s\n' "$1"; }
__fail() { printf 'FAIL: %s\n' "$1" >&2; FAILURES=$((FAILURES + 1)); }
__check() { local description=$1; shift; if "$@" >/dev/null 2>&1; then __pass "$description"; else __fail "$description"; fi; }
__wait_for() { local seconds=$1; shift; local end=$((SECONDS + seconds)); until "$@" >/dev/null 2>&1; do (( SECONDS < end )) || return 1; sleep 1; done; }
api_root=http://127.0.0.1
config=/etc/apimgr/wordList/server.yml
service=wordList
if [[ "$INIT_MODE" == systemd ]]; then
  unit=/etc/systemd/system/wordList.service
  __active() { systemctl is-active --quiet "$service"; }
  __enabled() { systemctl is-enabled --quiet "$service"; }
  __pid() { systemctl show -p MainPID --value "$service"; }
else
  unit=/etc/init.d/wordList
  __active() { rc-service "$service" status 2>&1 | grep -- 'started' >/dev/null; }
  __enabled() { rc-update show default | grep -w -- "$service" >/dev/null; }
  __pid() { cat /var/run/apimgr/wordList/wordList.pid; }
fi
__port() { awk '/^server:/ { s=1; next } /^[^[:space:]#]/ { s=0 } s && /^    port:/ { v=$2; gsub(/[^0-9]/,"",v); print v; exit }' "$config"; }
__base() { printf 'http://127.0.0.1:%s' "$(__port)"; }
__health() { curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$(__base)/api/v1/server/healthz"; }
__health_up() { __health | jq -e '(.status == "healthy" or .status == "degraded") and .checks.database == "ok" and .checks.data_wordlist == "ok"' >/dev/null; }
__health_down() { ! curl -q -LSsf --max-time 3 "$(__base)/api/v1/server/healthz" >/dev/null; }

__check 'server binary runs --version' /usr/local/bin/wordList --version
__check 'server binary runs --help' /usr/local/bin/wordList --help
__check 'client binary runs --version' /usr/local/bin/wordList-cli --version
__check 'client binary runs --help' /usr/local/bin/wordList-cli --help
cp /usr/local/bin/wordList /tmp/renamed-wordlist
chmod 0755 /tmp/renamed-wordlist
if /tmp/renamed-wordlist --help 2>&1 | grep -- 'renamed-wordlist' >/dev/null; then
  __pass 'renamed server help uses executable name'
else
  __fail 'renamed server help uses executable name'
fi

echo "Installing $INIT_MODE service."
mkdir -p /etc/apimgr/wordList/server.d
cat >/etc/apimgr/wordList/server.d/00-test-listen-port.yml <<'YAML'
server:
  port: "18080"
  rate_limit:
    write:
      requests: 1
      window: 60
  security:
    abuse_detection:
      request_flood:
        multiplier: 2
        window: 60s
        block_duration: 1h
      auto_block_ip: true
YAML
chmod 0600 /etc/apimgr/wordList/server.d/00-test-listen-port.yml
/usr/local/bin/wordList --service --install
__check 'service unit installed' test -f "$unit"
__check 'service enabled' __enabled
__check 'service starts' __wait_for 60 __active
__check 'core health is available after installation' __wait_for 90 __health_up
OLD_PID=$(__pid)
if ! /usr/local/bin/wordList --service restart; then
  if [[ "$INIT_MODE" == openrc ]]; then
    rc-service "$service" status >&2 || true
    sed -E 's/(Initial operator token[^:]*: ).*/\1[redacted]/' /var/log/apimgr/wordList/error.log /var/log/apimgr/wordList/server.log >&2 2>/dev/null || true
  fi
  exit 1
fi
__check 'service restarts' __wait_for 60 __active
__check 'core health is available after restart' __wait_for 90 __health_up
__check 'restart replaces process' test "$(__pid)" != "$OLD_PID"
/usr/local/bin/wordList --service stop
__stopped() { ! __active; }
__check 'service stops' __wait_for 60 __stopped
__check 'health fails while the service is stopped' __health_down
/usr/local/bin/wordList --service start
__check 'service starts again' __wait_for 60 __active
__check 'core health is available after start' __wait_for 90 __health_up

echo 'Testing API, browser routes, content negotiation and CLI/server integration.'
for route in / /generate /search?q=entail /server/about /server/help /server/privacy \
  /server/terms /server/contact /server/dpo /server/security /server/preferences \
  /server/healthz /server/docs/swagger /server/docs/graphql; do
  code=$(curl -q -LSs -o /dev/null -w '%{http_code}' -H 'Accept: text/html' "$(__base)$route") || code=000
  if [[ "$code" == 200 ]]; then __pass "HTML route $route"; else __fail "HTML route $route returned $code"; fi
  code=$(curl -q -LSs -o /dev/null -w '%{http_code}' -H 'Accept: text/plain' "$(__base)$route") || code=000
  if [[ "$code" == 200 ]]; then __pass "text route $route"; else __fail "text route $route returned $code"; fi
done
for route in /api/autodiscover /api/v1/ /api/v1/count /api/v1/count.txt \
  /api/v1/words?page=1\&per_page=10 /api/v1/words.txt /api/v1/random \
  /api/v1/random/3 /api/v1/random.txt /api/v1/passphrase \
  /api/v1/passphrase/6 /api/v1/passphrase.txt /api/v1/passphrase/6.txt \
  /api/v1/search/entail /api/v1/search/entail.txt /api/v1/dice/24146 \
  /api/v1/dice/24146.txt /api/v1/letters/a /api/v1/letters/a.txt \
  /api/v1/lengths/5 /api/v1/lengths/5.txt /api/v1/stats /api/v1/letters \
  /api/v1/server/healthz /api/v1/server/about /api/v1/server/help \
  /api/v1/server/privacy /api/v1/server/terms /api/v1/server/contact \
  /api/v1/server/dpo /api/v1/server/security; do
  code=$(curl -q -LSs -o /dev/null -w '%{http_code}' -H 'Accept: application/json' "$(__base)$route") || code=000
  if [[ "$code" == 200 ]]; then __pass "JSON route $route"; else __fail "JSON route $route returned $code"; fi
  if [[ "$route" != *.txt ]]; then
    code=$(curl -q -LSs -o /dev/null -w '%{http_code}' -H 'Accept: text/plain' "$(__base)$route") || code=000
    if [[ "$code" == 200 ]]; then __pass "plain-text negotiation $route"; else __fail "plain-text route $route returned $code"; fi
  fi
done
__check 'robots.txt responds' curl -q -LSsf "$(__base)/robots.txt"
__check 'security.txt responds' curl -q -LSsf "$(__base)/.well-known/security.txt"
__check 'security.txt HEAD route responds' test "$(curl -q -LSs -o /dev/null -w '%{http_code}' -I "$(__base)/.well-known/security.txt")" = 200
__check 'llms.txt HEAD route responds' test "$(curl -q -LSs -o /dev/null -w '%{http_code}' -I "$(__base)/.well-known/llms.txt")" = 200
__check 'noncanonical security.txt route returns 404' test "$(curl -q -LSs -o /dev/null -w '%{http_code}' "$(__base)/security.txt")" = 404
__check 'CLI queries this server' /usr/local/bin/wordList-cli --server "$(__base)" words
__check 'API root has documented endpoints' curl -q -LSsf -H 'Accept: application/json' "$(__base)/api/v1/"
__check 'unknown route returns 404' test "$(curl -q -LSs -o /dev/null -w '%{http_code}' "$(__base)/does-not-exist")" = 404

__flood_status() {
  curl -q -LSs -o /dev/null -w '%{http_code}' --max-time 5 \
    -X POST -H 'X-Forwarded-For: 10.254.254.254' -H 'Accept: application/json' "$(__base)/api/v1/count" || true
}
status=$(__flood_status)
if [[ "$status" == 405 ]]; then __pass 'write-class request reaches the endpoint'; else __fail "initial write-class request returned $status instead of 405"; fi
status=$(__flood_status)
if [[ "$status" == 429 ]]; then __pass 'test write limit is active'; else __fail "test write limit returned $status instead of 429"; fi
__flood_status >/dev/null
__flood_status >/dev/null
status=$(__flood_status)
if [[ "$status" == 403 ]]; then __pass 'request flood creates a temporary IP block'; else __fail "request flood returned $status instead of 403 after blocking"; fi

if (( FAILURES > 0 )); then
  printf 'Remote checks failed: %s\n' "$FAILURES" >&2
  exit 1
fi
REMOTE
}

__post_reboot_test() {
  local instance=$1 init_mode=$2
  timeout "$INCUS_RUN_TIMEOUT" incus exec "$instance" -- env INIT_MODE="$init_mode" bash -s <<'REMOTE'
set -Eeuo pipefail
__pass() { echo "PASS: $1"; }
__fail() { echo "FAIL: $1" >&2; exit 1; }
__check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then __pass "$d"; else __fail "$d"; fi; }
__wait_for() { local seconds=$1; shift; local end=$((SECONDS + seconds)); until "$@" >/dev/null 2>&1; do (( SECONDS < end )) || return 1; sleep 1; done; }
__port=$(awk '/^server:/ {s=1;next} /^[^[:space:]#]/ {s=0} s && /^    port:/ {gsub(/[^0-9]/,"",$2);print $2;exit}' /etc/apimgr/wordList/server.yml)
if [[ "$INIT_MODE" == systemd ]]; then
  if test -L /etc/systemd/system/multi-user.target.wants/wordList.service && \
    test "$(readlink -f /etc/systemd/system/multi-user.target.wants/wordList.service)" = \
      /etc/systemd/system/wordList.service; then
    __pass 'service remains enabled after restart'
  else
    ls -l /etc/systemd/system/multi-user.target.wants/wordList.service || true
    __fail 'service remains enabled after restart'
  fi
else
  if rc-update show default | grep -w -- wordList >/dev/null; then
    __pass 'service remains enabled after restart'
  else
    __fail 'service remains enabled after restart'
  fi
fi
__check 'service resumes after restart' sh -c 'for i in $(seq 1 120); do
  curl -q -LSsf --max-time 5 -H "Accept: application/json" \
    "http://127.0.0.1:'"$__port"'/api/v1/server/healthz" |
    jq -e "(.status == \"healthy\" or .status == \"degraded\") and .checks.database == \"ok\" and .checks.data_wordlist == \"ok\"" >/dev/null && exit 0
  sleep 1
done; exit 1'
__check 'core health remains available after restart' sh -c 'for i in $(seq 1 120); do
  curl -q -LSsf --max-time 5 -H "Accept: application/json" \
    "http://127.0.0.1:'"$__port"'/api/v1/server/healthz" |
    jq -e "(.status == \"healthy\" or .status == \"degraded\") and .checks.database == \"ok\" and .checks.data_wordlist == \"ok\"" >/dev/null && exit 0
  sleep 1
done; exit 1'
block_status=$(curl -q -LSs -o /dev/null -w '%{http_code}' --max-time 5 -H 'X-Forwarded-For: 10.254.254.254' "http://127.0.0.1:$__port/api/v1/count" || true)
if [[ "$block_status" == 403 ]]; then
  __pass 'temporary abuse block survives container restart'
else
  __fail "abuse block after container restart returned $block_status instead of 403"
fi
/usr/local/bin/wordList --service --disable
__check 'disable turns off boot enablement' sh -c 'if [ "$INIT_MODE" = systemd ]; then
  ! systemctl is-enabled --quiet wordList
else
  ! rc-update show default | grep -w -- wordList >/dev/null
fi'
__check 'disable stops the process' sh -c 'for i in $(seq 1 60); do
  if [ "$INIT_MODE" = systemd ]; then systemctl is-active --quiet wordList || exit 0
  else rc-service wordList status 2>&1 | grep -- started >/dev/null || exit 0
  fi
  sleep 1
done; exit 1'
test -f /etc/apimgr/wordList/server.yml
/usr/local/bin/wordList --service --install
/usr/local/bin/wordList --service --uninstall <<<'y'
if [[ "$INIT_MODE" == systemd ]]; then
  user_name=wordlist-user-test
  useradd --create-home --shell /bin/bash "$user_name"
  user_id=$(id -u "$user_name")
  user_home=$(getent passwd "$user_name" | cut -d: -f6)
  loginctl enable-linger "$user_name"
  systemctl start "user@$user_id.service"
  user_runtime=/run/user/$user_id
  __wait_for 30 test -S "$user_runtime/bus"
  __as_user() {
    runuser -u "$user_name" -- env HOME="$user_home" XDG_RUNTIME_DIR="$user_runtime" \
      DBUS_SESSION_BUS_ADDRESS="unix:path=$user_runtime/bus" "$@"
  }
  __as_user systemctl --user show-environment >/dev/null
  __as_user /usr/local/bin/wordList --service --install
  __wait_for 60 __as_user systemctl --user is-active --quiet wordList.service
  __as_user systemctl --user is-enabled --quiet wordList.service
  user_config=$user_home/.config/apimgr/wordList
  user_unit=$user_home/.config/systemd/user/wordList.service
  __wait_for 60 test -f "$user_config/server.yml"
  test -f "$user_config/server.yml"
  test -f "$user_unit"
  __as_user /usr/local/bin/wordList --service --disable
  if __as_user systemctl --user is-active --quiet wordList.service; then
    echo 'User service remained active after disable' >&2
    exit 1
  fi
  if __as_user systemctl --user is-enabled --quiet wordList.service; then
    echo 'User service remained enabled after disable' >&2
    exit 1
  fi
  test -f "$user_unit"
  test -f "$user_config/server.yml"
  __as_user /usr/local/bin/wordList --service --install
  printf 'y\n' | __as_user /usr/local/bin/wordList --service --uninstall
  test ! -e "$user_unit"
  test ! -e "$user_config"
  loginctl disable-linger "$user_name"
  loginctl terminate-user "$user_name"
  systemctl stop "user@$user_id.service"
  userdel --remove "$user_name"
fi
REMOTE
}

__run_mode() {
  local init=$1 image instance
  if [[ "$init" == systemd ]]; then image=$INCUS_IMAGE_SYSTEMD; else image=$INCUS_IMAGE_OPENRC; fi
  instance=${INSTANCE_PREFIX}-${init}
  INSTANCES+=("$instance")
  echo "Launching Incus container $instance ($image)."
  timeout "$INCUS_INSTALL_TIMEOUT" incus launch "$image" "$instance" --network "$TEST_NETWORK" -c limits.cpu="$INCUS_CPUS" -c limits.memory="$INCUS_MEM"
  for _ in $(seq 1 90); do
    if timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- true >/dev/null 2>&1; then break; fi
    sleep 1
  done
  timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- true
  if [[ "$init" == systemd ]]; then
    timeout "$INCUS_INSTALL_TIMEOUT" incus exec "$instance" -- bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq file tor i2pd'
    timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- systemctl disable --now tor.service tor@default.service i2pd.service
  else
    # The arithmetic expansion runs in the remote shell passed to incus exec.
    # shellcheck disable=SC2016
    timeout "$INCUS_INSTALL_TIMEOUT" incus exec "$instance" -- sh -c '
      for attempt in 1 2 3 4 5; do
        apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates && exit 0
        sleep $((attempt * 5))
      done
      exit 1'
    timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- sh -c '
      rc-service tor stop >/dev/null 2>&1 || true
      rc-service i2pd stop >/dev/null 2>&1 || true
      rc-update del tor >/dev/null 2>&1 || true
      rc-update del i2pd >/dev/null 2>&1 || true'
  fi
  incus file push "$BIN_DIR/wordList" "$instance/usr/local/bin/wordList"
  incus file push "$BIN_DIR/wordList-cli" "$instance/usr/local/bin/wordList-cli"
  timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- chmod 0755 /usr/local/bin/wordList /usr/local/bin/wordList-cli
  timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- /usr/local/bin/wordList --help >/dev/null
  if [[ "$init" == systemd ]]; then
    timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- systemctl is-system-running >/dev/null 2>&1 || true
  else
    timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- test -d /run/openrc
  fi
  __remote_test "$instance" "$init"
  echo "Restarting $instance to check service persistence."
  timeout "$INCUS_OP_TIMEOUT" incus restart "$instance"
  for _ in $(seq 1 90); do
    if timeout "$INCUS_OP_TIMEOUT" incus exec "$instance" -- true >/dev/null 2>&1; then break; fi
    sleep 1
  done
  __post_reboot_test "$instance" "$init"
}

for mode in $MODES; do __run_mode "$mode"; done
echo "Incus checks passed: $MODES"
