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
GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
DOCKER_MEM=${DOCKER_MEM:-4g}
DOCKER_CPUS=${DOCKER_CPUS:-2}
DOCKER_TIMEOUT=${DOCKER_TIMEOUT:-900}
DOCKER_TMPFS_SIZE=${DOCKER_TMPFS_SIZE:-2g}
SQLD_IMAGE=${WORDLIST_LIBSQL_IMAGE:-ghcr.io/tursodatabase/libsql-server:latest}
PROXY_IMAGE=${WORDLIST_LIBSQL_PROXY_IMAGE:-nginx:alpine}
CONTAINER_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
SQLD_CONTAINER_NAME="${PROJECT_NAME}-${CONTAINER_SUFFIX}"
PROXY_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
PROXY_CONTAINER_NAME="${PROJECT_NAME}-${PROXY_SUFFIX}"
CERT_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
CERT_CONTAINER_NAME="${PROJECT_NAME}-${CERT_SUFFIX}"
TEST_CONTAINER_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
TEST_CONTAINER_NAME="${PROJECT_NAME}-${TEST_CONTAINER_SUFFIX}"
TEST_NETWORK="${PROJECT_NAME}-${CONTAINER_SUFFIX}-net"
SQLD_CONTAINER_ID=
PROXY_CONTAINER_ID=
NETWORK_CREATED=0

__cleanup() {
  local status=$?
  if [[ $status -ne 0 && -n "$SQLD_CONTAINER_ID" ]]; then
    docker logs "$SQLD_CONTAINER_ID" >&2 || true
  fi
  if [[ -n "$SQLD_CONTAINER_ID" ]]; then
    docker rm -f "$SQLD_CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$PROXY_CONTAINER_ID" ]]; then
    docker rm -f "$PROXY_CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  if [[ $NETWORK_CREATED -eq 1 ]]; then
    docker network rm "$TEST_NETWORK" >/dev/null 2>&1 || true
  fi
  rm -r -- "$TASK_DIR"
}
trap __cleanup EXIT INT TERM

cd "$PROJECT_ROOT"
mkdir -p "$PROJECT_TMP_DIR/runs" "$GO_CACHE" "$GO_BUILD"
timeout -k 30 "$DOCKER_TIMEOUT" docker pull "$SQLD_IMAGE"
timeout -k 30 "$DOCKER_TIMEOUT" docker pull "$PROXY_IMAGE"
docker network create "$TEST_NETWORK" >/dev/null
NETWORK_CREATED=1
SQLD_CONTAINER_ID=$(timeout -k 30 "$DOCKER_TIMEOUT" docker run -d --rm --no-healthcheck \
  --name "$SQLD_CONTAINER_NAME" --network "$TEST_NETWORK" --network-alias sqld \
  --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" \
  -e SQLD_NODE=standalone -e SQLD_HTTP_LISTEN_ADDR=0.0.0.0:8080 "$SQLD_IMAGE")

ready=0
for _ in $(seq 1 30); do
  if docker logs "$SQLD_CONTAINER_ID" 2>&1 | grep -F 'listening for incoming user HTTP connection' >/dev/null; then
    ready=1
    break
  fi
  if ! docker inspect --format '{{.State.Running}}' "$SQLD_CONTAINER_ID" | grep -Fxq true; then
    break
  fi
  sleep 1
done
if [[ $ready -ne 1 ]]; then
  printf '%s\n' 'sqld did not become ready within 30 seconds.' >&2
  docker logs "$SQLD_CONTAINER_ID" >&2 || true
  exit 1
fi

SQLD_IP=$(docker inspect --format "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" "$SQLD_CONTAINER_ID")
if [[ -z "$SQLD_IP" ]]; then
  printf '%s\n' 'sqld has no address on the isolated test network.' >&2
  exit 1
fi

cat >"$TASK_DIR/nginx.conf" <<EOF
server {
  listen 8443 ssl;
  server_name _;
  ssl_certificate /run/certs/tls.crt;
  ssl_certificate_key /run/certs/tls.key;
  location / {
    proxy_pass http://$SQLD_IP:8080;
    proxy_http_version 1.1;
    proxy_set_header Host localhost;
  }
}
EOF

PROXY_CONTAINER_ID=$(timeout -k 30 "$DOCKER_TIMEOUT" docker run -d --rm --no-healthcheck \
  --name "$PROXY_CONTAINER_NAME" --network "$TEST_NETWORK" \
  --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" \
  -v "$TASK_DIR/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$TASK_DIR:/run/certs:ro" --entrypoint /bin/sh "$PROXY_IMAGE" \
  -c 'while [ ! -s /run/certs/tls.crt ] || [ ! -s /run/certs/tls.key ]; do sleep 1; done; exec nginx -g "daemon off;"')
PROXY_IP=$(docker inspect --format "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" "$PROXY_CONTAINER_ID")
if [[ -z "$PROXY_IP" ]]; then
  printf '%s\n' 'The TLS proxy has no address on the isolated test network.' >&2
  exit 1
fi

timeout -k 30 "$DOCKER_TIMEOUT" docker run --rm --no-healthcheck \
  --name "$CERT_CONTAINER_NAME" -v "$TASK_DIR:/testtmp" \
  casjaysdev/go:latest openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout /testtmp/tls.key -out /testtmp/tls.crt -subj /CN=wordList-libsql-test \
  -addext "subjectAltName=IP:$PROXY_IP" \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign \
  >"$TASK_DIR/certificate.log" 2>&1

ready=0
for _ in $(seq 1 30); do
  if docker exec "$PROXY_CONTAINER_ID" nginx -t >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! docker inspect --format '{{.State.Running}}' "$PROXY_CONTAINER_ID" | grep -Fxq true; then
    break
  fi
  sleep 1
done
if [[ $ready -ne 1 ]]; then
  printf '%s\n' 'The TLS proxy did not become ready within 30 seconds.' >&2
  docker logs "$PROXY_CONTAINER_ID" >&2 || true
  exit 1
fi
# The inner command expands WORDLIST_TEST_SERVER_BINARY inside the Go container.
# shellcheck disable=SC2016
if ! timeout -k 30 "$DOCKER_TIMEOUT" docker run --rm --no-healthcheck \
  --name "$TEST_CONTAINER_NAME" --network "$TEST_NETWORK" \
  --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" \
  --tmpfs "/tmp:rw,exec,size=$DOCKER_TMPFS_SIZE" \
  -v "$PROJECT_ROOT:/app" -v "$TASK_DIR:$TASK_DIR" \
  -v "$TASK_DIR/tls.crt:/test-ca.crt:ro" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  -e PROJECT_ORG="$PROJECT_ORG" -e INTERNAL_NAME="$INTERNAL_NAME" \
  -e SSL_CERT_FILE=/test-ca.crt \
  -e WORDLIST_TEST_LIBSQL_URL="https://$PROXY_IP:8443" \
  -e WORDLIST_TEST_LIBSQL_TOKEN=local-integration-token \
  -e WORDLIST_TEST_SERVER_BINARY="$TASK_DIR/wordList" \
  casjaysdev/go:latest sh -ec 'mkdir -p "/tmp/$PROJECT_ORG"; chmod 0755 "/tmp/$PROJECT_ORG"; LIBSQL_TEST_TMPDIR=$(mktemp -d "/tmp/$PROJECT_ORG/$INTERNAL_NAME-XXXXXX"); chmod 0711 "$LIBSQL_TEST_TMPDIR"; TMPDIR="$LIBSQL_TEST_TMPDIR" go build -o "$WORDLIST_TEST_SERVER_BINARY" ./src; TMPDIR="$LIBSQL_TEST_TMPDIR" go test ./src/database ./src/app -run "^TestLibSQL(Remote|Runtime)Integration$" -count=1' \
  >"$TASK_DIR/libsql-test.log" 2>&1; then
  tail -n 60 "$TASK_DIR/libsql-test.log" >&2
  exit 1
fi
tail -n 40 "$TASK_DIR/libsql-test.log"
printf '%s\n' 'Remote libSQL integration checks passed.'
