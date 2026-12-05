#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# -ne 1 ]]; then
  printf 'usage: %s IMAGE\n' "${0##*/}" >&2
  exit 2
fi

image=$1
for command in docker curl jq; do
  if ! command -v "$command" >/dev/null 2>&1; then
    printf 'image contract requires %s\n' "$command" >&2
    exit 69
  fi
done

project_root=$(git rev-parse --show-toplevel)
project_name=$(basename "$project_root")
project_org=$(basename "$(dirname "$project_root")")
temp_root=${TMPDIR:-/tmp}
mkdir -p "$temp_root/$project_org"
task_dir=$(mktemp -d "$temp_root/$project_org/${project_name}-image-contract-XXXXXX")
chmod 700 "$task_dir"
container_name="${project_name}-image-contract-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
# cleanup is registered with the EXIT trap below.
# shellcheck disable=SC2329
cleanup() {
  local status=$?
  # shellcheck disable=SC2154
  docker rm -f "$container_name" >/dev/null 2>&1 || true
  # The image can write root-owned files into this task-specific temporary directory.
  docker run --rm --user 0:0 -v "$task_dir:/cleanup" --entrypoint sh "$image" \
    -c 'find /cleanup -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +' >/dev/null 2>&1 || true
  # shellcheck disable=SC2154
  rm -rf -- "$task_dir"
  return "$status"
}
trap cleanup EXIT

tool_check_name="${project_name}-image-tools-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
docker run --rm --name "$tool_check_name" --entrypoint sh "$image" -c 'for command in bash curl tor i2pd tini; do command -v "$command" >/dev/null || exit 1; done'

mkdir -p "$task_dir/config" "$task_dir/data"
docker run -d --name "$container_name" -p 127.0.0.1::80 \
  -e CONFIG_DIR=/config/wordList -e DATA_DIR=/data/wordList -e PORT=80 \
  -v "$task_dir/config:/config:z" -v "$task_dir/data:/data:z" "$image" >/dev/null
port=$(docker port "$container_name" 80/tcp | sed 's/.*://')
docker_host=127.0.0.1
if [[ ${DOCKER_HOST:-} == tcp://* ]]; then
  docker_host=${DOCKER_HOST#tcp://}
  docker_host=${docker_host%%:*}
fi
health_url="http://$docker_host:$port/server/healthz"
timeout_seconds=${TOR_BOOTSTRAP_TIMEOUT:-180}
deadline=$((SECONDS + timeout_seconds))
network_available=true
if ! curl --fail --silent --show-error --max-time 10 https://www.iana.org/ >/dev/null 2>&1; then
  network_available=false
fi

tor_status=
while ((SECONDS < deadline)); do
  if ! docker inspect -f '{{.State.Running}}' "$container_name" 2>/dev/null | grep -qx true; then
    docker logs "$container_name" >&2 || true
    printf 'image contract failed: container exited before health became available\n' >&2
    exit 1
  fi
  if curl --fail --silent --show-error --max-time 5 -H 'Accept: application/json' "$health_url" >"$task_dir/health.json" 2>/dev/null; then
    tor_status=$(jq -r '.features.tor.status // "missing"' "$task_dir/health.json")
    if [[ $tor_status == healthy ]]; then
      printf 'image contract passed: %s\n' "$image"
      exit 0
    fi
    if [[ $tor_status == error || $tor_status == missing ]]; then
      cat "$task_dir/health.json" >&2
      printf 'image contract failed: Tor status is %s\n' "$tor_status" >&2
      exit 1
    fi
  fi
  sleep 5
done

if [[ ${REQUIRE_OVERLAY:-0} == 1 ]]; then
  docker logs "$container_name" >&2 || true
  printf 'image contract failed: Tor did not become healthy within %ss (status=%s)\n' "$timeout_seconds" "${tor_status:-unavailable}" >&2
  exit 1
fi
if [[ $network_available == false && ($tor_status == starting || $tor_status == unavailable || -z $tor_status) ]]; then
  printf 'SKIP: no outbound network (Tor status=%s)\n' "${tor_status:-unavailable}" >&2
  exit 0
fi
docker logs "$container_name" >&2 || true
printf 'image contract failed: Tor did not become healthy within %ss (status=%s)\n' "$timeout_seconds" "${tor_status:-unavailable}" >&2
exit 1
