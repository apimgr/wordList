#!/usr/bin/env bash
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [basic|e2e|incus]" >&2
  exit 2
fi
SUITE=${1:-basic}
case "$SUITE" in
  basic) TEST_SCRIPT=docker.sh ;;
  e2e) TEST_SCRIPT=e2e.sh ;;
  incus) TEST_SCRIPT=incus.sh ;;
  *)
    echo "Usage: $0 [basic|e2e|incus]" >&2
    exit 2
    ;;
esac

if command -v docker >/dev/null 2>&1; then
  echo "Docker detected - running the $SUITE tests..."
  "$(dirname "$0")/$TEST_SCRIPT"
  if [[ "$SUITE" == basic && "${LIBSQL_TESTS:-0}" == 1 ]]; then
    "$(dirname "$0")/libsql.sh"
  fi
  exit 0
fi

echo "ERROR: docker not found: every test script builds with Docker" >&2
echo "Install Docker: https://docker.com/" >&2
exit 69
