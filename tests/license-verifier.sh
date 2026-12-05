#!/usr/bin/env bash

set -Eeuo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
project_root=$(cd -- "$script_dir/.." && pwd)
license_script="$project_root/scripts/verify-licenses.sh"
test_root=$(mktemp -d "${TMPDIR:-/tmp}/wordlist-license-verifier-XXXXXX")
chmod 700 "$test_root"

__cleanup_test_tmp() {
  if [ -d "$test_root" ]; then
    rm -r -- "$test_root"
  fi
}
trap __cleanup_test_tmp EXIT

mock_bin="$test_root/bin"
mkdir -p "$mock_bin"
cat >"$mock_bin/go-licenses" <<'MOCK'
#!/usr/bin/env bash

set -eu

case "${1:-}" in
  csv)
    if [ "${MOCK_CSV_STATUS:-0}" -ne 0 ]; then
      exit "$MOCK_CSV_STATUS"
    fi
    printf '%s\n' "${MOCK_LICENSES:-}"
    ;;
  save)
    exit "${MOCK_SAVE_STATUS:-0}"
    ;;
  *)
    exit 64
    ;;
esac
MOCK
chmod 700 "$mock_bin/go-licenses"

__run_license_check() {
  local tmp_path="$test_root/$1"
  shift
  PATH="$mock_bin:$PATH" PROJECT_TMP_DIR="$tmp_path" "$@" bash "$license_script" >"$test_root/result.log" 2>&1
}

__expect_success() {
  local label="$1"
  shift
  if __run_license_check "$label" env "$@"; then
    return
  fi
  cat "$test_root/result.log" >&2
  printf 'FAIL: %s unexpectedly failed\n' "$label" >&2
  return 1
}

__expect_failure() {
  local label="$1"
  local expected_status="$2"
  shift 2
  local actual_status=0
  if __run_license_check "$label" env "$@"; then
    printf 'FAIL: %s unexpectedly passed\n' "$label" >&2
    return 1
  else
    actual_status=$?
  fi
  if [ "$actual_status" -ne "$expected_status" ]; then
    cat "$test_root/result.log" >&2
    printf 'FAIL: %s exited %s; want %s\n' "$label" "$actual_status" "$expected_status" >&2
    return 1
  fi
}

__expect_success allowed-license MOCK_LICENSES='github.com/example/allowed,https://example.invalid/LICENSE,MIT'
__expect_failure copyleft-license 1 MOCK_LICENSES='github.com/example/copyleft,https://example.invalid/LICENSE,GPL-3.0'
__expect_failure unknown-license 1 MOCK_LICENSES='github.com/example/unknown,Unknown,Unknown'
__expect_failure scanner-error 23 MOCK_CSV_STATUS=23
__expect_failure report-save-error 24 MOCK_LICENSES='github.com/example/allowed,https://example.invalid/LICENSE,MIT' MOCK_SAVE_STATUS=24

printf 'License verifier behavior tests passed.\n'
