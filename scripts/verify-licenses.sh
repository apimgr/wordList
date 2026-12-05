#!/usr/bin/env bash

set -eo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
project_root=$(cd -- "$script_dir/.." && pwd)
cd "$project_root"

project_org=$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n 1 | tr -d '[:space:]')
internal_name=$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n 1 | tr -d '[:space:]')
if [ -z "$project_org" ] || [ -z "$internal_name" ]; then
  echo "ERROR: project_org and internal_name must be set in IDEA.md" >&2
  exit 78
fi

echo "Checking for incompatible licenses..."

if ! command -v go-licenses >/dev/null 2>&1; then
  echo "ERROR: go-licenses not found — run inside casjaysdev/go:latest" >&2
  exit 69
fi

echo "Scanning shipped dependencies..."

license_args=()
override_report=""
override_file="$project_root/.github/license-overrides.txt"
if [ -f "$override_file" ]; then
  while read -r module_path spdx_id reviewer_note; do
    if [ -z "$module_path" ] || [[ "$module_path" == \#* ]]; then
      continue
    fi
    if [ -z "$spdx_id" ] || [ -z "$reviewer_note" ]; then
      echo "ERROR: malformed license override for $module_path" >&2
      exit 65
    fi
    license_args+=(--ignore "$module_path")
    override_report+="${override_report:+$'\n'}$module_path,$spdx_id"
  done < "$override_file"
fi

licenses=$(go-licenses csv ./src/... "${license_args[@]}")
if [ -n "$override_report" ]; then
  licenses+=$'\n'"$override_report"
fi

if grep -iE -- 'GPL|AGPL|LGPL' <<< "$licenses"; then
  echo "ERROR: Copyleft license detected; remove the dependency or find an alternative." >&2
  exit 1
fi

if grep -iE -- ',Unknown(,|$)' <<< "$licenses"; then
  echo "ERROR: An unclassified dependency license needs a reviewed override or replacement." >&2
  exit 1
fi

echo "All scanned licenses are compatible and classified."
echo "Generating a temporary license report..."

tmp_root=${TMPDIR:-$HOME/.local/tmp}
project_tmp_dir=${PROJECT_TMP_DIR:-$tmp_root/$project_org/$internal_name}
run_root="$project_tmp_dir/runs"
mkdir -p "$run_root"
license_dir=$(mktemp -d "$run_root/license-check-XXXXXX")
chmod 700 "$license_dir"

__cleanup_license_report() {
  if [ -d "$license_dir" ]; then
    rm -r -- "$license_dir"
  fi
}
trap __cleanup_license_report EXIT

go-licenses csv ./src/... "${license_args[@]}" > "$license_dir/licenses.csv"
go-licenses save ./src/... "${license_args[@]}" --save_path="$license_dir/third_party_licenses"

echo "License report generated:"
cat "$license_dir/licenses.csv"
echo ""
echo "Review the report and update LICENSE.md when dependencies change."
