#!/usr/bin/env bash
set -Eeuo pipefail

if (($# > 0)); then
  printf 'Usage: %s\n' "$0" >&2
  exit 2
fi

script_path=${BASH_SOURCE[0]}
script_dir=${script_path%/*}
if [[ $script_dir == "$script_path" ]]; then
  script_dir=.
fi
script_dir=$(cd -- "$script_dir" && pwd -P)
project_root=$(cd -- "$script_dir/.." && pwd -P)
project_name=$(sed -n 's/^project_name:[[:space:]]*//p' "$project_root/IDEA.md" | head -n1 | tr -d '[:space:]')
project_org=$(sed -n 's/^project_org:[[:space:]]*//p' "$project_root/IDEA.md" | head -n1 | tr -d '[:space:]')
internal_name=$(sed -n 's/^internal_name:[[:space:]]*//p' "$project_root/IDEA.md" | head -n1 | tr -d '[:space:]')
project_name=${project_name:-${project_root##*/}}
project_org=${project_org:-${project_root%/*}}
project_org=${project_org##*/}
internal_name=${internal_name:-$project_name}
temp_root=${TMPDIR:-$HOME/.local/tmp}
project_tmp_dir=${PROJECT_TMP_DIR:-$temp_root/$project_org/$internal_name}
mkdir -p "$project_tmp_dir/runs"
run_dir=$(mktemp -d "$project_tmp_dir/runs/$internal_name-generated-api-XXXXXX")
chmod 700 "$run_dir"
trap 'rm -rf -- "$run_dir"' EXIT
generated_api_dir=$run_dir/generated-api
mkdir -m 700 "$generated_api_dir"

cd "$project_root"
host_goos=$(go env GOHOSTOS)
host_goarch=$(go env GOHOSTARCH)
env GOOS="$host_goos" GOARCH="$host_goarch" go run ./src/swagger/cmd/openapi-gen -output "$generated_api_dir/openapi.json"
env GOOS="$host_goos" GOARCH="$host_goarch" go run ./src/graphql/cmd/schema-gen -input "$generated_api_dir/openapi.json" -output "$generated_api_dir/schema.graphql"
cmp "$generated_api_dir/openapi.json" src/swagger/openapi.json
cmp "$generated_api_dir/schema.graphql" src/graphql/schema.graphql
printf 'Generated OpenAPI and GraphQL snapshots match.\n'
