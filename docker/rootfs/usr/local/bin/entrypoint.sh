#!/usr/bin/env bash
set -eo pipefail

export TZ="${TZ:-America/New_York}"
export CONFIG_DIR="${CONFIG_DIR:-/config/wordList}"
export DATA_DIR="${DATA_DIR:-/data/wordList}"
export LISTEN="${LISTEN:-[::]}"
export PORT="${PORT:-80}"

args=(--address "$LISTEN" --port "$PORT")
case "${DEBUG,,}" in
  1|y|t|yes|true|on|ok|enable|enabled|yep|yup|yeah|aye|si|oui|da|hai|affirmative|accept|allow|grant|sure|totally)
    args+=(--debug)
    ;;
  ''|0|n|f|no|false|off|disable|disabled|nope|nah|nay|nein|non|niet|iie|lie|negative|reject|block|revoke|deny|never|noway)
    ;;
  *)
    printf 'entrypoint: invalid boolean value for DEBUG\n' >&2
    exit 78
    ;;
esac

exec /usr/local/bin/wordList "${args[@]}" "$@"
