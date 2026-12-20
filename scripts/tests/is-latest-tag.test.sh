#!/usr/bin/env bash
#
# is-latest-tag.test.sh — verify the stable-tag comparison used before moving
# the :latest image tag. No network and no git repository needed.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SCRIPT="$REPO_DIR/scripts/is-latest-tag.sh"
BASH_BIN="$(command -v bash)"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

check_stdin() {
  local want="$1" tag="$2" tags="$3" status=0
  printf '%s\n' "$tags" | "$BASH_BIN" "$SCRIPT" "$tag" || status=$?
  if [ "$status" -ne "$want" ]; then
    fail "tag $tag with [$tags]: expected exit $want, got $status"
  fi
}

check_args() {
  local want="$1" tag="$2" status=0
  shift 2
  "$BASH_BIN" "$SCRIPT" "$tag" "$@" || status=$?
  if [ "$status" -ne "$want" ]; then
    fail "tag $tag with args [$*]: expected exit $want, got $status"
  fi
}

check_stdin 0 "v1.2.3" "v1.0.0
v1.2.3
v1.2.2"
check_stdin 1 "v1.2.2" "v1.0.0
v1.2.3
v1.2.2"
check_stdin 0 "v1.10.0" "v1.9.9
v1.10.0
v1.2.3"
check_stdin 1 "v1.9.9" "v1.9.9
v1.10.0"
check_stdin 1 "v2.0.0-rc1" "v1.2.3
v2.0.0-rc1"
check_stdin 0 "v2.0.0" "v2.0.0
v2.1.0-rc1
v1.9.9"
check_stdin 1 "v2.0.0-rc1" "v2.0.0-rc1"
check_stdin 1 "1.2.3" "1.2.3
v1.2.2"
check_stdin 1 "v1.2" "v1.2
v1.1.9"
check_stdin 0 "v0.1.0" "v0.1.0"
check_stdin 0 "v1.2.3" "foo
v1.2.4-rc1
v1.2.3"
check_args 0 "v1.2.3" "v1.2.3" "v1.2.2"
check_args 1 "v1.2.2" "v1.2.3" "v1.2.2"

printf 'ok: is-latest-tag\n'
