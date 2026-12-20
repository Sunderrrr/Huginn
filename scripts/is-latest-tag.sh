#!/usr/bin/env bash
#
# is-latest-tag.sh — exit 0 when the given tag is the highest stable vX.Y.Z
# tag in the provided list. Reads tags from the remaining arguments, or from
# stdin (one per line) when no extra argument is given.
set -euo pipefail

usage() {
  echo "usage: $0 <tag> [<tag>...]" >&2
  echo "       printf '%s\\n' <tags...> | $0 <tag>" >&2
}

is_stable_tag() {
  local tag="$1"
  [[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
}

version_gt() {
  local left="${1#v}" right="${2#v}"
  local lmaj lmin lpat rmaj rmin rpat
  IFS=. read -r lmaj lmin lpat <<<"$left"
  IFS=. read -r rmaj rmin rpat <<<"$right"
  if (( lmaj != rmaj )); then
    if (( lmaj > rmaj )); then return 0; else return 1; fi
  fi
  if (( lmin != rmin )); then
    if (( lmin > rmin )); then return 0; else return 1; fi
  fi
  if (( lpat > rpat )); then return 0; fi
  return 1
}

if [ "$#" -lt 1 ]; then
  usage
  exit 2
fi

tag="$1"
shift
if ! is_stable_tag "$tag"; then
  exit 1
fi

latest="$tag"
consider() {
  local candidate="${1%$'\r'}"
  if is_stable_tag "$candidate" && version_gt "$candidate" "$latest"; then
    latest="$candidate"
  fi
}

if [ "$#" -gt 0 ]; then
  for group in "$@"; do
    while IFS= read -r candidate || [ -n "$candidate" ]; do
      if [ -n "$candidate" ]; then
        consider "$candidate"
      fi
    done <<<"$group"
  done
else
  while IFS= read -r candidate || [ -n "$candidate" ]; do
    consider "$candidate"
  done
fi

[ "$latest" = "$tag" ]
