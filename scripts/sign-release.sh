#!/usr/bin/env bash
#
# Sign worker release checksums with the offline minisign key. This runs on a
# maintainer workstation, never in CI: the workflow only creates a draft
# release, and the private key is never present on a runner, the hub or a
# worker.
#
# Usage:
#   scripts/sign-release.sh [options] <tag>
#   scripts/sign-release.sh --file <checksums.txt> --version <tag> [options]
#
# Options:
#   --key <path>        minisign secret key (default: ~/.minisign/huginn-worker.key)
#   --repo <owner/repo> GitHub repository (default: gh repo view)
#   --file <path>       sign a local checksums.txt (hub /dist mode, no gh)
#   --version <tag>     version for --file mode
#   --replace           replace an existing checksums.txt.minisig
#
# The secret key is only handed to minisign; this script never reads or prints
# its contents. minisign asks for the key password itself.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PUBKEY="$REPO_ROOT/worker-rs/release-keys/current.pub"
NEXT_PUBKEY="$REPO_ROOT/worker-rs/release-keys/next.pub"
KEY="${HOME}/.minisign/huginn-worker.key"
VERSION=""
FILE=""
REPO=""
REPLACE=0

usage() {
  echo "usage: $0 [--key PATH] [--repo OWNER/REPO] [--replace] <tag>" >&2
  echo "       $0 --file PATH --version <tag> [--key PATH] [--replace]" >&2
}

die() {
  echo "error: $*" >&2
  exit 1
}

has_release_key() {
  local path="$1"
  [ -f "$path" ] || return 1
  grep -Eq '^RW[A-Za-z0-9+/]{54}$' "$path"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --key)
      [ "$#" -ge 2 ] || die "--key needs a path"
      KEY="$2"
      shift 2
      ;;
    --repo)
      [ "$#" -ge 2 ] || die "--repo needs OWNER/REPO"
      REPO="$2"
      shift 2
      ;;
    --file)
      [ "$#" -ge 2 ] || die "--file needs a path"
      FILE="$2"
      shift 2
      ;;
    --version)
      [ "$#" -ge 2 ] || die "--version needs a tag"
      VERSION="$2"
      shift 2
      ;;
    --replace)
      REPLACE=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    --)
      shift
      while [ "$#" -gt 0 ]; do
        [ -z "$VERSION" ] || die "more than one version given"
        VERSION="$1"
        shift
      done
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      [ -z "$VERSION" ] || die "more than one version given"
      VERSION="$1"
      shift
      ;;
  esac
done

if [ -z "$VERSION" ]; then
  usage
  exit 2
fi
if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  die "version must have the form vX.Y.Z (got '$VERSION')"
fi

command -v minisign >/dev/null 2>&1 || die "minisign is not installed"
if command -v sha256sum >/dev/null 2>&1; then
  SHA256_CMD=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  SHA256_CMD=(shasum -a 256)
else
  die "sha256sum and shasum are not installed"
fi
if ! has_release_key "$PUBKEY" && ! has_release_key "$NEXT_PUBKEY"; then
  die "no public key found in $PUBKEY or $NEXT_PUBKEY"
fi
if [ -z "$FILE" ]; then
  command -v gh >/dev/null 2>&1 || die "gh is not installed"
fi
if [ ! -r "$KEY" ]; then
  die "secret key not readable: $KEY"
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-sign-release.XXXXXX")"
TMP_SIGNATURE="$WORK_DIR/checksums.txt.minisig"
cleanup() {
  local rc=$?
  trap - EXIT
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

if [ -z "$FILE" ]; then
  if [ -z "$REPO" ]; then
    REPO="$(gh repo view --json nameWithOwner --jq .nameWithOwner)" \
      || die "could not determine the GitHub repository"
  fi
  [ -n "$REPO" ] || die "could not determine the GitHub repository"
  draft="$(gh release view "$VERSION" --repo "$REPO" --json isDraft --jq .isDraft)" \
    || die "cannot read release $VERSION in $REPO"
  if [ "$draft" != "true" ]; then
    die "release $VERSION in $REPO is already published (not a draft); refusing"
  fi
  RELEASE_DIR="$WORK_DIR/release"
  mkdir -p "$RELEASE_DIR"
  gh release download "$VERSION" --repo "$REPO" --dir "$RELEASE_DIR" \
    || die "cannot download the draft release $VERSION assets"
  CHECKSUMS="$RELEASE_DIR/checksums.txt"
  SIGNATURE="$CHECKSUMS.minisig"
else
  [ -f "$FILE" ] || die "checksums file not found: $FILE"
  CHECKSUMS="$FILE"
  SIGNATURE="$CHECKSUMS.minisig"
fi

if [ ! -f "$CHECKSUMS" ]; then
  die "checksums.txt not found: $CHECKSUMS"
fi

if [ -e "$SIGNATURE" ] && [ "$REPLACE" -ne 1 ]; then
  die "signature already exists: $SIGNATURE (pass --replace to overwrite it)"
fi

contains_entry() {
  local needle="$1"
  shift
  local item
  for item in "$@"; do
    if [ "$item" = "$needle" ]; then
      return 0
    fi
  done
  return 1
}

DIR="$(dirname "$CHECKSUMS")"
listed_names=()
listed_hashes=()
line_no=0
while IFS= read -r line || [ -n "$line" ]; do
  line_no=$((line_no + 1))
  line="${line%$'\r'}"
  [ -n "$line" ] || continue
  read -r -a fields <<< "$line"
  if [ "${#fields[@]}" -ne 2 ]; then
    die "$CHECKSUMS:$line_no: expected '<sha256>  <filename>'"
  fi
  hash="${fields[0]}"
  name="${fields[1]}"
  name="${name#\*}"
  name="${name##*/}"
  if [[ ! "$hash" =~ ^[0-9A-Fa-f]{64}$ ]]; then
    die "$CHECKSUMS:$line_no: invalid SHA-256 for $name"
  fi
  target="$DIR/$name"
  if [ ! -f "$target" ]; then
    die "binary $name is listed in checksums.txt but missing (no matching binary) in $DIR"
  fi
  actual="$("${SHA256_CMD[@]}" "$target")"
  actual="${actual%% *}"
  actual_lc="$(printf '%s' "$actual" | tr 'A-F' 'a-f')"
  expected_lc="$(printf '%s' "$hash" | tr 'A-F' 'a-f')"
  if [ "$actual_lc" != "$expected_lc" ]; then
    die "checksum mismatch for $name: checksums.txt has $expected_lc, file has $actual_lc"
  fi
  listed_names+=("$name")
  listed_hashes+=("$actual_lc")
done < "$CHECKSUMS"

if [ "${#listed_names[@]}" -eq 0 ]; then
  die "checksums.txt has no entries: $CHECKSUMS"
fi

shopt -s nullglob
for path in "$DIR"/huginn-worker-*; do
  base="${path##*/}"
  if ! contains_entry "$base" "${listed_names[@]}"; then
    die "binary $base is present but not listed in checksums.txt"
  fi
done

echo "Verified files for $VERSION:"
idx=0
while [ "$idx" -lt "${#listed_names[@]}" ]; do
  printf '  %s  %s\n' "${listed_hashes[$idx]}" "${listed_names[$idx]}"
  idx=$((idx + 1))
done
if [ -z "$FILE" ]; then
  echo "Repository: $REPO"
fi
echo "Checksums file: $CHECKSUMS"
echo "Trusted comment: huginn-worker version=$VERSION"
printf 'Sign this checksums file? [y/N] '
answer=""
IFS= read -r answer || answer=""
answer_lc="$(printf '%s' "$answer" | tr '[:upper:]' '[:lower:]')"
case "$answer_lc" in
  y|yes) ;;
  *) die "signing aborted" ;;
esac

# -H: old minisign versions make legacy signatures by default, and the worker
# refuses them. A prehashed signature starts with "RU", a legacy one with "RW".
minisign -S -H -m "$CHECKSUMS" -s "$KEY" -x "$TMP_SIGNATURE" \
  -t "huginn-worker version=$VERSION"
if ! grep -q '^RU' "$TMP_SIGNATURE"; then
  die "minisign did not make a prehashed signature; install a newer minisign"
fi

verified=0
if has_release_key "$PUBKEY" \
  && minisign -V -m "$CHECKSUMS" -x "$TMP_SIGNATURE" -p "$PUBKEY" >/dev/null 2>&1; then
  verified=1
elif has_release_key "$NEXT_PUBKEY" \
  && minisign -V -m "$CHECKSUMS" -x "$TMP_SIGNATURE" -p "$NEXT_PUBKEY" >/dev/null 2>&1; then
  verified=1
fi
if [ "$verified" -ne 1 ]; then
  die "signature verification failed with repository public key $PUBKEY"
fi

if [ -z "$FILE" ]; then
  if [ "$REPLACE" -eq 1 ]; then
    gh release upload "$VERSION" "$TMP_SIGNATURE" --repo "$REPO" --clobber
  else
    gh release upload "$VERSION" "$TMP_SIGNATURE" --repo "$REPO"
  fi
  echo "Signature uploaded to release $VERSION."
  echo "To publish the release, run:"
  echo "  gh release edit $VERSION --repo $REPO --draft=false"
else
  mv "$TMP_SIGNATURE" "$SIGNATURE"
  echo "Signature written: $SIGNATURE"
  echo "Copy it next to checksums.txt in the directory served as /dist."
fi
