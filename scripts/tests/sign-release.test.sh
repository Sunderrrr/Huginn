#!/usr/bin/env bash
#
# sign-release.test.sh — verify the release signing helper: checksum
# verification, confirmation, minisign signing and verification, upload, and
# every refusal path. Uses fake gh and minisign binaries, no network.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SIGN_SH="$REPO_DIR/scripts/sign-release.sh"
BASH_BIN="$(command -v bash)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-sign-release.XXXXXX")"
mkdir -p "$WORK_DIR/home" "$WORK_DIR/tmp"

cleanup() {
  local rc=$?
  trap - EXIT
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

# --- fake commands ----------------------------------------------------------
FAKE_BIN="$WORK_DIR/fake-bin"
mkdir -p "$FAKE_BIN"

cat > "$FAKE_BIN/minisign" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${MINISIGN_LOG:?}"
mode=""
msg=""
sig=""
key=""
comment=""
prefix="RW"
args=("$@")
i=0
while [ "$i" -lt "${#args[@]}" ]; do
  arg="${args[i]}"
  case "$arg" in
    -S) mode="sign" ;;
    -H) [ -n "${FAKE_LEGACY:-}" ] || prefix="RU" ;;
    -V) mode="verify" ;;
    -m) i=$((i + 1)); msg="${args[i]}" ;;
    -x) i=$((i + 1)); sig="${args[i]}" ;;
    -s) i=$((i + 1)); key="${args[i]}" ;;
    -p) i=$((i + 1)); key="${args[i]}" ;;
    -t) i=$((i + 1)); comment="${args[i]}" ;;
  esac
  i=$((i + 1))
done
if [ "$mode" = "sign" ]; then
  [ -f "$key" ] || { echo "fake minisign: missing key" >&2; exit 1; }
  {
    printf 'untrusted comment: fake signature\n'
    printf '%sSFAKESIGNATURE\n' "$prefix"
    printf 'trusted comment: %s\n' "$comment"
    printf 'FAKEGLOBAL\n'
  } > "$sig"
  exit 0
fi
if [ "$mode" = "verify" ]; then
  [ -f "$msg" ] || exit 1
  [ -f "$sig" ] || exit 1
  if [ -n "${FAKE_VERIFY_FAIL:-}" ]; then
    exit 1
  fi
  [ -f "$key" ] || exit 1
  exit 0
fi
echo "fake minisign: unsupported arguments: $*" >&2
exit 1
EOF

cat > "$FAKE_BIN/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${GH_LOG:?}"
command="${1:-}"
shift || true
case "$command" in
  repo)
    printf '%s\n' "${FAKE_REPO:-owner/repo}"
    ;;
  release)
    sub="${1:-}"
    shift || true
    case "$sub" in
      view)
        printf '%s\n' "${FAKE_IS_DRAFT:-true}"
        ;;
      download)
        dir=""
        while [ "$#" -gt 0 ]; do
          if [ "$1" = "--dir" ]; then
            dir="${2:-}"
            shift 2
            continue
          fi
          shift
        done
        [ -n "$dir" ] || { echo "fake gh: missing --dir" >&2; exit 1; }
        cp -R "${FAKE_RELEASE_DIR:?}/." "$dir/"
        ;;
      upload)
        shift || true
        sig=""
        while [ "$#" -gt 0 ]; do
          case "$1" in
            --repo) shift 2 ;;
            --clobber) shift ;;
            *) sig="$1"; shift ;;
          esac
        done
        [ -n "$sig" ] || { echo "fake gh: missing signature" >&2; exit 1; }
        cp "$sig" "${UPLOAD_DIR:?}/"
        ;;
      *)
        echo "fake gh: unsupported release command: $sub" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "fake gh: unsupported command: $command" >&2
    exit 1
    ;;
esac
EOF

chmod +x "$FAKE_BIN"/*

TEST_PATH="$FAKE_BIN:/usr/local/bin:/usr/bin:/bin"

# A disposable repository with a valid public key so signing tests do not
# depend on whether worker-rs/release-keys is provisioned in the real tree.
TEST_REPO="$WORK_DIR/repo"
mkdir -p "$TEST_REPO/scripts" "$TEST_REPO/worker-rs/release-keys"
cp "$SIGN_SH" "$TEST_REPO/scripts/sign-release.sh"
chmod +x "$TEST_REPO/scripts/sign-release.sh"
{
  printf 'untrusted comment: test current key\n'
  printf 'RW%s\n' "$(printf 'A%.0s' {1..54})"
} > "$TEST_REPO/worker-rs/release-keys/current.pub"
printf 'untrusted comment: test next key placeholder\n' \
  > "$TEST_REPO/worker-rs/release-keys/next.pub"

# --- helpers -----------------------------------------------------------------
make_release() {
  local dir="$1"
  local with_sig="${2:-0}"
  rm -rf "$dir"
  mkdir -p "$dir"
  printf 'worker-linux-binary\n' > "$dir/huginn-worker-linux-amd64"
  printf 'worker-windows-binary\n' > "$dir/huginn-worker-windows-amd64.exe"
  ( cd "$dir" && sha256sum huginn-worker-* > checksums.txt )
  if [ "$with_sig" = "1" ]; then
    printf 'old signature\n' > "$dir/checksums.txt.minisig"
  fi
}

OUT_FILE=""
ERR_FILE=""
LAST_RC=0
SIGN_SCRIPT="$TEST_REPO/scripts/sign-release.sh"
RUN_PATH="$TEST_PATH"
RUN_VERIFY_FAIL=""

run_sign() {
  local name="$1"
  local release_dir="$2"
  local is_draft="$3"
  local input="$4"
  shift 4
  local -a script_args=("$@")
  OUT_FILE="$WORK_DIR/$name.out"
  ERR_FILE="$WORK_DIR/$name.err"
  local gh_log="$WORK_DIR/$name.gh.log"
  local mini_log="$WORK_DIR/$name.minisign.log"
  local upload_dir="$WORK_DIR/$name.upload"
  mkdir -p "$upload_dir"
  set +e
  printf '%s\n' "$input" | env \
    PATH="$RUN_PATH" \
    HOME="$WORK_DIR/home" \
    TMPDIR="$WORK_DIR/tmp" \
    LANG=C \
    LC_ALL=C \
    FAKE_REPO="owner/repo" \
    FAKE_IS_DRAFT="$is_draft" \
    FAKE_RELEASE_DIR="$release_dir" \
    UPLOAD_DIR="$upload_dir" \
    GH_LOG="$gh_log" \
    MINISIGN_LOG="$mini_log" \
    FAKE_VERIFY_FAIL="$RUN_VERIFY_FAIL" \
    "$BASH_BIN" "$SIGN_SCRIPT" "${script_args[@]}" >"$OUT_FILE" 2>"$ERR_FILE"
  LAST_RC=$?
  set -e
}

assert_ok() {
  local name="$1"
  local msg="$2"
  if [ "$LAST_RC" -ne 0 ]; then
    fail "$msg (exit $LAST_RC; stderr: $(cat "$WORK_DIR/$name.err"))"
  fi
}

assert_failed() {
  local name="$1"
  local msg="$2"
  if [ "$LAST_RC" -eq 0 ]; then
    fail "$msg (unexpected success; stdout: $(cat "$WORK_DIR/$name.out"))"
  fi
}

assert_file_has() {
  local file="$1"
  local needle="$2"
  local msg="$3"
  if ! grep -qF -- "$needle" "$file" 2>/dev/null; then
    fail "$msg (missing '$needle' in $file: $(cat "$file" 2>/dev/null || true))"
  fi
}

assert_file_lacks() {
  local file="$1"
  local needle="$2"
  local msg="$3"
  if [ -f "$file" ] && grep -qF -- "$needle" "$file"; then
    fail "$msg (unexpected '$needle' in $file: $(cat "$file"))"
  fi
}

assert_log_has() {
  local log="$1"
  local needle="$2"
  local msg="$3"
  if ! grep -qF -- "$needle" "$log" 2>/dev/null; then
    fail "$msg (missing '$needle' in $(cat "$log" 2>/dev/null || true))"
  fi
}

assert_not_called() {
  local log="$1"
  local msg="$2"
  if [ -s "$log" ]; then
    fail "$msg (unexpected calls: $(cat "$log"))"
  fi
}

assert_upload_empty() {
  local name="$1"
  local msg="$2"
  if [ -n "$(ls -A "$WORK_DIR/$name.upload" 2>/dev/null)" ]; then
    fail "$msg (uploaded: $(ls -A "$WORK_DIR/$name.upload"))"
  fi
}

KEY="$WORK_DIR/current.key"
printf 'SECRET-KEY-MATERIAL-DO-NOT-PRINT\n' > "$KEY"

# --- case 1: malformed tag ---------------------------------------------------
CASE="malformed-tag"
REL="$WORK_DIR/$CASE.release"
make_release "$REL"
run_sign "$CASE" "$REL" true "y" --repo owner/repo --key "$KEY" 1.2.3
assert_failed "$CASE" "a tag without vX.Y.Z must be refused"
assert_file_has "$WORK_DIR/$CASE.err" "vX.Y.Z" "error must show the expected tag shape"
assert_not_called "$WORK_DIR/$CASE.gh.log" "malformed tag must not call gh"
assert_not_called "$WORK_DIR/$CASE.minisign.log" "malformed tag must not call minisign"
assert_upload_empty "$CASE" "malformed tag must not upload anything"

# --- case 2: normal release signing -----------------------------------------
CASE="normal"
REL="$WORK_DIR/$CASE.release"
make_release "$REL"
run_sign "$CASE" "$REL" true "y" --key "$KEY" v1.2.3
assert_ok "$CASE" "a valid draft must be signed and uploaded"
assert_log_has "$WORK_DIR/$CASE.gh.log" "repo view" "the repository must come from gh repo view by default"
assert_log_has "$WORK_DIR/$CASE.minisign.log" "-S" "minisign must sign"
assert_log_has "$WORK_DIR/$CASE.minisign.log" "-t huginn-worker version=v1.2.3" "the trusted comment must carry the version"
assert_log_has "$WORK_DIR/$CASE.minisign.log" "-V" "minisign must verify the signature"
assert_log_has "$WORK_DIR/$CASE.minisign.log" "worker-rs/release-keys/current.pub" "verification must use the repository public key"
assert_log_has "$WORK_DIR/$CASE.gh.log" "release upload v1.2.3" "the signature upload must target the release"
assert_file_has "$WORK_DIR/$CASE.upload/checksums.txt.minisig" "trusted comment: huginn-worker version=v1.2.3" "uploaded signature must carry the trusted comment"
assert_file_has "$WORK_DIR/$CASE.out" "gh release edit v1.2.3 --repo owner/repo --draft=false" "the manual publish command must be shown"
assert_file_lacks "$WORK_DIR/$CASE.out" "SECRET-KEY-MATERIAL-DO-NOT-PRINT" "the private key must never be printed"
assert_file_lacks "$WORK_DIR/$CASE.err" "SECRET-KEY-MATERIAL-DO-NOT-PRINT" "the private key must never be printed on error"

# --- case 3: bad checksum ----------------------------------------------------
CASE="bad-checksum"
REL="$WORK_DIR/$CASE.release"
make_release "$REL"
WRONG_HASH="$(printf '%064d' 0)"
WIN_HASH="$(sha256sum "$REL/huginn-worker-windows-amd64.exe")"
WIN_HASH="${WIN_HASH%% *}"
printf '%s  huginn-worker-linux-amd64\n%s  huginn-worker-windows-amd64.exe\n' \
  "$WRONG_HASH" "$WIN_HASH" > "$REL/checksums.txt"
run_sign "$CASE" "$REL" true "y" --repo owner/repo --key "$KEY" v1.2.3
assert_failed "$CASE" "a bad checksum must be refused"
assert_file_has "$WORK_DIR/$CASE.err" "checksum mismatch" "error must report the mismatch"
assert_not_called "$WORK_DIR/$CASE.minisign.log" "a bad checksum must never be signed"
assert_upload_empty "$CASE" "a bad checksum must not upload anything"

# --- case 4: extra binary not listed in checksums.txt -----------------------
CASE="extra-binary"
REL="$WORK_DIR/$CASE.release"
make_release "$REL"
printf 'unexpected-binary\n' > "$REL/huginn-worker-linux-arm64"
run_sign "$CASE" "$REL" true "y" --repo owner/repo --key "$KEY" v1.2.3
assert_failed "$CASE" "a binary absent from checksums.txt must be refused"
assert_file_has "$WORK_DIR/$CASE.err" "not listed in checksums.txt" "error must name the unlisted binary"
assert_not_called "$WORK_DIR/$CASE.minisign.log" "an extra binary must never be signed"
assert_upload_empty "$CASE" "an extra binary must not upload anything"

# --- case 5: binary listed in checksums.txt but missing ---------------------
CASE="missing-binary"
REL="$WORK_DIR/$CASE.release"
make_release "$REL"
rm -f "$REL/huginn-worker-windows-amd64.exe"
run_sign "$CASE" "$REL" true "y" --repo owner/repo --key "$KEY" v1.2.3
assert_failed "$CASE" "a listed binary that is missing must be refused"
assert_file_has "$WORK_DIR/$CASE.err" "no matching binary" "error must name the missing binary"
assert_not_called "$WORK_DIR/$CASE.minisign.log" "a missing binary must never be signed"
assert_upload_empty "$CASE" "a missing binary must not upload anything"

# --- case 6: release already published --------------------------------------
CASE="published"
REL="$WORK_DIR/$CASE.release"
make_release "$REL"
run_sign "$CASE" "$REL" false "y" --repo owner/repo --key "$KEY" v1.2.3
assert_failed "$CASE" "a published release must be refused"
assert_file_has "$WORK_DIR/$CASE.err" "already published" "error must say the release is published"
assert_not_called "$WORK_DIR/$CASE.minisign.log" "a published release must not be signed"
assert_upload_empty "$CASE" "a published release must not upload anything"

# --- case 7: existing signature without --replace ---------------------------
CASE="signature-exists"
REL="$WORK_DIR/$CASE.release"
make_release "$REL" 1
run_sign "$CASE" "$REL" true "y" --repo owner/repo --key "$KEY" v1.2.3
assert_failed "$CASE" "an existing signature must be refused without --replace"
assert_file_has "$WORK_DIR/$CASE.err" "already exists" "error must say the signature exists"
assert_not_called "$WORK_DIR/$CASE.minisign.log" "an existing signature must not be re-signed"
assert_upload_empty "$CASE" "an existing signature must not upload anything"

# --- case 8: existing signature with --replace ------------------------------
CASE="signature-replace"
REL="$WORK_DIR/$CASE.release"
make_release "$REL" 1
run_sign "$CASE" "$REL" true "y" --repo owner/repo --key "$KEY" --replace v1.2.3
assert_ok "$CASE" "an existing signature must be replaced with --replace"
assert_log_has "$WORK_DIR/$CASE.minisign.log" "-t huginn-worker version=v1.2.3" "replacement must carry the trusted comment"
assert_log_has "$WORK_DIR/$CASE.gh.log" "--clobber" "replacement must clobber the uploaded asset"
assert_file_has "$WORK_DIR/$CASE.upload/checksums.txt.minisig" "trusted comment: huginn-worker version=v1.2.3" "replacement signature must be uploaded"

# --- case 9: confirmation refused -------------------------------------------
CASE="confirmation-refused"
REL="$WORK_DIR/$CASE.release"
make_release "$REL"
run_sign "$CASE" "$REL" true "n" --repo owner/repo --key "$KEY" v1.2.3
assert_failed "$CASE" "declining the confirmation must abort"
assert_file_has "$WORK_DIR/$CASE.out" "huginn-worker-linux-amd64" "the file list must be shown before the prompt"
assert_file_has "$WORK_DIR/$CASE.err" "aborted" "error must say the signing was aborted"
assert_not_called "$WORK_DIR/$CASE.minisign.log" "declining the confirmation must not sign"
assert_upload_empty "$CASE" "declining the confirmation must not upload anything"

# --- case 10: local /dist mode (no gh) --------------------------------------
CASE="file-mode"
DIST="$WORK_DIR/$CASE/dist"
mkdir -p "$DIST"
printf 'worker-linux-binary\n' > "$DIST/huginn-worker-linux-amd64"
( cd "$DIST" && sha256sum huginn-worker-* > checksums.txt )
run_sign "$CASE" "$WORK_DIR/$CASE.empty" true "y" \
  --file "$DIST/checksums.txt" --version v1.2.3 --key "$KEY"
assert_ok "$CASE" "local /dist mode must sign without gh"
if [ ! -f "$DIST/checksums.txt.minisig" ]; then
  fail "local /dist mode must write checksums.txt.minisig"
fi
assert_file_has "$DIST/checksums.txt.minisig" "trusted comment: huginn-worker version=v1.2.3" "local signature must carry the trusted comment"
assert_log_has "$WORK_DIR/$CASE.minisign.log" "-S" "local mode must sign"
assert_not_called "$WORK_DIR/$CASE.gh.log" "local mode must not call gh"

# --- case 11: verification failure is reported ------------------------------
CASE="verify-fails"
REL="$WORK_DIR/$CASE.release"
make_release "$REL"
OUT_FILE="$WORK_DIR/$CASE.verify.out"
ERR_FILE="$WORK_DIR/$CASE.verify.err"
mkdir -p "$WORK_DIR/$CASE.verify.upload"
set +e
printf 'y\n' | env \
  PATH="$TEST_PATH" \
  HOME="$WORK_DIR/home" \
  TMPDIR="$WORK_DIR/tmp" \
  LANG=C \
  LC_ALL=C \
  FAKE_REPO="owner/repo" \
  FAKE_IS_DRAFT="true" \
  FAKE_RELEASE_DIR="$REL" \
  UPLOAD_DIR="$WORK_DIR/$CASE.verify.upload" \
  GH_LOG="$WORK_DIR/$CASE.verify.gh.log" \
  MINISIGN_LOG="$WORK_DIR/$CASE.verify.minisign.log" \
  FAKE_VERIFY_FAIL=1 \
  "$BASH_BIN" "$SIGN_SCRIPT" --repo owner/repo --key "$KEY" v1.2.3 \
  >"$OUT_FILE" 2>"$ERR_FILE"
LAST_RC=$?
set -e
if [ "$LAST_RC" -eq 0 ]; then
  fail "a signature that fails verification must not be accepted"
fi
assert_file_has "$ERR_FILE" "verification failed" "error must report the verification failure"
assert_upload_empty "$CASE.verify" "a failed verification must not upload anything"

# --- case 12: shasum fallback when sha256sum is absent ----------------------
CASE="shasum-fallback"
DIST="$WORK_DIR/$CASE.dist"
mkdir -p "$DIST"
printf 'worker-linux-binary\n' > "$DIST/huginn-worker-linux-amd64"
( cd "$DIST" && sha256sum huginn-worker-* > checksums.txt )
REAL_SHA256SUM="$(command -v sha256sum)"
NOSHA_BIN="$WORK_DIR/$CASE.bin"
NOSHA_LOG="$WORK_DIR/$CASE.shasum.log"
mkdir -p "$NOSHA_BIN"
for tool in bash dirname mktemp rm grep tr mkdir mv cp; do
  ln -s "$(command -v "$tool")" "$NOSHA_BIN/$tool"
done
cat > "$NOSHA_BIN/shasum" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "$NOSHA_LOG"
if [ "\$1" != "-a" ] || [ "\$2" != "256" ]; then
  echo "fake shasum: unsupported arguments: \$*" >&2
  exit 1
fi
exec "$REAL_SHA256SUM" "\$3"
EOF
chmod +x "$NOSHA_BIN/shasum"
RUN_PATH="$NOSHA_BIN:$FAKE_BIN"
run_sign "$CASE" "$WORK_DIR/$CASE.empty" true "y" \
  --file "$DIST/checksums.txt" --version v1.2.3 --key "$KEY"
RUN_PATH="$TEST_PATH"
assert_ok "$CASE" "shasum -a 256 must be used when sha256sum is absent"
assert_log_has "$NOSHA_LOG" "-a 256" "the fallback must call shasum -a 256"
if [ ! -f "$DIST/checksums.txt.minisig" ]; then
  fail "the shasum fallback must still write checksums.txt.minisig"
fi

# --- case 13: --file verification failure leaves no signature ----------------
CASE="file-verify-fails"
DIST="$WORK_DIR/$CASE.dist"
mkdir -p "$DIST"
printf 'worker-linux-binary\n' > "$DIST/huginn-worker-linux-amd64"
( cd "$DIST" && sha256sum huginn-worker-* > checksums.txt )
RUN_VERIFY_FAIL=1
run_sign "$CASE" "$WORK_DIR/$CASE.empty" true "y" \
  --file "$DIST/checksums.txt" --version v1.2.3 --key "$KEY"
RUN_VERIFY_FAIL=""
assert_failed "$CASE" "a refused --file signature must fail"
assert_file_has "$WORK_DIR/$CASE.err" "verification failed" \
  "error must report the verification failure in --file mode"
if [ -e "$DIST/checksums.txt.minisig" ]; then
  fail "a refused --file signature must not be left next to checksums.txt"
fi

# --- case 14: --file --replace keeps the old signature on failure ------------
CASE="file-replace-verify-fails"
DIST="$WORK_DIR/$CASE.dist"
mkdir -p "$DIST"
printf 'worker-linux-binary\n' > "$DIST/huginn-worker-linux-amd64"
( cd "$DIST" && sha256sum huginn-worker-* > checksums.txt )
printf 'old signature\n' > "$DIST/checksums.txt.minisig"
RUN_VERIFY_FAIL=1
run_sign "$CASE" "$WORK_DIR/$CASE.empty" true "y" \
  --file "$DIST/checksums.txt" --version v1.2.3 --key "$KEY" --replace
RUN_VERIFY_FAIL=""
assert_failed "$CASE" "a refused --file --replace signature must fail"
assert_file_has "$DIST/checksums.txt.minisig" "old signature" \
  "a failed --replace must leave the previous signature intact"

# --- case 15: no public key in the repository -------------------------------
CASE="no-public-key"
NOKEY_REPO="$WORK_DIR/$CASE.repo"
mkdir -p "$NOKEY_REPO/scripts" "$NOKEY_REPO/worker-rs/release-keys"
cp "$SIGN_SH" "$NOKEY_REPO/scripts/sign-release.sh"
chmod +x "$NOKEY_REPO/scripts/sign-release.sh"
printf '# placeholder\n' > "$NOKEY_REPO/worker-rs/release-keys/current.pub"
printf '# placeholder\n' > "$NOKEY_REPO/worker-rs/release-keys/next.pub"
DIST="$WORK_DIR/$CASE.dist"
mkdir -p "$DIST"
printf 'worker-linux-binary\n' > "$DIST/huginn-worker-linux-amd64"
( cd "$DIST" && sha256sum huginn-worker-* > checksums.txt )
SIGN_SCRIPT="$NOKEY_REPO/scripts/sign-release.sh"
run_sign "$CASE" "$WORK_DIR/$CASE.empty" true "y" \
  --file "$DIST/checksums.txt" --version v1.2.3 --key "$KEY"
SIGN_SCRIPT="$TEST_REPO/scripts/sign-release.sh"
assert_failed "$CASE" "a repository without a public key must refuse to sign"
assert_file_has "$WORK_DIR/$CASE.err" "public key" \
  "error must say that no public key is available"
assert_not_called "$WORK_DIR/$CASE.minisign.log" \
  "no public key must not call minisign"
if [ -e "$DIST/checksums.txt.minisig" ]; then
  fail "no public key must not write a signature"
fi

# --- case 16: a legacy signature is refused before it is published ----------
CASE="legacy-signature"
DIST="$WORK_DIR/$CASE.dist"
mkdir -p "$DIST"
printf 'worker-linux-binary\n' > "$DIST/huginn-worker-linux-amd64"
( cd "$DIST" && sha256sum huginn-worker-* > checksums.txt )
export FAKE_LEGACY=1
run_sign "$CASE" "$WORK_DIR/$CASE.empty" true "y" \
  --file "$DIST/checksums.txt" --version v1.2.3 --key "$KEY"
unset FAKE_LEGACY
assert_failed "$CASE" "a legacy signature must be refused"
assert_file_has "$WORK_DIR/$CASE.err" "prehashed" \
  "error must say that the signature is not prehashed"
if [ -e "$DIST/checksums.txt.minisig" ]; then
  fail "a legacy signature must not be written next to checksums.txt"
fi

printf 'PASS: sign release tests\n'
