#!/usr/bin/env bash
#
# uninstall.test.sh — verify uninstall.sh refuses unsafe paths, checks the
# stored CA before removing it, and never touches the real system.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
UNINSTALL_SH="$REPO_DIR/scripts/uninstall.sh"
BASH_BIN="$(command -v bash)"
REAL_ID="$(command -v id)"
REAL_RM="$(command -v rm)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-uninstall-test.XXXXXX")"

cleanup() {
  local rc=$?
  trap - EXIT
  "$REAL_RM" -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

# --- fake commands: the test never touches the real system -----------------
FAKE_BIN="$WORK_DIR/fake-bin"
mkdir -p "$FAKE_BIN"

cat > "$FAKE_BIN/id" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = "-u" ]; then
  echo 0
  exit 0
fi
exec "$REAL_ID" "\$@"
EOF

cat > "$FAKE_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${SYSTEMCTL_LOG:?}"
case "${1:-}" in
  is-active | is-enabled) exit 1 ;;
  *) exit 0 ;;
esac
EOF

for ca_tool in update-ca-certificates update-ca-trust trust; do
  cat > "$FAKE_BIN/$ca_tool" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${CA_UPDATE_LOG:?}"
exit 0
EOF
done

# Refuse any deletion outside the test directory, or with a traversal
# component, so an unvalidated script cannot damage the host even in the
# failing case.
cat > "$FAKE_BIN/rm" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "\${RM_LOG:?}"
for arg in "\$@"; do
  case "\$arg" in
    -*) continue ;;
  esac
  case "\$arg" in
    "$WORK_DIR"/*) ;;
    *)
      printf 'fake rm: refusing path outside test dir: %s\n' "\$arg" >&2
      exit 99
      ;;
  esac
  case "/\$arg/" in
    */../*)
      printf 'fake rm: refusing path with .. component: %s\n' "\$arg" >&2
      exit 99
      ;;
  esac
done
exec "$REAL_RM" "\$@"
EOF

chmod +x "$FAKE_BIN"/*
TEST_PATH="$FAKE_BIN:/usr/local/bin:/usr/bin:/bin"

# --- assertions --------------------------------------------------------------
OUT_FILE=""
ERR_FILE=""
LAST_RC=0
RM_LOG=""
SYSTEMCTL_LOG=""
CA_UPDATE_LOG=""

run_uninstall() {
  local name="$1"
  local bin_dir="$2"
  local state_dir="$3"
  local engine_dir="$4"
  shift 4
  OUT_FILE="$WORK_DIR/$name.out"
  ERR_FILE="$WORK_DIR/$name.err"
  RM_LOG="$WORK_DIR/$name.rm.log"
  SYSTEMCTL_LOG="$WORK_DIR/$name.systemctl.log"
  CA_UPDATE_LOG="$WORK_DIR/$name.ca-update.log"
  : > "$RM_LOG"
  : > "$SYSTEMCTL_LOG"
  : > "$CA_UPDATE_LOG"
  local case_tmp="$WORK_DIR/$name.tmp"
  mkdir -p "$case_tmp" "$WORK_DIR/home"
  set +e
  env -i \
    PATH="$TEST_PATH" \
    HOME="$WORK_DIR/home" \
    TMPDIR="$case_tmp" \
    LANG=C \
    LC_ALL=C \
    BIN_DIR="$bin_dir" \
    STATE_DIR="$state_dir" \
    ENGINE_DIR="$engine_dir" \
    RM_LOG="$RM_LOG" \
    SYSTEMCTL_LOG="$SYSTEMCTL_LOG" \
    CA_UPDATE_LOG="$CA_UPDATE_LOG" \
    "$@" \
    "$BASH_BIN" "$UNINSTALL_SH" >"$OUT_FILE" 2>"$ERR_FILE"
  LAST_RC=$?
  set -e
}

assert_ok() {
  local msg="$1"
  if [ "$LAST_RC" -ne 0 ]; then
    fail "$msg (exit $LAST_RC; stderr: $(cat "$ERR_FILE"))"
  fi
}

assert_failed() {
  local msg="$1"
  if [ "$LAST_RC" -eq 0 ]; then
    fail "$msg (unexpected success; stdout: $(cat "$OUT_FILE"))"
  fi
}

assert_file_has() {
  local file="$1"
  local needle="$2"
  local msg="$3"
  if ! grep -qF -- "$needle" "$file"; then
    fail "$msg (missing '$needle' in $file: $(cat "$file"))"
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

# --- the temporary test cleanup must not remove /tmp test folders -----------
if grep -qF '/tmp/huginn-worker-test-' "$UNINSTALL_SH"; then
  fail "uninstall.sh must not remove /tmp/huginn-worker-test-* directories"
fi

# --- stored hub CA removal requires a readable PEM when openssl exists -----
CA_WARN_LOG="$WORK_DIR/ca-warn.log"
: > "$CA_WARN_LOG"
log() { :; }
warn() { printf '%s\n' "$*" >> "$CA_WARN_LOG"; }

CA_FUNCTION="$(sed -n '/^remove_hub_ca_file() {/,/^}/p' "$UNINSTALL_SH")"
if [ -z "$CA_FUNCTION" ]; then
  fail "could not extract remove_hub_ca_file from uninstall.sh"
fi
eval "$CA_FUNCTION"

CERT_DIR="$WORK_DIR/certs"
mkdir -p "$CERT_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
  -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" \
  -subj '/CN=Huginn Uninstall Test CA' >/dev/null 2>&1

VALID_CA="$WORK_DIR/ca-valid.crt"
cp "$CERT_DIR/ca.crt" "$VALID_CA"
if ! remove_hub_ca_file "$VALID_CA"; then
  fail "a readable PEM certificate must be removed"
fi
if [ -e "$VALID_CA" ]; then
  fail "a readable PEM certificate must be deleted"
fi

INVALID_CA="$WORK_DIR/ca-invalid.crt"
printf 'not a certificate\n' > "$INVALID_CA"
: > "$CA_WARN_LOG"
if remove_hub_ca_file "$INVALID_CA"; then
  fail "an unreadable CA file must not be reported as removed"
fi
if [ ! -e "$INVALID_CA" ]; then
  fail "an unreadable CA file must be left in place"
fi
assert_file_has "$CA_WARN_LOG" "not a readable PEM certificate" \
  "an unreadable CA file must produce a warning"
assert_file_has "$CA_WARN_LOG" "$INVALID_CA" \
  "the CA warning must name the file"

NO_OPENSSL_BIN="$WORK_DIR/no-openssl-bin"
mkdir -p "$NO_OPENSSL_BIN"
ln -s "$REAL_RM" "$NO_OPENSSL_BIN/rm"
FALLBACK_CA="$WORK_DIR/ca-fallback.crt"
printf 'not a certificate\n' > "$FALLBACK_CA"
: > "$CA_WARN_LOG"
if ! ( PATH="$NO_OPENSSL_BIN" remove_hub_ca_file "$FALLBACK_CA" ); then
  fail "without openssl the CA file must still be removed"
fi
if [ -e "$FALLBACK_CA" ]; then
  fail "without openssl the CA file must be deleted as before"
fi
if [ -s "$CA_WARN_LOG" ]; then
  fail "without openssl no certificate warning must be written (got: $(cat "$CA_WARN_LOG"))"
fi

FAIL_RM_BIN="$WORK_DIR/fail-rm-bin"
mkdir -p "$FAIL_RM_BIN"
printf '#!/usr/bin/env bash\nexit 1\n' > "$FAIL_RM_BIN/rm"
chmod +x "$FAIL_RM_BIN/rm"
FAIL_CA="$WORK_DIR/ca-rm-fails.crt"
cp "$CERT_DIR/ca.crt" "$FAIL_CA"
: > "$CA_WARN_LOG"
if ( PATH="$FAIL_RM_BIN:$PATH" remove_hub_ca_file "$FAIL_CA" ); then
  fail "a failed CA removal must not be reported as removed"
fi
if [ ! -e "$FAIL_CA" ]; then
  fail "the CA file must be left in place when rm fails"
fi
assert_file_has "$CA_WARN_LOG" "$FAIL_CA" \
  "a failed CA removal must produce a warning naming the file"

# --- a normal uninstall removes only the configured temporary directories ---
CASE="ok-removal"
CASE_DIR="$WORK_DIR/$CASE"
BIN_DIR="$CASE_DIR/bin"
STATE_DIR="$CASE_DIR/state"
ENGINE_DIR="$CASE_DIR/obscura"
mkdir -p "$BIN_DIR" "$STATE_DIR" "$ENGINE_DIR"
printf 'binary\n' > "$BIN_DIR/huginn-worker"
printf '{}\n' > "$STATE_DIR/worker.json"
printf 'engine\n' > "$ENGINE_DIR/file"
run_uninstall "$CASE" "$BIN_DIR" "$STATE_DIR" "$ENGINE_DIR"
assert_ok "a normal uninstall must succeed"
if [ -e "$BIN_DIR/huginn-worker" ]; then
  fail "the worker binary must be removed"
fi
if [ -e "$STATE_DIR" ]; then
  fail "the validated state directory must be removed"
fi
if [ -e "$ENGINE_DIR" ]; then
  fail "the validated engine directory must be removed"
fi
assert_file_has "$SYSTEMCTL_LOG" "is-active --quiet huginn-worker" \
  "the uninstaller must query the service through systemctl"
assert_file_lacks "$RM_LOG" "/tmp/huginn-worker-test-" \
  "the uninstaller must not remove test directories under /tmp"

# --- a state directory without worker.json needs the default name ----------
CASE="state-without-worker-json"
CASE_DIR="$WORK_DIR/$CASE"
BIN_DIR="$CASE_DIR/bin"
STATE_DIR="$CASE_DIR/state"
ENGINE_DIR="$CASE_DIR/engine"
mkdir -p "$STATE_DIR" "$ENGINE_DIR"
printf 'keep\n' > "$STATE_DIR/keep.txt"
run_uninstall "$CASE" "$BIN_DIR" "$STATE_DIR" "$ENGINE_DIR"
assert_failed "a custom state directory without worker.json must be refused"
assert_file_has "$ERR_FILE" "refusing to remove STATE_DIR" \
  "the refusal must name STATE_DIR"
assert_file_has "$ERR_FILE" "worker.json" \
  "the refusal must mention worker.json"
if [ ! -e "$STATE_DIR/keep.txt" ]; then
  fail "a refused state directory must not be deleted"
fi
assert_file_lacks "$RM_LOG" "$STATE_DIR" \
  "no rm command may target a refused state directory"

CASE="state-named-huginn"
CASE_DIR="$WORK_DIR/$CASE"
BIN_DIR="$CASE_DIR/bin"
STATE_DIR="$CASE_DIR/nested/huginn"
ENGINE_DIR="$CASE_DIR/obscura"
mkdir -p "$STATE_DIR" "$ENGINE_DIR"
printf 'keep\n' > "$STATE_DIR/keep.txt"
run_uninstall "$CASE" "$BIN_DIR" "$STATE_DIR" "$ENGINE_DIR"
assert_ok "a state directory with the default name must be accepted without worker.json"
if [ -e "$STATE_DIR" ]; then
  fail "the default-named state directory must be removed"
fi
if [ -e "$ENGINE_DIR" ]; then
  fail "the engine directory must still be removed"
fi

# --- an engine directory must be named obscura or hold the obscura binary ---
CASE="engine-without-obscura"
CASE_DIR="$WORK_DIR/$CASE"
BIN_DIR="$CASE_DIR/bin"
STATE_DIR="$CASE_DIR/state"
ENGINE_DIR="$CASE_DIR/engine"
mkdir -p "$STATE_DIR" "$ENGINE_DIR"
printf '{}\n' > "$STATE_DIR/worker.json"
printf 'keep\n' > "$ENGINE_DIR/file"
run_uninstall "$CASE" "$BIN_DIR" "$STATE_DIR" "$ENGINE_DIR"
assert_failed "an engine directory without obscura must be refused"
assert_file_has "$ERR_FILE" "refusing to remove ENGINE_DIR" \
  "the refusal must name ENGINE_DIR"
if [ ! -e "$ENGINE_DIR/file" ]; then
  fail "a refused engine directory must not be deleted"
fi
assert_file_lacks "$RM_LOG" "$ENGINE_DIR" \
  "no rm command may target a refused engine directory"

CASE="engine-subdir-obscura"
CASE_DIR="$WORK_DIR/$CASE"
BIN_DIR="$CASE_DIR/bin"
STATE_DIR="$CASE_DIR/state"
ENGINE_DIR="$CASE_DIR/engine"
mkdir -p "$STATE_DIR" "$ENGINE_DIR/0.2.4"
printf '{}\n' > "$STATE_DIR/worker.json"
printf 'binary\n' > "$ENGINE_DIR/0.2.4/obscura"
run_uninstall "$CASE" "$BIN_DIR" "$STATE_DIR" "$ENGINE_DIR"
assert_ok "an engine directory with a subdirectory holding obscura must be accepted"
if [ -e "$ENGINE_DIR" ]; then
  fail "the accepted engine directory must be removed"
fi

# --- unsafe paths are refused for both state and engine directories ---------
UNSAFE_PATHS=(
  ""
  "relative-state"
  "$WORK_DIR/../escape"
  "/"
  "/x"
  "//etc"
  "/etc/."
  "/./etc"
  "/etc"
  "/usr"
  "/var"
  "/home"
  "/root"
  "/opt"
  "/bin"
  "/boot"
  "/dev"
  "/run"
  "/srv"
  "/mnt"
  "/tmp"
  "/usr/local"
  "/usr/bin"
  "/usr/lib"
  "/var/lib"
  "/var/log"
  "/etc/systemd"
  "/etc/ssl"
  "/etc/pki"
)
idx=0
for bad_path in "${UNSAFE_PATHS[@]}"; do
  idx=$((idx + 1))

  CASE="bad-state-$idx"
  CASE_DIR="$WORK_DIR/$CASE"
  BIN_DIR="$CASE_DIR/bin"
  ENGINE_DIR="$CASE_DIR/engine"
  mkdir -p "$ENGINE_DIR"
  run_uninstall "$CASE" "$BIN_DIR" "$bad_path" "$ENGINE_DIR"
  assert_failed "unsafe STATE_DIR '$bad_path' must be refused"
  assert_file_has "$ERR_FILE" "refusing to remove STATE_DIR" \
    "the refusal must name STATE_DIR for '$bad_path'"
  assert_file_lacks "$RM_LOG" "$bad_path" \
    "unsafe STATE_DIR '$bad_path' must not reach rm"

  CASE="bad-engine-$idx"
  CASE_DIR="$WORK_DIR/$CASE"
  BIN_DIR="$CASE_DIR/bin"
  STATE_DIR="$CASE_DIR/state"
  mkdir -p "$STATE_DIR"
  printf '{}\n' > "$STATE_DIR/worker.json"
  run_uninstall "$CASE" "$BIN_DIR" "$STATE_DIR" "$bad_path"
  assert_failed "unsafe ENGINE_DIR '$bad_path' must be refused"
  assert_file_has "$ERR_FILE" "refusing to remove ENGINE_DIR" \
    "the refusal must name ENGINE_DIR for '$bad_path'"
  assert_file_lacks "$RM_LOG" "$bad_path" \
    "unsafe ENGINE_DIR '$bad_path' must not reach rm"
done

# --- a component that merely contains two dots is allowed -------------------
CASE="allowed-dotdot-name"
CASE_DIR="$WORK_DIR/$CASE/foo..bar"
BIN_DIR="$CASE_DIR/bin"
STATE_DIR="$CASE_DIR/state"
ENGINE_DIR="$CASE_DIR/engine"
mkdir -p "$STATE_DIR" "$ENGINE_DIR"
printf '{}\n' > "$STATE_DIR/worker.json"
printf 'binary\n' > "$ENGINE_DIR/obscura"
run_uninstall "$CASE" "$BIN_DIR" "$STATE_DIR" "$ENGINE_DIR"
assert_ok "a path component like foo..bar must be accepted"
if [ -e "$STATE_DIR" ] || [ -e "$ENGINE_DIR" ]; then
  fail "the accepted paths must be removed"
fi

printf 'PASS: uninstall tests\n'
