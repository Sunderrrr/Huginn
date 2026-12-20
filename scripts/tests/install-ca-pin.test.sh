#!/usr/bin/env bash
#
# install-ca-pin.test.sh — verify the Linux installer pins the hub CA
# fingerprint, keeps the CA out of the OS trust store, and only fetches the CA
# on a real certificate error.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
INSTALL_SH="$REPO_DIR/scripts/install.sh"
BASH_BIN="$(command -v bash)"
REAL_CURL="$(command -v curl)"
REAL_ID="$(command -v id)"
REAL_UNAME="$(command -v uname)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-install-ca-pin.XXXXXX")"
SERVER_PIDS=()
SERVER_PORT=""

cleanup() {
  local rc=$?
  trap - EXIT
  if [ "${#SERVER_PIDS[@]}" -gt 0 ]; then
    for pid in "${SERVER_PIDS[@]}"; do
      kill "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    done
  fi
  rm -rf "$WORK_DIR"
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

cat > "$FAKE_BIN/uname" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = "-m" ]; then
  echo x86_64
  exit 0
fi
exec "$REAL_UNAME" "\$@"
EOF

cat > "$FAKE_BIN/curl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "\${CURL_LOG:?}"
exec "$REAL_CURL" "\$@"
EOF

cat > "$FAKE_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  is-active) exit 1 ;;
  *) exit 0 ;;
esac
EOF

for tool in update-ca-certificates update-ca-trust trust; do
  cat > "$FAKE_BIN/$tool" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$0 $*" >> "${OS_STORE_LOG:?}"
exit 0
EOF
done

chmod +x "$FAKE_BIN"/*

# The script under test gets only the fake bin first plus normal tool dirs.
TEST_PATH="$FAKE_BIN:/usr/local/bin:/usr/bin:/bin"

# --- disposable CA and server certificates ---------------------------------
CERT_DIR="$WORK_DIR/certs"
mkdir -p "$CERT_DIR"
CA_KEY="$CERT_DIR/ca.key"
CA_CERT="$CERT_DIR/huginn-ca.crt"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
  -keyout "$CA_KEY" -out "$CA_CERT" \
  -subj '/CN=Huginn Test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  >/dev/null 2>&1

make_server_cert() {
  local name="$1"
  local cn="$2"
  local san="$3"
  local key="$CERT_DIR/$name.key"
  local csr="$CERT_DIR/$name.csr"
  local cert="$CERT_DIR/$name.crt"
  local ext="$CERT_DIR/$name.ext"
  openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$key" -out "$csr" -subj "/CN=$cn" >/dev/null 2>&1
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$san" > "$ext"
  openssl x509 -req -in "$csr" -CA "$CA_CERT" -CAkey "$CA_KEY" \
    -CAcreateserial -out "$cert" -days 1 -sha256 -extfile "$ext" \
    >/dev/null 2>&1
}

make_server_cert good 127.0.0.1 'IP:127.0.0.1,DNS:localhost'
make_server_cert wrong other.example 'DNS:other.example'

CA_SHA256="$(sed '/-----/d' "$CA_CERT" | base64 -d | sha256sum)"
CA_SHA256="${CA_SHA256%% *}"
WRONG_SHA256="0000000000000000000000000000000000000000000000000000000000000000"

SINGLE_CA="$WORK_DIR/single-ca.crt"
cp "$CA_CERT" "$SINGLE_CA"

# --- fake worker binary that records how it was called ---------------------
FAKE_WORKER="$WORK_DIR/fake-worker"
cat > "$FAKE_WORKER" <<'EOF'
#!/usr/bin/env bash
if [ -n "${WORKER_LOG:-}" ]; then
  {
    printf 'args=%s\n' "$*"
    printf 'HUB_CA_CERT=%s\n' "${HUB_CA_CERT-<unset>}"
    printf 'HUGINN_ALLOW_INSECURE=%s\n' "${HUGINN_ALLOW_INSECURE-<unset>}"
  } >> "$WORKER_LOG"
  if [ "${1:-}" = "enroll" ] && [ -n "${TOKEN:-}" ]; then
    printf 'TOKEN_USED=%s\n' "$TOKEN" >> "$WORKER_LOG"
  fi
fi
exit 0
EOF
chmod +x "$FAKE_WORKER"

WORKER_HASH="$(sha256sum "$FAKE_WORKER")"
WORKER_HASH="${WORKER_HASH%% *}"

DATA_GOOD="$WORK_DIR/data-good"
DATA_WRONG="$WORK_DIR/data-wrong"
DATA_HTTP="$WORK_DIR/data-http"
mkdir -p "$DATA_GOOD/dist" "$DATA_WRONG/dist" "$DATA_HTTP/dist"
cp "$SINGLE_CA" "$DATA_GOOD/caddy-root.crt"
cp "$SINGLE_CA" "$DATA_WRONG/caddy-root.crt"
for data_dir in "$DATA_GOOD" "$DATA_WRONG" "$DATA_HTTP"; do
  cp "$FAKE_WORKER" "$data_dir/dist/huginn-worker-linux-amd64"
  printf '%s  huginn-worker-linux-amd64\n' "$WORKER_HASH" > "$data_dir/dist/checksums.txt"
done
mkdir -p "$DATA_GOOD/alt/dist"
cp "$FAKE_WORKER" "$DATA_GOOD/alt/dist/huginn-worker-linux-amd64"
printf '%s  huginn-worker-linux-amd64\n' "$WORKER_HASH" > "$DATA_GOOD/alt/dist/checksums.txt"

# --- minimal local HTTP/HTTPS server ---------------------------------------
cat > "$WORK_DIR/https_server.py" <<'PY'
import http.server
import os
import ssl
import sys

data_dir, cert, key, port_file = sys.argv[1:5]


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            body = b"ok\n"
        else:
            fpath = os.path.join(data_dir, path.lstrip("/"))
            if not os.path.isfile(fpath):
                self.send_response(404)
                self.end_headers()
                return
            with open(fpath, "rb") as handle:
                body = handle.read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
if cert != "-":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert, keyfile=key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
port = server.server_address[1]
with open(port_file + ".tmp", "w", encoding="utf-8") as handle:
    handle.write(str(port))
os.replace(port_file + ".tmp", port_file)
server.serve_forever()
PY

start_server() {
  local cert="$1"
  local key="$2"
  local data_dir="$3"
  local port_file="$4"
  rm -f "$port_file"
  python3 "$WORK_DIR/https_server.py" "$data_dir" "$cert" "$key" "$port_file" \
    >"${port_file}.log" 2>&1 &
  local pid=$!
  SERVER_PIDS+=("$pid")
  local tries=0
  while [ ! -s "$port_file" ] && [ "$tries" -lt 100 ]; do
    sleep 0.05
    tries=$((tries + 1))
  done
  if [ ! -s "$port_file" ]; then
    fail "test server did not start (see ${port_file}.log)"
  fi
  SERVER_PORT="$(cat "$port_file")"
}

start_server "$CERT_DIR/good.crt" "$CERT_DIR/good.key" "$DATA_GOOD" "$WORK_DIR/good.port"
GOOD_PORT="$SERVER_PORT"
start_server "$CERT_DIR/good.crt" "$CERT_DIR/good.key" "$DATA_GOOD" "$WORK_DIR/alt-good.port"
ALT_GOOD_PORT="$SERVER_PORT"
start_server "$CERT_DIR/wrong.crt" "$CERT_DIR/wrong.key" "$DATA_WRONG" "$WORK_DIR/wrong.port"
WRONG_PORT="$SERVER_PORT"
start_server "-" "-" "$DATA_HTTP" "$WORK_DIR/http.port"
HTTP_PORT="$SERVER_PORT"

# Grab a port where nothing listens, for the connection-refused case.
start_server "-" "-" "$DATA_HTTP" "$WORK_DIR/closed.port"
CLOSED_PORT="$SERVER_PORT"
CLOSED_PID="${SERVER_PIDS[${#SERVER_PIDS[@]} - 1]}"
kill "$CLOSED_PID" >/dev/null 2>&1 || true
wait "$CLOSED_PID" >/dev/null 2>&1 || true

# --- helpers -----------------------------------------------------------------
OUT_FILE=""
ERR_FILE=""
LAST_RC=0

run_install() {
  local name="$1"
  local hub_url="$2"
  local bin_dir="$3"
  local state_dir="$4"
  shift 4
  OUT_FILE="$WORK_DIR/$name.out"
  ERR_FILE="$WORK_DIR/$name.err"
  local curl_log="$WORK_DIR/$name.curl.log"
  local store_log="$WORK_DIR/$name.os-store.log"
  local worker_log="$WORK_DIR/$name.worker.log"
  mkdir -p "$bin_dir" "$state_dir" "$WORK_DIR/home" "$WORK_DIR/tmp"
  set +e
  env -i \
    PATH="$TEST_PATH" \
    HOME="$WORK_DIR/home" \
    TMPDIR="$WORK_DIR/tmp" \
    LANG=C \
    LC_ALL=C \
    HUB_URL="$hub_url" \
    TOKEN="test-enrollment-token" \
    BIN_DIR="$bin_dir" \
    STATE_DIR="$state_dir" \
    WORKER_LOG="$worker_log" \
    CURL_LOG="$curl_log" \
    OS_STORE_LOG="$store_log" \
    "$@" \
    "$BASH_BIN" "$INSTALL_SH" >"$OUT_FILE" 2>"$ERR_FILE"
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

assert_all_curl_lines_have() {
  local name="$1"
  local needle="$2"
  local msg="$3"
  local curl_log="$WORK_DIR/$name.curl.log"
  if [ ! -s "$curl_log" ]; then
    fail "$msg (no curl call was logged)"
  fi
  if grep -vF -- "$needle" "$curl_log" | grep -q .; then
    fail "$msg (missing '$needle' in $curl_log: $(cat "$curl_log"))"
  fi
}

assert_curl_lines_with_have() {
  local name="$1"
  local match="$2"
  local needle="$3"
  local msg="$4"
  local curl_log="$WORK_DIR/$name.curl.log"
  if ! grep -qF -- "$match" "$curl_log"; then
    fail "$msg (no curl call matched '$match' in $curl_log)"
  fi
  if grep -F -- "$match" "$curl_log" | grep -vF -- "$needle" | grep -q .; then
    fail "$msg (missing '$needle' in matching curl calls of $curl_log: $(cat "$curl_log"))"
  fi
}

assert_store_untouched() {
  local name="$1"
  local msg="$2"
  local store_log="$WORK_DIR/$name.os-store.log"
  if [ -s "$store_log" ]; then
    fail "$msg (OS trust store was touched: $(cat "$store_log"))"
  fi
}

assert_no_install() {
  local name="$1"
  local bin_dir="$2"
  local state_dir="$3"
  local msg="$4"
  if [ -e "$bin_dir/huginn-worker" ]; then
    fail "$msg (worker binary was installed)"
  fi
  local worker_log="$WORK_DIR/$name.worker.log"
  if [ -s "$worker_log" ]; then
    fail "$msg (worker was called: $(cat "$worker_log"))"
  fi
  if [ -e "$state_dir/hub-ca.crt" ]; then
    fail "$msg (hub CA file was written)"
  fi
  assert_store_untouched "$name" "$msg"
}

# --- case 1: missing fingerprint --------------------------------------------
CASE="missing-fingerprint"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE"
assert_failed "$CASE" "install without CA_SHA256 must fail when the CA is needed"
assert_file_has "$WORK_DIR/$CASE.err" "CA_SHA256" "error must name CA_SHA256"
assert_file_has "$WORK_DIR/$CASE.err" "sed '/-----/d'" "error must show the fingerprint command"
assert_file_has "$WORK_DIR/$CASE.err" "base64 -d" "error must show the base64 decode step"
assert_file_has "$WORK_DIR/$CASE.err" "sha256sum" "error must show the sha256sum step"
assert_no_install "$CASE" "$CASE_BIN" "$CASE_STATE" "missing fingerprint"
assert_file_lacks "$WORK_DIR/$CASE.curl.log" "/caddy-root.crt" "missing fingerprint must not fetch the CA"

# --- case 2: malformed fingerprint is rejected before any download ----------
CASE="malformed-fingerprint"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=not-a-sha256"
assert_failed "$CASE" "a malformed CA_SHA256 must fail"
assert_file_has "$WORK_DIR/$CASE.err" "64 hex" "error must say CA_SHA256 needs 64 hex characters"
assert_no_install "$CASE" "$CASE_BIN" "$CASE_STATE" "malformed fingerprint"
if [ -s "$WORK_DIR/$CASE.curl.log" ]; then
  fail "malformed CA_SHA256 must be rejected before any download: $(cat "$WORK_DIR/$CASE.curl.log")"
fi

# --- case 3: existing hub-ca.crt is not trusted on faith --------------------
CASE="reinstall-without-pin"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
mkdir -p "$CASE_STATE"
printf 'PREVIOUS CA\n' > "$CASE_STATE/hub-ca.crt"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE"
assert_failed "$CASE" "an existing hub-ca.crt must not replace the required fingerprint"
if [ -e "$CASE_BIN/huginn-worker" ]; then
  fail "reinstall without pin installed the worker"
fi
if [ -s "$WORK_DIR/$CASE.worker.log" ]; then
  fail "reinstall without pin used the worker/token: $(cat "$WORK_DIR/$CASE.worker.log")"
fi
if [ "$(cat "$CASE_STATE/hub-ca.crt")" != "PREVIOUS CA" ]; then
  fail "failed reinstall must leave the old hub CA intact"
fi
assert_store_untouched "$CASE" "reinstall without pin"
assert_file_lacks "$WORK_DIR/$CASE.curl.log" "/caddy-root.crt" "reinstall without pin must not fetch the CA"

# --- case 4: wrong fingerprint fails, nothing installed, old CA intact ------
CASE="wrong-fingerprint"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
mkdir -p "$CASE_STATE"
printf 'PREVIOUS CA\n' > "$CASE_STATE/hub-ca.crt"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$WRONG_SHA256"
assert_failed "$CASE" "a wrong CA_SHA256 must fail"
assert_file_has "$WORK_DIR/$CASE.err" "does not match" "error must explain the fingerprint mismatch"
if [ -e "$CASE_BIN/huginn-worker" ]; then
  fail "wrong fingerprint installed the worker binary"
fi
if [ -s "$WORK_DIR/$CASE.worker.log" ]; then
  fail "wrong fingerprint used the worker/token: $(cat "$WORK_DIR/$CASE.worker.log")"
fi
if [ "$(cat "$CASE_STATE/hub-ca.crt")" != "PREVIOUS CA" ]; then
  fail "wrong fingerprint must leave the old hub CA intact"
fi
assert_store_untouched "$CASE" "wrong fingerprint"
assert_file_has "$WORK_DIR/$CASE.curl.log" "/caddy-root.crt" "wrong fingerprint should have fetched the CA to check it"
assert_file_lacks "$WORK_DIR/$CASE.curl.log" "/dist/" "wrong fingerprint must not download the binary"

# --- case 5: good fingerprint installs the CA in the state dir only ---------
CASE="good-fingerprint"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256"
assert_ok "$CASE" "a matching CA_SHA256 must install"
if [ ! -x "$CASE_BIN/huginn-worker" ]; then
  fail "worker binary was not installed"
fi
assert_file_has "$WORK_DIR/$CASE.worker.log" "args=enroll" "worker should be enrolled"
assert_file_has "$WORK_DIR/$CASE.worker.log" "HUB_CA_CERT=$CASE_STATE/hub-ca.crt" \
  "enrollment must receive HUB_CA_CERT pointing at the state CA file"
assert_file_has "$WORK_DIR/$CASE.worker.log" "TOKEN_USED=test-enrollment-token" \
  "enrollment must use the token"
assert_file_has "$CASE_STATE/hub-ca.crt" "BEGIN CERTIFICATE" "hub-ca.crt must hold the CA"
GOOD_FILE_SHA="$(sed '/-----/d' "$CASE_STATE/hub-ca.crt" | tr -d '\r\n' | base64 -d | sha256sum)"
GOOD_FILE_SHA="${GOOD_FILE_SHA%% *}"
if [ "$GOOD_FILE_SHA" != "$CA_SHA256" ]; then
  fail "hub-ca.crt must hold the verified CA DER (got $GOOD_FILE_SHA)"
fi
CA_MODE="$(stat -c '%a' "$CASE_STATE/hub-ca.crt")"
if [ "$CA_MODE" != "600" ]; then
  fail "hub-ca.crt must be root-only (mode 600), got $CA_MODE"
fi
assert_store_untouched "$CASE" "good fingerprint"
if grep -F "/dist/" "$WORK_DIR/$CASE.curl.log" | grep -Eq '(-k|--insecure)'; then
  fail "binary/checksum downloads must not disable certificate validation"
fi
if grep -F "/dist/" "$WORK_DIR/$CASE.curl.log" | grep -vq -- "--cacert"; then
  fail "hub binary/checksum downloads must validate against --cacert"
fi
assert_all_curl_lines_have "$CASE" "--proto =https --proto-redir =https" \
  "https hub downloads must restrict curl to https and https redirects"

# --- case 6: explicit trust-on-first-use warns and still works --------------
CASE="insecure-tofu"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "INSECURE_TRUST_ON_FIRST_USE=1"
assert_ok "$CASE" "INSECURE_TRUST_ON_FIRST_USE=1 must allow an unpinned CA"
assert_file_has "$WORK_DIR/$CASE.out" "WARNING" "trust-on-first-use must print a warning"
assert_file_has "$WORK_DIR/$CASE.worker.log" "HUB_CA_CERT=$CASE_STATE/hub-ca.crt" \
  "trust-on-first-use must still pass the CA path to the worker"
assert_file_has "$CASE_STATE/hub-ca.crt" "BEGIN CERTIFICATE" "trust-on-first-use must store the CA"
assert_store_untouched "$CASE" "trust-on-first-use"

# --- case 7: a CA file with two certificates is refused ---------------------
CASE="two-certificates"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
cat "$SINGLE_CA" "$SINGLE_CA" > "$DATA_GOOD/caddy-root.crt"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256"
cp "$SINGLE_CA" "$DATA_GOOD/caddy-root.crt"
assert_failed "$CASE" "a CA file with two certificates must be refused"
assert_file_has "$WORK_DIR/$CASE.err" "exactly one" "error must require exactly one certificate"
assert_no_install "$CASE" "$CASE_BIN" "$CASE_STATE" "two certificates"

# --- case 8: DNS failure is not a certificate error -------------------------
CASE="dns-error"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://huginn-hub.invalid" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256"
assert_failed "$CASE" "a DNS failure must fail the install"
assert_file_has "$WORK_DIR/$CASE.err" "not a certificate trust error" \
  "DNS failure must be reported as not a certificate error"
assert_no_install "$CASE" "$CASE_BIN" "$CASE_STATE" "DNS failure"
assert_file_lacks "$WORK_DIR/$CASE.curl.log" "/caddy-root.crt" "DNS failure must not fetch the CA"

# --- case 9: connection refused is not a certificate error ------------------
CASE="server-closed"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$CLOSED_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256"
assert_failed "$CASE" "a closed server must fail the install"
assert_file_has "$WORK_DIR/$CASE.err" "not a certificate trust error" \
  "closed server must be reported as not a certificate error"
assert_no_install "$CASE" "$CASE_BIN" "$CASE_STATE" "server closed"
assert_file_lacks "$WORK_DIR/$CASE.curl.log" "/caddy-root.crt" "closed server must not fetch the CA"

# --- case 10: a certificate for another hostname is refused -----------------
CASE="wrong-hostname"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$WRONG_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256"
assert_failed "$CASE" "a certificate for another hostname must be refused"
assert_file_has "$WORK_DIR/$CASE.err" "still not trusted" \
  "hostname mismatch must fail after checking the CA"
assert_no_install "$CASE" "$CASE_BIN" "$CASE_STATE" "wrong hostname"
assert_file_has "$WORK_DIR/$CASE.curl.log" "/caddy-root.crt" "wrong hostname should have fetched the CA"
assert_file_lacks "$WORK_DIR/$CASE.curl.log" "/dist/" "wrong hostname must not download the binary"

# --- case 11: a plain http hub needs no CA ----------------------------------
CASE="http-hub"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "http://127.0.0.1:$HTTP_PORT" "$CASE_BIN" "$CASE_STATE"
assert_ok "$CASE" "an http hub must install without a CA"
assert_file_has "$WORK_DIR/$CASE.worker.log" "args=enroll" "http hub should still enroll"
assert_file_has "$WORK_DIR/$CASE.worker.log" "HUGINN_ALLOW_INSECURE=1" \
  "http hub enrollment must allow insecure transport"
assert_file_has "$WORK_DIR/$CASE.worker.log" "HUB_CA_CERT=<unset>" \
  "http hub must not pass a CA path to the worker"
if [ -e "$CASE_STATE/hub-ca.crt" ]; then
  fail "http hub must not fetch or store a CA"
fi
assert_store_untouched "$CASE" "http hub"
assert_file_lacks "$WORK_DIR/$CASE.curl.log" "/caddy-root.crt" "http hub must not fetch the CA"
assert_all_curl_lines_have "$CASE" "--proto =http,https" \
  "http hub downloads must restrict curl to http and https"
if grep -F -- "--proto-redir =https" "$WORK_DIR/$CASE.curl.log" | grep -q .; then
  fail "http hub downloads must not force https redirects"
fi

# --- case 12: CRLF CA PEM is accepted and rewritten canonically -------------
CASE="crlf-ca"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
sed 's/$/\r/' "$SINGLE_CA" > "$DATA_GOOD/caddy-root.crt"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256"
cp "$SINGLE_CA" "$DATA_GOOD/caddy-root.crt"
assert_ok "$CASE" "a CRLF CA PEM must be accepted"
if [ ! -e "$CASE_STATE/hub-ca.crt" ]; then
  fail "CRLF CA must install hub-ca.crt"
fi
CRLF_FILE_SHA="$(sed '/-----/d' "$CASE_STATE/hub-ca.crt" | tr -d '\r\n' | base64 -d | sha256sum)"
CRLF_FILE_SHA="${CRLF_FILE_SHA%% *}"
if [ "$CRLF_FILE_SHA" != "$CA_SHA256" ]; then
  fail "CRLF CA must install the verified CA DER (got $CRLF_FILE_SHA)"
fi
if grep -q $'\r' "$CASE_STATE/hub-ca.crt"; then
  fail "hub-ca.crt must be rewritten without CR characters"
fi

# --- case 13: text before the PEM block is never copied ---------------------
CASE="pem-prefix"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
{ printf 'leading text before the certificate\n'; cat "$SINGLE_CA"; } > "$DATA_GOOD/caddy-root.crt"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256"
cp "$SINGLE_CA" "$DATA_GOOD/caddy-root.crt"
if [ "$LAST_RC" -eq 0 ]; then
  if [ ! -e "$CASE_STATE/hub-ca.crt" ]; then
    fail "prefix-cleaned CA succeeded without installing hub-ca.crt"
  fi
  if grep -qF "leading text before the certificate" "$CASE_STATE/hub-ca.crt"; then
    fail "hub-ca.crt must never copy text outside the PEM block"
  fi
  PREFIX_FILE_SHA="$(sed '/-----/d' "$CASE_STATE/hub-ca.crt" | tr -d '\r\n' | base64 -d | sha256sum)"
  PREFIX_FILE_SHA="${PREFIX_FILE_SHA%% *}"
  if [ "$PREFIX_FILE_SHA" != "$CA_SHA256" ]; then
    fail "prefix-cleaned CA must install the verified CA DER (got $PREFIX_FILE_SHA)"
  fi
else
  if [ -e "$CASE_STATE/hub-ca.crt" ]; then
    fail "a refused CA with leading text must not install hub-ca.crt"
  fi
  if [ -e "$CASE_BIN/huginn-worker" ]; then
    fail "a refused CA with leading text must not install the worker"
  fi
fi

# --- case 14: BINARY_BASE_URL on another server has no --cacert ------------
CASE="other-binary-server"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256" \
  "BINARY_BASE_URL=http://127.0.0.1:$HTTP_PORT/dist" \
  "ALLOW_INSECURE_BINARY_URL=1"
assert_ok "$CASE" "downloads from another BINARY_BASE_URL server must install with an explicit opt-in"
if ! grep -qF "127.0.0.1:$HTTP_PORT/dist/" "$WORK_DIR/$CASE.curl.log"; then
  fail "expected downloads from the other BINARY_BASE_URL server"
fi
if grep -F "127.0.0.1:$HTTP_PORT/dist/" "$WORK_DIR/$CASE.curl.log" | grep -q -- "--cacert"; then
  fail "downloads from another BINARY_BASE_URL server must not use --cacert"
fi
assert_curl_lines_with_have "$CASE" "127.0.0.1:$HTTP_PORT/dist/" "--proto =http,https" \
  "plaintext binary downloads must restrict curl to http and https"

# --- case 14b: plaintext BINARY_BASE_URL is refused for an https hub --------
CASE="insecure-binary-url"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256" \
  "BINARY_BASE_URL=http://127.0.0.1:$HTTP_PORT/dist"
assert_failed "$CASE" "an http BINARY_BASE_URL under an https HUB_URL must fail without ALLOW_INSECURE_BINARY_URL=1"
assert_file_has "$WORK_DIR/$CASE.err" "BINARY_BASE_URL" \
  "the error must name BINARY_BASE_URL"
assert_file_has "$WORK_DIR/$CASE.err" "ALLOW_INSECURE_BINARY_URL" \
  "the error must name ALLOW_INSECURE_BINARY_URL"
assert_no_install "$CASE" "$CASE_BIN" "$CASE_STATE" "insecure binary URL"
assert_file_lacks "$WORK_DIR/$CASE.curl.log" "/dist/" \
  "an insecure binary URL must be refused before downloading the worker"

# --- case 15: BINARY_BASE_URL on the same host with another path uses --cacert
CASE="same-host-other-path"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256" \
  "BINARY_BASE_URL=https://127.0.0.1:$GOOD_PORT/alt/dist"
assert_ok "$CASE" "downloads from the same host with another path must install"
if ! grep -qF "127.0.0.1:$GOOD_PORT/alt/dist/" "$WORK_DIR/$CASE.curl.log"; then
  fail "expected downloads from the alternate path on the hub host"
fi
if grep -F "127.0.0.1:$GOOD_PORT/alt/dist/" "$WORK_DIR/$CASE.curl.log" | grep -vq -- "--cacert"; then
  fail "downloads from the same host with another path must use --cacert"
fi

# --- case 16: BINARY_BASE_URL on the same host with another port uses --cacert
CASE="same-host-other-port"
CASE_DIR="$WORK_DIR/$CASE"
CASE_BIN="$CASE_DIR/bin"
CASE_STATE="$CASE_DIR/state"
run_install "$CASE" "https://127.0.0.1:$GOOD_PORT" "$CASE_BIN" "$CASE_STATE" \
  "CA_SHA256=$CA_SHA256" \
  "BINARY_BASE_URL=https://127.0.0.1:$ALT_GOOD_PORT/dist"
assert_ok "$CASE" "downloads from the same host with another port must install"
if ! grep -qF "127.0.0.1:$ALT_GOOD_PORT/dist/" "$WORK_DIR/$CASE.curl.log"; then
  fail "expected downloads from the alternate port on the hub host"
fi
if grep -F "127.0.0.1:$ALT_GOOD_PORT/dist/" "$WORK_DIR/$CASE.curl.log" | grep -vq -- "--cacert"; then
  fail "downloads from the same host with another port must use --cacert"
fi

# --- url_host unit checks ----------------------------------------------------
URL_HOST_FN="$(sed -n '/^url_host() {/,/^}/p' "$INSTALL_SH")"
if [ -z "$URL_HOST_FN" ]; then
  fail "could not extract url_host from install.sh"
fi
eval "$URL_HOST_FN"
assert_url_host() {
  local url="$1"
  local expected="$2"
  local got
  got="$(url_host "$url")"
  if [ "$got" != "$expected" ]; then
    fail "url_host '$url' = '$got', expected '$expected'"
  fi
}
assert_url_host "https://hub.example" "hub.example"
assert_url_host "https://HUB.EXAMPLE:8443/some/path?x=1" "hub.example"
assert_url_host "https://hub.example?x=1" "hub.example"
assert_url_host "https://[2001:DB8::1]:8443/path" "2001:db8::1"
assert_url_host "https://user@hub.example/" ""
assert_url_host "http://hub.example/" ""
assert_url_host "https://hub.example.evil/" "hub.example.evil"

printf 'PASS: install CA pin tests\n'
