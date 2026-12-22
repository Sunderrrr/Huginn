#!/usr/bin/env bash
#
# caddy-client-ip.test.sh — verify the Caddy edge resolves the real client IP.
#
# Runs the real deploy/Caddyfile in a container, with a second Caddy container
# sharing its network namespace to act as the hub (:8000) and MCP (:9000)
# backends. Checks that a forged X-Forwarded-For is ignored by default, is
# honored only from HUGINN_EDGE_TRUSTED_PROXIES, and that strict mode keeps
# the rightmost untrusted address.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
CADDYFILE="$REPO_DIR/deploy/Caddyfile"
COMPOSE_FILE="$REPO_DIR/deploy/docker-compose.prod.yml"

if [ -n "${CONTAINER_ENGINE:-}" ]; then
  ENGINE="$CONTAINER_ENGINE"
else
  ENGINE=""
  for candidate in docker podman; do
    if command -v "$candidate" >/dev/null 2>&1; then
      ENGINE="$candidate"
      break
    fi
  done
fi
if [ -z "$ENGINE" ] || ! command -v "$ENGINE" >/dev/null 2>&1; then
  printf 'FAIL: no usable container engine (set CONTAINER_ENGINE to docker or podman)\n' >&2
  exit 1
fi

if [ -z "${CADDY_IMAGE:-}" ]; then
  CADDY_IMAGE="$(awk '
    /^  caddy:/ { in_caddy = 1; next }
    in_caddy && /^  [^ ]/ { in_caddy = 0 }
    in_caddy && /^    image:/ { sub(/^    image:[[:space:]]*/, ""); print; exit }
  ' "$COMPOSE_FILE")"
fi
if [ -z "${CADDY_IMAGE:-}" ]; then
  printf 'FAIL: could not read the caddy image from %s\n' "$COMPOSE_FILE" >&2
  exit 1
fi

SUFFIX="$$-$RANDOM"
CADDY_CTR="huginn-caddy-ip-edge-$SUFFIX"
MOCK_CTR="huginn-caddy-ip-mock-$SUFFIX"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-caddy-ip.XXXXXX")"
CERT="$WORK_DIR/certs/huginn.crt"
KEY="$WORK_DIR/certs/huginn.key"

cleanup() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ]; then
    printf '\n--- logs: %s ---\n' "$CADDY_CTR" >&2
    "$ENGINE" logs "$CADDY_CTR" >&2 || true
    printf '\n--- logs: %s ---\n' "$MOCK_CTR" >&2
    "$ENGINE" logs "$MOCK_CTR" >&2 || true
  fi
  "$ENGINE" rm -f "$MOCK_CTR" >/dev/null 2>&1 || true
  "$ENGINE" rm -f "$CADDY_CTR" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

mkdir -p "$WORK_DIR/certs"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
  -keyout "$KEY" -out "$CERT" \
  -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  >/dev/null 2>&1

cat > "$WORK_DIR/mock.Caddyfile" <<'EOF'
{
	admin off
}

:8000 {
	respond "hub|{header.X-Forwarded-For}|{header.X-Real-IP}" 200
}

:9000 {
	respond "mcp|{header.X-Forwarded-For}|{header.X-Real-IP}" 200
}
EOF

"$ENGINE" run -d --name "$CADDY_CTR" \
  -p '127.0.0.1::443' \
  --add-host hub:127.0.0.1 \
  --add-host mcp:127.0.0.1 \
  --add-host dashboard:127.0.0.1 \
  -e HUGINN_DOMAIN=localhost \
  -v "$CADDYFILE:/etc/caddy/Caddyfile:ro" \
  -v "$WORK_DIR/certs:/etc/caddy/certs:ro" \
  "$CADDY_IMAGE" >/dev/null

"$ENGINE" run -d --name "$MOCK_CTR" \
  --network "container:$CADDY_CTR" \
  -v "$WORK_DIR/mock.Caddyfile:/etc/caddy/Caddyfile:ro" \
  "$CADDY_IMAGE" >/dev/null

if ! mapping="$("$ENGINE" port "$CADDY_CTR" 443/tcp)"; then
  fail "cannot determine the published HTTPS port for $CADDY_CTR"
fi
mapping_line=""
read -r mapping_line _ <<< "$mapping" || true
PORT="${mapping_line##*:}"
if [ -z "$PORT" ] || ! [[ "$PORT" =~ ^[0-9]+$ ]]; then
  fail "cannot determine the published HTTPS port for $CADDY_CTR (got: $mapping)"
fi

ready=0
attempt=0
while [ "$attempt" -lt 60 ]; do
  if curl -fsS --noproxy '*' --cacert "$CERT" \
      --resolve "localhost:$PORT:127.0.0.1" \
      "https://localhost:$PORT/healthz" >/dev/null 2>&1; then
    ready=1
    break
  fi
  attempt=$((attempt + 1))
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  fail "Caddy did not become ready on https://localhost:$PORT"
fi

fetch() {
  local path="$1"
  local forged="$2"
  curl -fsS --noproxy '*' --cacert "$CERT" \
    --resolve "localhost:$PORT:127.0.0.1" \
    -H "X-Forwarded-For: $forged" \
    "https://localhost:$PORT$path"
}

METRICS_CODE=""
METRICS_BODY=""
metrics_response() {
  local path="$1"
  local host="$2"
  local forged="$3"
  local out="$WORK_DIR/metrics-body"
  METRICS_CODE="$(curl -sS --noproxy '*' --cacert "$CERT" \
    --resolve "localhost:$PORT:127.0.0.1" \
    -H "Host: $host" \
    -H "X-Forwarded-For: $forged" \
    -o "$out" -w '%{http_code}' \
    "https://localhost:$PORT$path")"
  METRICS_BODY="$(<"$out")"
}

RESP_SERVICE=""
RESP_XFF=""
RESP_XRI=""
parse_body() {
  local body="$1"
  local rest
  RESP_SERVICE="${body%%|*}"
  rest="${body#*|}"
  RESP_XFF="${rest%%|*}"
  RESP_XRI="${rest#*|}"
}

# The certificate pair is mounted: Caddy must not ask an issuer for another one.
if "$ENGINE" logs "$CADDY_CTR" 2>&1 | grep -F '"obtaining certificate"' >/dev/null; then
  fail "Caddy asks an issuer for a certificate although one is configured"
fi
printf 'PASS: Caddy uses only the mounted certificate\n'

# Case 1: no trusted proxies (Caddyfile default is loopback only). A forged
# X-Forwarded-For must be overwritten with the immediate peer address.
body="$(fetch /api/edge-check 203.0.113.9)"
parse_body "$body"
if [ "$RESP_SERVICE" != "hub" ]; then
  fail "case 1: expected a hub response, got: $body"
fi
if [ -z "$RESP_XFF" ] || [ "$RESP_XFF" = "203.0.113.9" ]; then
  fail "case 1: hub received X-Forwarded-For '$RESP_XFF' instead of the peer IP"
fi
PEER_IP="$RESP_XFF"

body="$(fetch /mcp 203.0.113.9)"
parse_body "$body"
if [ "$RESP_SERVICE" != "mcp" ]; then
  fail "case 1: expected an MCP response, got: $body"
fi
if [ "$RESP_XRI" != "$PEER_IP" ]; then
  fail "case 1: MCP received X-Real-IP '$RESP_XRI' instead of peer '$PEER_IP'"
fi
printf 'PASS: without HUGINN_EDGE_TRUSTED_PROXIES the forged X-Forwarded-For is ignored (peer %s)\n' "$PEER_IP"

# Case 2: trust the observed peer address; the forwarded client IP is used.
if ! "$ENGINE" exec -e "HUGINN_EDGE_TRUSTED_PROXIES=$PEER_IP/32" "$CADDY_CTR" \
    caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null; then
  fail "case 2: failed to reload Caddy with HUGINN_EDGE_TRUSTED_PROXIES=$PEER_IP/32"
fi

body="$(fetch /api/edge-check 203.0.113.9)"
parse_body "$body"
if [ "$RESP_SERVICE" != "hub" ]; then
  fail "case 2: expected a hub response, got: $body"
fi
if [ "$RESP_XFF" != "203.0.113.9" ]; then
  fail "case 2: hub received X-Forwarded-For '$RESP_XFF', expected 203.0.113.9"
fi

body="$(fetch /mcp 203.0.113.9)"
parse_body "$body"
if [ "$RESP_SERVICE" != "mcp" ]; then
  fail "case 2: expected an MCP response, got: $body"
fi
if [ "$RESP_XRI" != "203.0.113.9" ]; then
  fail "case 2: MCP received X-Real-IP '$RESP_XRI', expected 203.0.113.9"
fi
printf 'PASS: with HUGINN_EDGE_TRUSTED_PROXIES=%s/32 the trusted X-Forwarded-For reaches hub and MCP (203.0.113.9)\n' "$PEER_IP"

# Case 3: strict mode takes the rightmost untrusted address, so a client
# cannot prepend a fake IP to the list.
body="$(fetch /api/edge-check '198.51.100.1, 203.0.113.9')"
parse_body "$body"
if [ "$RESP_SERVICE" != "hub" ]; then
  fail "case 3: expected a hub response, got: $body"
fi
if [ "$RESP_XFF" != "203.0.113.9" ]; then
  fail "case 3: hub received X-Forwarded-For '$RESP_XFF', expected 203.0.113.9 (never 198.51.100.1)"
fi

body="$(fetch /mcp '198.51.100.1, 203.0.113.9')"
parse_body "$body"
if [ "$RESP_SERVICE" != "mcp" ]; then
  fail "case 3: expected an MCP response, got: $body"
fi
if [ "$RESP_XRI" != "203.0.113.9" ]; then
  fail "case 3: MCP received X-Real-IP '$RESP_XRI', expected 203.0.113.9 (never 198.51.100.1)"
fi
printf 'PASS: strict trusted proxies keep the rightmost untrusted IP (203.0.113.9, never 198.51.100.1)\n'

# Case 4: /metrics is gated on the TCP peer address, never on Host or a
# forwarded header. Unset HUGINN_METRICS_ALLOWED_CIDRS means loopback only,
# and the test peer is not loopback (even though its X-Forwarded-For is now
# trusted from case 2).
metrics_response /metrics localhost 127.0.0.1
if [ "$METRICS_CODE" != "403" ]; then
  fail "case 4: /metrics with Host localhost returned $METRICS_CODE, expected 403"
fi
metrics_response /metrics example.test 127.0.0.1
if [ "$METRICS_CODE" != "403" ]; then
  fail "case 4: /metrics with another Host returned $METRICS_CODE, expected 403"
fi
metrics_response /metrics/foo example.test 127.0.0.1
if [ "$METRICS_CODE" != "403" ]; then
  fail "case 4: /metrics/foo with another Host returned $METRICS_CODE, expected 403"
fi
printf 'PASS: without HUGINN_METRICS_ALLOWED_CIDRS /metrics answers 403 regardless of Host or forged X-Forwarded-For\n'

# Case 5: allow the observed peer address explicitly; /metrics reaches the hub.
if ! "$ENGINE" exec -e "HUGINN_METRICS_ALLOWED_CIDRS=$PEER_IP/32" "$CADDY_CTR" \
    caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null; then
  fail "case 5: failed to reload Caddy with HUGINN_METRICS_ALLOWED_CIDRS=$PEER_IP/32"
fi
metrics_response /metrics localhost 203.0.113.9
if [ "$METRICS_CODE" != "200" ] || [ "${METRICS_BODY%%|*}" != "hub" ]; then
  fail "case 5: /metrics from allowed peer returned $METRICS_CODE ($METRICS_BODY), expected 200 from hub"
fi
metrics_response /metrics/foo example.test 203.0.113.9
if [ "$METRICS_CODE" != "200" ] || [ "${METRICS_BODY%%|*}" != "hub" ]; then
  fail "case 5: /metrics/foo with another Host from allowed peer returned $METRICS_CODE ($METRICS_BODY), expected 200 from hub"
fi
printf 'PASS: with HUGINN_METRICS_ALLOWED_CIDRS=%s/32 /metrics reaches the hub (200)\n' "$PEER_IP"

# Case 6: a CDN in front of the hub caches .exe files by default and would mix
# an old binary with a new manifest, so /dist must forbid any storage. A 404
# carries the header too: the test mounts no artifacts.
dist_headers="$(curl -sS --noproxy '*' --cacert "$CERT" \
  --resolve "localhost:$PORT:127.0.0.1" -o /dev/null -D - \
  "https://localhost:$PORT/dist/huginn-worker-windows-amd64.exe" | tr -d '\r')"
if ! grep -qix 'cache-control: no-store' <<< "$dist_headers"; then
  fail "case 6: /dist does not answer Cache-Control: no-store, got: $dist_headers"
fi
printf 'PASS: /dist files are never stored by a cache\n'
