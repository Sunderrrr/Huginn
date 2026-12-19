#!/usr/bin/env bash
#
# Huginn worker installer.
#
#   curl -fsSL  https://<hub>/install.sh | HUB_URL=https://<hub> TOKEN=<token> bash
#   # for a hub with a self-signed (internal CA) cert, fetch the script with -k:
#   curl -fsSLk https://<hub>/install.sh | HUB_URL=https://<hub> TOKEN=<token> bash
#
# Detects the architecture, downloads the matching worker binary FROM THE HUB,
# verifies its SHA-256 against the published checksums, installs it, enrolls with
# the hub, and sets up the systemd service. The VM is PENDING until approved.
#
# If the hub uses a self-signed/internal CA, the installer fetches the hub's CA
# root (trust-on-first-use) and installs it into the system trust store, so the
# binary download and the worker's own TLS connections are verified.
#
# Environment:
#   HUB_URL          (required) base URL of the hub, e.g. https://192.0.2.1
#   TOKEN            (required) enrollment token from the dashboard
#   NAME             (optional) friendly VM name (defaults to hostname)
#   BINARY_BASE_URL  (optional) where to fetch the binary + checksums.txt
#                    (default: $HUB_URL/dist; set to a GitHub releases URL to use
#                    published releases instead)
#   BIN_DIR          (optional) install directory (default /usr/local/bin)
#   MAX_EXEC_MODE    (optional) local ceiling on the hub exec mode:
#                    whitelist (default), custom or unrestricted
#
set -euo pipefail

HUB_URL="${HUB_URL:-}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
BINARY_NAME="huginn-worker"
STATE_DIR="${STATE_DIR:-/etc/huginn}"
MAX_EXEC_MODE="${MAX_EXEC_MODE:-}"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
err() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

require_cmd() { command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"; }

main() {
  [ -n "$HUB_URL" ]      || err "HUB_URL is required"
  [ -n "${TOKEN:-}" ]    || err "TOKEN is required"
  case "${MAX_EXEC_MODE}" in
    "" | whitelist | custom | unrestricted) ;;
    *) err "invalid MAX_EXEC_MODE '${MAX_EXEC_MODE}' (expected whitelist, custom or unrestricted)" ;;
  esac
  HUB_URL="${HUB_URL%/}"

  require_cmd curl
  require_cmd sha256sum
  require_cmd uname

  if [ "$(id -u)" -ne 0 ]; then
    err "please run as root (writes to ${BIN_DIR} and installs a systemd unit)"
  fi

  local arch
  arch="$(detect_arch)"
  log "architecture: ${arch}"

  ensure_hub_trust

  local base="${BINARY_BASE_URL:-${HUB_URL}/dist}"
  local asset="${BINARY_NAME}-linux-${arch}"
  local tmp
  tmp="$(mktemp -d)"
  # ${tmp:-} so the EXIT trap is safe under `set -u` after locals go out of scope.
  trap 'rm -rf "${tmp:-}"' EXIT

  log "downloading ${asset} from ${base}"
  curl -fsSL "${base}/${asset}" -o "${tmp}/${asset}"
  curl -fsSL "${base}/checksums.txt" -o "${tmp}/checksums.txt"

  log "verifying checksum"
  ( cd "${tmp}" && grep " ${asset}\$" checksums.txt | sha256sum -c - ) \
    || err "checksum verification failed"

  log "installing ${BIN_DIR}/${BINARY_NAME}"
  install -m 0755 "${tmp}/${asset}" "${BIN_DIR}/${BINARY_NAME}"

  # If the hub is plaintext HTTP, the worker must opt into insecure transport.
  case "$HUB_URL" in
    http://*) export HUGINN_ALLOW_INSECURE=1 ;;
  esac

  log "enrolling with ${HUB_URL}"
  local enroll_cmd=("${BIN_DIR}/${BINARY_NAME}" enroll --state-dir "${STATE_DIR}")
  if [ -n "${MAX_EXEC_MODE}" ]; then
    enroll_cmd+=(--max-exec-mode "${MAX_EXEC_MODE}")
  fi
  if [ -n "${HUB_CA_CERT_PATH}" ]; then
    HUB_URL="$HUB_URL" TOKEN="$TOKEN" NAME="${NAME:-}" HUB_CA_CERT="$HUB_CA_CERT_PATH" \
      "${enroll_cmd[@]}"
  else
    HUB_URL="$HUB_URL" TOKEN="$TOKEN" NAME="${NAME:-}" \
      "${enroll_cmd[@]}"
  fi

  log "installing systemd service"
  "${BIN_DIR}/${BINARY_NAME}" install-service --state-dir "${STATE_DIR}" "${BIN_DIR}/${BINARY_NAME}"

  # install-service enables the unit but does not restart an already-running
  # instance: a worker from a previous install (or an upgraded binary) would
  # keep running with the old in-memory state and never pick up the new
  # hub URL / CA. Restart so the enrolled state is loaded immediately.
  if systemctl is-active --quiet huginn-worker 2>/dev/null; then
    log "restarting huginn-worker to pick up the new state"
    systemctl restart huginn-worker || true
  fi

  log "to change it: huginn-worker set-max-exec-mode <whitelist|custom|unrestricted> --state-dir ${STATE_DIR} then restart huginn-worker"
  log "done. Approve this VM in the dashboard to activate it."
  log "to remove Huginn from this machine later: curl -fsSLk ${HUB_URL}/uninstall.sh | bash"
}

detect_arch() {
  case "$(uname -m)" in
    x86_64 | amd64) echo "amd64" ;;
    aarch64 | arm64) echo "arm64" ;;
    *) err "unsupported architecture: $(uname -m)" ;;
  esac
}

# Make the hub's TLS trusted. No-op for HTTP or an already-trusted cert; otherwise
# fetch the hub's CA root (trust-on-first-use) and install it into the system
# trust store, handling the major distro families:
#   Debian/Ubuntu  /usr/local/share/ca-certificates/  + update-ca-certificates
#   RHEL/Fedora    /etc/pki/ca-trust/source/anchors/ + update-ca-trust
#   SUSE           /etc/pki/trust/anchors/           + update-ca-certificates
#   Arch           /etc/ca-certificates/trust-source/anchors/ + trust
#   Alpine         /usr/local/share/ca-certificates/ + update-ca-certificates
# On success, sets HUB_CA_CERT_PATH so the worker (rustls) can trust the
# hub even though rustls does not read the OS trust store.
HUB_CA_CERT_PATH=""
ensure_hub_trust() {
  case "$HUB_URL" in
    http://*) return 0 ;;
  esac

  # Resolve the distro-specific CA destination up front, so we can hand its
  # path to the worker (rustls does not read the OS trust store) even when
  # the hub is already trusted by the system store.
  local ca_dst="" ca_cmd=""
  if command -v update-ca-trust >/dev/null 2>&1; then
    ca_dst="/etc/pki/ca-trust/source/anchors/huginn-hub-ca.crt"
    ca_cmd="update-ca-trust extract"
  elif [ -d /etc/pki/trust/anchors ] 2>/dev/null; then
    ca_dst="/etc/pki/trust/anchors/huginn-hub-ca.crt"
    ca_cmd="update-ca-certificates"
  elif [ -d /etc/ca-certificates/trust-source/anchors ] 2>/dev/null; then
    ca_dst="/etc/ca-certificates/trust-source/anchors/huginn-hub-ca.crt"
    ca_cmd="trust extract-compat"
  elif command -v update-ca-certificates >/dev/null 2>&1; then
    ca_dst="/usr/local/share/ca-certificates/huginn-hub-ca.crt"
    ca_cmd="update-ca-certificates"
  else
    err "no CA trust store found (tried update-ca-trust, /etc/pki/trust, /etc/ca-certificates, update-ca-certificates)"
  fi

  if curl -fsS "${HUB_URL}/healthz" >/dev/null 2>&1; then
    # Already trusted (system store has the CA, or a previous run fetched
    # it). Expose the file path so rustls can use it too.
    if [ -s "${ca_dst}" ]; then
      HUB_CA_CERT_PATH="${ca_dst}"
    fi
    return 0
  fi

  log "hub certificate not trusted; installing the hub CA (trust-on-first-use)"
  log "installing hub CA to ${ca_dst}"
  curl -fsSLk "${HUB_URL}/caddy-root.crt" -o "${ca_dst}" \
    || err "could not fetch the hub CA from ${HUB_URL}/caddy-root.crt"
  ${ca_cmd} >/dev/null 2>&1 || true
  HUB_CA_CERT_PATH="${ca_dst}"
  curl -fsS "${HUB_URL}/healthz" >/dev/null 2>&1 \
    || err "hub still not trusted after installing its CA"
}

main "$@"
