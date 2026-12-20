#!/usr/bin/env bash
#
# Huginn worker installer.
#
# Use the install command shown on this VM's page in the dashboard, with a
# fresh enrollment token. For a hub behind a private CA, pass CA_SHA256 (the
# SHA-256 of the hub CA certificate in DER form, obtained over a trusted
# channel). INSECURE_TRUST_ON_FIRST_USE=1 accepts the first CA seen instead,
# with a warning; it does not authenticate the hub.
#
# Detects the architecture, downloads the matching worker binary FROM THE HUB,
# verifies its SHA-256 against the published checksums, installs it, enrolls with
# the hub, and sets up the systemd service. The VM is PENDING until approved.
#
# If the hub uses a self-signed/internal CA, the installer keeps the CA root in
# the state directory (hub-ca.crt, root-only), validates the hub against it, and
# passes it to the worker through HUB_CA_CERT. It never modifies the OS trust
# store.
#
# Environment:
#   HUB_URL          (required) base URL of the hub, e.g. https://192.0.2.1
#   TOKEN            (required) enrollment token from the dashboard
#   CA_SHA256        (optional) expected SHA-256 (64 hex) of the hub CA
#                    certificate in DER form; required when the hub's CA is not
#                    already trusted by the OS
#   INSECURE_TRUST_ON_FIRST_USE  (optional) set to 1 to accept an unpinned hub CA
#                    on first use, with a warning
#   NAME             (optional) friendly VM name (defaults to hostname)
#   BINARY_BASE_URL  (optional) where to fetch the binary + checksums.txt
#                    (default: $HUB_URL/dist; set to a GitHub releases URL to use
#                    published releases instead)
#   ALLOW_INSECURE_BINARY_URL  (optional) set to 1 to allow an http://
#                    BINARY_BASE_URL when HUB_URL is https://
#   BIN_DIR          (optional) install directory (default /usr/local/bin)
#   STATE_DIR        (optional) worker state directory (default /etc/huginn)
#   MAX_EXEC_MODE    (optional) local ceiling on the hub exec mode:
#                    whitelist (default), custom or unrestricted
#
set -euo pipefail

HUB_URL="${HUB_URL:-}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
BINARY_NAME="huginn-worker"
STATE_DIR="${STATE_DIR:-/etc/huginn}"
MAX_EXEC_MODE="${MAX_EXEC_MODE:-}"
CA_SHA256="${CA_SHA256:-}"
INSECURE_TRUST_ON_FIRST_USE="${INSECURE_TRUST_ON_FIRST_USE:-}"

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
  if [ -n "$CA_SHA256" ]; then
    case "$CA_SHA256" in
      *[!0-9A-Fa-f]* | "") err "CA_SHA256 must be a SHA-256 fingerprint (64 hex characters)" ;;
    esac
    [ "${#CA_SHA256}" -eq 64 ] \
      || err "CA_SHA256 must be a SHA-256 fingerprint (64 hex characters)"
    CA_SHA256="$(printf '%s' "$CA_SHA256" | tr '[:upper:]' '[:lower:]')"
  fi
  case "$INSECURE_TRUST_ON_FIRST_USE" in
    "" | 0 | 1) ;;
    *) err "invalid INSECURE_TRUST_ON_FIRST_USE='${INSECURE_TRUST_ON_FIRST_USE}' (expected 1)" ;;
  esac
  HUB_URL="${HUB_URL%/}"

  if [ -n "${BINARY_BASE_URL:-}" ]; then
    case "${HUB_URL,,}" in
      https://*)
        case "${BINARY_BASE_URL,,}" in
          http://*)
            [ "${ALLOW_INSECURE_BINARY_URL:-}" = "1" ] \
              || err "BINARY_BASE_URL uses http:// while HUB_URL is https://; use an https BINARY_BASE_URL or set ALLOW_INSECURE_BINARY_URL=1 to allow plaintext binary downloads"
            ;;
        esac
        ;;
    esac
  fi

  require_cmd curl
  require_cmd sha256sum
  require_cmd base64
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
  hub_curl "${base}/${asset}" -fsSL -o "${tmp}/${asset}"
  hub_curl "${base}/checksums.txt" -fsSL -o "${tmp}/checksums.txt"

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
  log "to remove Huginn from this machine later, run the uninstall command shown on this VM's page in the dashboard."
}

detect_arch() {
  case "$(uname -m)" in
    x86_64 | amd64) echo "amd64" ;;
    aarch64 | arm64) echo "arm64" ;;
    *) err "unsupported architecture: $(uname -m)" ;;
  esac
}

# Prints the lowercased host of an https URL (IPv6 brackets removed, port,
# path, query and fragment dropped). Prints nothing for another scheme, a URL
# carrying credentials, or a malformed authority.
url_host() {
  local url="$1"
  local rest authority host after port
  case "$url" in
    [Hh][Tt][Tt][Pp][Ss]://*) ;;
    *) return 0 ;;
  esac
  rest="${url#*://}"
  authority="${rest%%[/?#]*}"
  case "$authority" in
    *@*) return 0 ;;
  esac
  if [[ "$authority" == \[*\]* ]]; then
    after="${authority#*\]}"
    case "$after" in
      "") ;;
      :[0-9]*) ;;
      *) return 0 ;;
    esac
    host="${authority#\[}"
    host="${host%%\]*}"
  else
    case "$authority" in
      *:*)
        host="${authority%:*}"
        port="${authority##*:}"
        case "$port" in
          "" | *[!0-9]*) return 0 ;;
        esac
        case "$host" in
          "" | *:*) return 0 ;;
        esac
        ;;
      *) host="$authority" ;;
    esac
  fi
  [ -n "$host" ] || return 0
  printf '%s\n' "${host,,}"
}

# Runs curl with protocol restrictions matching the requested URL scheme:
# HTTPS only for an https URL, HTTP and HTTPS for an explicitly requested
# plaintext hub or binary base.
url_curl() {
  local url="$1"
  shift
  local -a proto=()
  case "${url,,}" in
    https://*) proto=(--proto '=https' --proto-redir '=https') ;;
    http://*) proto=(--proto '=http,https') ;;
    *) err "unsupported URL scheme in '${url}' (expected http:// or https://)" ;;
  esac
  curl "${proto[@]}" "$@" "$url"
}

# Downloads from the hub host validate against the fetched CA only when one was
# fetched; other hosts (BINARY_BASE_URL) keep normal system validation.
hub_curl() {
  local url="$1"
  shift
  local host hub_host
  host="$(url_host "$url")"
  hub_host="$(url_host "$HUB_URL")"
  if [ -n "${HUB_CA_CURL_PATH:-}" ] && [ -n "$host" ] && [ -n "$hub_host" ] && [ "$host" = "$hub_host" ]; then
    url_curl "$url" --cacert "$HUB_CA_CURL_PATH" "$@"
  else
    url_curl "$url" "$@"
  fi
}

# An old installation put the hub CA in the OS trust store. The worker reads
# the system trust store (rustls-tls-native-roots), but we still pass the path
# explicitly so it does not depend on that store.
find_legacy_hub_ca_store_file() {
  local candidate
  for candidate in \
    "/usr/local/share/ca-certificates/huginn-hub-ca.crt" \
    "/etc/pki/ca-trust/source/anchors/huginn-hub-ca.crt" \
    "/etc/pki/trust/anchors/huginn-hub-ca.crt" \
    "/etc/ca-certificates/trust-source/anchors/huginn-hub-ca.crt"; do
    if [ -s "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

# Sets HUB_CA_CERT_PATH (passed to the worker) and HUB_CA_CURL_PATH (passed to
# curl --cacert). No-op for HTTP or a hub already trusted by the OS.
HUB_CA_CERT_PATH=""
HUB_CA_CURL_PATH=""
ensure_hub_trust() {
  case "$HUB_URL" in
    http://*) return 0 ;;
  esac

  local health_rc=0
  url_curl "${HUB_URL}/healthz" -fsS >/dev/null 2>&1 || health_rc=$?
  if [ "$health_rc" -eq 0 ]; then
    local legacy_ca=""
    if legacy_ca="$(find_legacy_hub_ca_store_file)"; then
      HUB_CA_CERT_PATH="$legacy_ca"
    fi
    return 0
  fi

  case "$health_rc" in
    60 | 77) ;;
    *)
      err "could not reach the hub at ${HUB_URL}/healthz (curl exit code ${health_rc}); not a certificate trust error, so the CA is not fetched"
      ;;
  esac

  if [ -z "$CA_SHA256" ] && [ "$INSECURE_TRUST_ON_FIRST_USE" != "1" ]; then
    err "the hub certificate is not trusted and CA_SHA256 is not set. On the hub machine, get the fingerprint with:
  sed '/-----/d' deploy/certs/huginn-ca.crt | base64 -d | sha256sum
then re-run with CA_SHA256=<fingerprint> (or set INSECURE_TRUST_ON_FIRST_USE=1 to trust the first CA you see, with a warning)"
  fi

  if [ -n "$CA_SHA256" ]; then
    log "hub certificate not trusted; fetching its CA root and checking CA_SHA256"
  else
    log "WARNING: INSECURE_TRUST_ON_FIRST_USE=1: the hub CA is fetched over a connection whose certificate is NOT verified; a man-in-the-middle could substitute its own root"
  fi

  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  local tmp
  tmp="$(mktemp "${STATE_DIR}/.hub-ca.crt.XXXXXX")"
  local ca_url="${HUB_URL}/caddy-root.crt"
  if ! url_curl "$ca_url" -fsSLk -o "$tmp"; then
    rm -f "$tmp"
    err "could not fetch the hub CA from ${ca_url}"
  fi

  # Accept CRLF and ignore any text outside the PEM block.
  local begins ends
  begins="$(tr -d '\r' < "$tmp" | grep -o -- '-----BEGIN CERTIFICATE-----' | wc -l | tr -d ' ' || true)"
  ends="$(tr -d '\r' < "$tmp" | grep -o -- '-----END CERTIFICATE-----' | wc -l | tr -d ' ' || true)"
  if [ "$begins" -ne 1 ] || [ "$ends" -ne 1 ]; then
    rm -f "$tmp"
    err "the fetched hub CA must contain exactly one PEM certificate (got ${begins} BEGIN / ${ends} END)"
  fi

  local body
  body="$(tr -d '\r' < "$tmp" \
    | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' \
    | sed -e 's/.*-----BEGIN CERTIFICATE-----//' -e 's/-----END CERTIFICATE-----.*//' \
    | tr -d '[:space:]')"

  local der
  der="$(mktemp "${STATE_DIR}/.hub-ca.der.XXXXXX")"
  if ! printf '%s' "$body" | base64 -d > "$der" 2>/dev/null || [ ! -s "$der" ]; then
    rm -f "$tmp" "$der"
    err "the fetched hub CA is not valid PEM/base64"
  fi

  local actual
  if ! actual="$(sha256sum "$der")"; then
    rm -f "$tmp" "$der"
    err "the fetched hub CA is not valid PEM/base64"
  fi
  actual="${actual%% *}"
  if [ -n "$CA_SHA256" ] && [ "$actual" != "$CA_SHA256" ]; then
    rm -f "$tmp" "$der"
    err "the fetched hub CA fingerprint ${actual} does not match CA_SHA256 ${CA_SHA256}"
  fi

  # Write the verified DER as canonical PEM: the worker must read exactly what
  # was checked, not whatever else the unverified fetch returned.
  if ! {
    printf '%s\n' '-----BEGIN CERTIFICATE-----'
    base64 -w 64 "$der"
    printf '%s\n' '-----END CERTIFICATE-----'
  } > "$tmp"; then
    rm -f "$tmp" "$der"
    err "could not write the hub CA file"
  fi
  rm -f "$der"

  if ! url_curl "${HUB_URL}/healthz" -fsS --cacert "$tmp" >/dev/null; then
    rm -f "$tmp"
    err "the hub is still not trusted with its CA (check that the certificate matches ${HUB_URL})"
  fi

  chmod 0600 "$tmp"
  if ! mv -f "$tmp" "${STATE_DIR}/hub-ca.crt"; then
    rm -f "$tmp"
    err "could not install the hub CA at ${STATE_DIR}/hub-ca.crt"
  fi
  HUB_CA_CERT_PATH="${STATE_DIR}/hub-ca.crt"
  HUB_CA_CURL_PATH="${STATE_DIR}/hub-ca.crt"
  log "hub CA kept at ${STATE_DIR}/hub-ca.crt"
}

main "$@"
