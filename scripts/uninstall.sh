#!/usr/bin/env bash
#
# uninstall.sh — reverse of install.sh.
#
# Removes everything Huginn added to this machine: the worker service + binary,
# the worker state, the hub CA root from the system trust store, and the
# optional Obscura browser engine. Safe to re-run (missing pieces are skipped).
#
# Run the uninstall command shown on this VM's page in the dashboard, as root.
# It fetches this script from the hub (using the CA the install kept).
#
# Optional env (mirrors install.sh):
#   STATE_DIR   worker state directory (default: /etc/huginn)
#   BIN_DIR     directory holding huginn-worker (default: /usr/local/bin)
#   ENGINE_DIR  Obscura engine root (default: /opt/huginn/obscura)
#
set -u

BIN_DIR="${BIN_DIR:-/usr/local/bin}"
STATE_DIR="${STATE_DIR-/etc/huginn}"
ENGINE_DIR="${ENGINE_DIR-/opt/huginn/obscura}"
BINARY_NAME="huginn-worker"
SERVICE_NAME="huginn-worker"

log() { printf '==> %s\n' "$*"; }
warn() { printf '   warning: %s\n' "$*" >&2; }

refuse_path() {
  local label="$1"
  local path="$2"
  local reason="$3"
  printf 'error: refusing to remove %s "%s": %s\n' "$label" "$path" "$reason" >&2
  exit 1
}

# Rejects empty, relative, traversal, root and top-level system directories
# before any rm -rf runs on a caller-provided path.
validate_removal_path() {
  local label="$1"
  local path="$2"
  local trimmed="$path"
  local rest comp first second
  local count=0
  [ -n "$path" ] || refuse_path "$label" "$path" "empty path"
  case "$path" in
    /*) ;;
    *) refuse_path "$label" "$path" "path must be absolute" ;;
  esac
  case "$path" in
    *//*) refuse_path "$label" "$path" "path must not contain //" ;;
  esac
  while [ "${trimmed%/}" != "$trimmed" ]; do
    trimmed="${trimmed%/}"
  done
  rest="${trimmed#/}"
  while [ -n "$rest" ]; do
    comp="${rest%%/*}"
    case "$comp" in
      "" | "." | "..")
        refuse_path "$label" "$path" "path must not contain empty, . or .. components"
        ;;
    esac
    count=$((count + 1))
    if [ "$count" -eq 1 ]; then
      first="$comp"
    elif [ "$count" -eq 2 ]; then
      second="$comp"
    fi
    case "$rest" in
      */*) rest="${rest#*/}" ;;
      *) rest="" ;;
    esac
  done
  if [ "$count" -le 1 ]; then
    refuse_path "$label" "$path" "root and top-level directories are not removable"
  fi
  if [ "$count" -eq 2 ]; then
    case "/$first/$second" in
      /usr/* | /var/* | /etc/systemd | /etc/ssl | /etc/pki)
        refuse_path "$label" "$path" "root and system directories are not removable"
        ;;
    esac
  fi
}

# Removes a trust-store CA file only when openssl can read it as a PEM
# certificate. Without openssl, keep the previous unconditional behavior.
remove_hub_ca_file() {
  local ca="$1"
  if command -v openssl >/dev/null 2>&1; then
    if ! openssl x509 -in "$ca" -noout >/dev/null 2>&1; then
      warn "leaving ${ca}: not a readable PEM certificate"
      return 1
    fi
  fi
  log "removing ${ca}"
  if ! rm -f "${ca}"; then
    warn "could not remove ${ca}"
    return 1
  fi
  return 0
}

if [ "$(id -u)" -ne 0 ]; then
  echo "please run as root (writes to ${BIN_DIR} and ${STATE_DIR})" >&2
  exit 1
fi

validate_removal_path STATE_DIR "$STATE_DIR"
validate_removal_path ENGINE_DIR "$ENGINE_DIR"
if [ -d "${STATE_DIR}" ]; then
  state_name="${STATE_DIR%/}"
  state_name="${state_name##*/}"
  if [ ! -f "${STATE_DIR}/worker.json" ] && [ "$state_name" != "huginn" ]; then
    refuse_path STATE_DIR "$STATE_DIR" "it has no worker.json and is not the default huginn directory"
  fi
fi
if [ -d "${ENGINE_DIR}" ]; then
  engine_name="${ENGINE_DIR%/}"
  engine_name="${engine_name##*/}"
  engine_has_binary=false
  if [ -f "${ENGINE_DIR}/obscura" ]; then
    engine_has_binary=true
  else
    for candidate in "${ENGINE_DIR}"/*/obscura; do
      if [ -f "$candidate" ]; then
        engine_has_binary=true
        break
      fi
    done
  fi
  if [ "$engine_name" != "obscura" ] && [ "$engine_has_binary" != true ]; then
    refuse_path ENGINE_DIR "$ENGINE_DIR" "it is not named obscura and contains no obscura binary"
  fi
fi

# --- 1. stop + disable + remove the systemd service -------------------------
if command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    log "stopping ${SERVICE_NAME}"
    systemctl stop "${SERVICE_NAME}" || warn "could not stop ${SERVICE_NAME}"
  fi
  if systemctl is-enabled --quiet "${SERVICE_NAME}" 2>/dev/null; then
    log "disabling ${SERVICE_NAME}"
    systemctl disable "${SERVICE_NAME}" || warn "could not disable ${SERVICE_NAME}"
  fi
  if [ -f "/etc/systemd/system/${SERVICE_NAME}.service" ]; then
    log "removing /etc/systemd/system/${SERVICE_NAME}.service"
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
fi

# --- 2. remove the worker binary -------------------------------------------
if [ -f "${BIN_DIR}/${BINARY_NAME}" ]; then
  log "removing ${BIN_DIR}/${BINARY_NAME}"
  rm -f "${BIN_DIR}/${BINARY_NAME}"
fi

# --- 3. remove worker state -------------------------------------------------
if [ -d "${STATE_DIR}" ]; then
  log "removing ${STATE_DIR}"
  rm -rf "${STATE_DIR}"
fi

# --- 4. remove the hub CA from every supported trust store -------------------
ca_paths=(
  "/usr/local/share/ca-certificates/huginn-hub-ca.crt"      # Debian/Ubuntu/Alpine
  "/etc/pki/ca-trust/source/anchors/huginn-hub-ca.crt"     # RHEL/Fedora/Rocky/Alma
  "/etc/pki/trust/anchors/huginn-hub-ca.crt"                # openSUSE/SLES
  "/etc/ca-certificates/trust-source/anchors/huginn-hub-ca.crt"  # Arch/Manjaro
)
removed_ca=false
for ca in "${ca_paths[@]}"; do
  if [ -f "${ca}" ]; then
    if remove_hub_ca_file "${ca}"; then
      removed_ca=true
    fi
  fi
done
if [ "${removed_ca}" = true ]; then
  if command -v update-ca-trust >/dev/null 2>&1; then
    update-ca-trust extract >/dev/null 2>&1 || true
  elif command -v trust >/dev/null 2>&1; then
    trust extract-compat >/dev/null 2>&1 || true
  elif command -v update-ca-certificates >/dev/null 2>&1; then
    update-ca-certificates >/dev/null 2>&1 || true
  fi
fi

# --- 5. remove the Obscura browser engine (if installed) --------------------
if [ -d "${ENGINE_DIR}" ]; then
  log "removing ${ENGINE_DIR}"
  rm -rf "${ENGINE_DIR}"
fi

log "done. Huginn worker, CA root and browser engine removed."
