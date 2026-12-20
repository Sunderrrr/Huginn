#!/usr/bin/env bash
#
# ensure-stack.sh — make sure the Huginn stack is running.
#
# The host's own supervisor (the AMP instance manager) and some maintenance
# scripts stop containers from time to time; `restart: unless-stopped` does
# not bring a container back after an explicit stop, so the hub and the TLS
# edge can stay down for hours. This script is idempotent and cheap: it only
# starts what is not running, and recreates the project only if a container
# disappeared entirely.
#
# Run by systemd (huginn-ensure-stack.timer) every two minutes.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_FILE="${SCRIPT_DIR}/lib/stack.sh"
if [ ! -r "${LIB_FILE}" ]; then
  echo "error: cannot load shared library: ${LIB_FILE}" >&2
  exit 1
fi
# shellcheck source=lib/stack.sh
. "${LIB_FILE}"

if [ -n "${HUGINN_DEPLOY_DIR:-}" ]; then
  DEPLOY_DIR="${HUGINN_DEPLOY_DIR}"
elif [ -d "${SCRIPT_DIR}/../deploy" ]; then
  DEPLOY_DIR="${SCRIPT_DIR}/../deploy"
else
  DEPLOY_DIR="/opt/huginn/deploy"
fi
cd "${DEPLOY_DIR}" || exit 1

LOG_FILE="${HUGINN_ENSURE_STACK_LOG:-/var/log/huginn-ensure-stack.log}"
LAST_RECREATE_FILE="${HUGINN_LAST_RECREATE_FILE:-/var/log/huginn-last-recreate}"

ENGINE="$(huginn_pick_engine)" || exit 2

missing=0
for c in ${HUGINN_CONTAINERS}; do
  if ! "${ENGINE}" container inspect "${c}" >/dev/null 2>&1; then
    missing=1
    continue
  fi
  running="$("${ENGINE}" inspect -f '{{.State.Running}}' "${c}" 2>/dev/null || echo false)"
  if [ "${running}" != "true" ]; then
    printf '==> starting %s\n' "${c}" >> "${LOG_FILE}" 2>&1
    "${ENGINE}" start "${c}" >> "${LOG_FILE}" 2>&1 || true
    continue
  fi
  # Running is not the same as working: a container can be up and broken
  # (a database stuck in a shutdown, for instance).
  health="$("${ENGINE}" inspect -f '{{.State.Health.Status}}' "${c}" 2>/dev/null || echo none)"
  if [ "${health}" = "unhealthy" ]; then
    printf '==> unhealthy %s — recycling it\n' "${c}" >> "${LOG_FILE}" 2>&1
    # SIGKILL rather than a stop: a stop of a database that waits on a
    # client session never completes.
    if "${ENGINE}" kill "${c}" >> "${LOG_FILE}" 2>&1; then
      sleep 2
      "${ENGINE}" start "${c}" >> "${LOG_FILE}" 2>&1 || true
    else
      # The container could not be killed: it belongs to the project pod, and
      # podman refuses to kill a container in a pod. Recreate the project
      # instead — with a cooldown, so a stuck container cannot make the
      # watchdog recreate the stack every two minutes.
      now=$(date +%s)
      last=$(cat "${LAST_RECREATE_FILE}" 2>/dev/null || echo 0)
      if [ $((now - last)) -ge 600 ]; then
        printf '==> recreating the deploy project (unrecoverable container)\n' >> "${LOG_FILE}" 2>&1
        echo "${now}" > "${LAST_RECREATE_FILE}"
        huginn_remove_project_containers "${ENGINE}" >> "${LOG_FILE}" 2>&1
        huginn_compose "${ENGINE}" docker-compose.prod.yml .env.prod up -d \
          >> "${LOG_FILE}" 2>&1 || true
      fi
    fi
  fi
done

# A container that vanished entirely (not just stopped) needs the project
# to be recreated.
if [ "${missing}" = "1" ]; then
  printf '==> recreating the deploy project\n' >> "${LOG_FILE}" 2>&1
  huginn_compose "${ENGINE}" docker-compose.prod.yml .env.prod up -d \
    >> "${LOG_FILE}" 2>&1 || true
fi
