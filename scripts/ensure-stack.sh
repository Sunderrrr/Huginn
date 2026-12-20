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

RESTART_STATE_PREFIX="${LAST_RECREATE_FILE}.restart"
RESTART_COUNT_THRESHOLD=3

recreate_container() {
  local name="$1" reason="$2" now last idx=-1 i dep containers=()
  if [ "${name}" = "huginn-postgres" ]; then
    printf 'error: refusing to remove huginn-postgres (%s)\n' "${reason}" >> "${LOG_FILE}" 2>&1
    return 1
  fi
  now=$(date +%s)
  last=$(cat "${LAST_RECREATE_FILE}" 2>/dev/null || echo 0)
  case "${last}" in ''|*[!0-9]*) last=0 ;; esac
  if [ $((now - last)) -lt 600 ]; then
    printf '==> skipping recreate of %s (%s): 10-minute cooldown\n' "${name}" "${reason}" >> "${LOG_FILE}" 2>&1
    return 1
  fi
  printf '==> recreating %s (%s)\n' "${name}" "${reason}" >> "${LOG_FILE}" 2>&1
  echo "${now}" > "${LAST_RECREATE_FILE}"
  rm -f "${RESTART_STATE_PREFIX}-${name}" "${RESTART_STATE_PREFIX}-stopped-${name}" 2>/dev/null || true
  if ! "${ENGINE}" rm -f "${name}" >> "${LOG_FILE}" 2>&1; then
    printf '==> removing dependents before retrying %s\n' "${name}" >> "${LOG_FILE}" 2>&1
    read -r -a containers <<< "${HUGINN_CONTAINERS}"
    for (( i=0; i<${#containers[@]}; i++ )); do
      if [ "${containers[$i]}" = "${name}" ]; then
        idx=$i
        break
      fi
    done
    if [ "${idx}" -ge 0 ]; then
      for (( i=${#containers[@]}-1; i>idx; i-- )); do
        dep="${containers[$i]}"
        [ "${dep}" = "huginn-postgres" ] && continue
        printf '==> removing dependent container %s\n' "${dep}" >> "${LOG_FILE}" 2>&1
        "${ENGINE}" rm -f "${dep}" >> "${LOG_FILE}" 2>&1 || true
      done
    fi
    if ! "${ENGINE}" rm -f "${name}" >> "${LOG_FILE}" 2>&1; then
      printf '==> could not remove %s after removing dependents\n' "${name}" >> "${LOG_FILE}" 2>&1
    fi
  fi
  if ! huginn_compose "${ENGINE}" docker-compose.prod.yml .env.prod up -d \
    >> "${LOG_FILE}" 2>&1; then
    printf 'error: compose up -d failed after recreating %s\n' "${name}" >> "${LOG_FILE}" 2>&1
  fi
  return 0
}

check_restart_loop() {
  local name="$1" count="$2" state prev
  state="${RESTART_STATE_PREFIX}-${name}"
  case "${count}" in ''|*[!0-9]*) return 1 ;; esac
  prev="$(cat "${state}" 2>/dev/null || true)"
  case "${prev}" in ''|*[!0-9]*) prev="" ;; esac
  if [ -n "${prev}" ] && [ $((count - prev)) -ge "${RESTART_COUNT_THRESHOLD}" ]; then
    if recreate_container "${name}" "restart loop: RestartCount rose from ${prev} to ${count}"; then
      return 0
    fi
    # Not repaired (cooldown): keep the new count, so that a container that has
    # settled since is not recreated later for an old rise.
  fi
  printf '%s\n' "${count}" > "${state}" 2>/dev/null || true
  return 1
}

missing=0
for c in ${HUGINN_CONTAINERS}; do
  if ! "${ENGINE}" container inspect "${c}" >/dev/null 2>&1; then
    missing=1
    continue
  fi
  label_rc=0
  huginn_has_project_label "${ENGINE}" "${c}" || label_rc=$?
  if [ "${label_rc}" -eq 2 ]; then
    printf '==> inspect failed for %s while reading its compose project label; skipping it\n' "${c}" >> "${LOG_FILE}" 2>&1
    continue
  fi
  if [ "${label_rc}" -eq 1 ]; then
    if [ "${c}" = "huginn-postgres" ]; then
      err="error: ${c} exists without a compose project label; refusing to remove it (its volumes may not belong to this project)"
      printf '%s\n' "${err}" >> "${LOG_FILE}" 2>&1
      printf '%s\n' "${err}" >&2
      exit 1
    fi
    recreate_container "${c}" "not a compose project container"
    continue
  fi
  running="$("${ENGINE}" inspect -f '{{.State.Running}}' "${c}" 2>/dev/null)" || running=""
  case "${running}" in
    true|false) ;;
    *)
      printf '==> inspect failed for %s while reading State.Running; skipping it\n' "${c}" >> "${LOG_FILE}" 2>&1
      continue
      ;;
  esac
  if [ "${running}" = "false" ]; then
    printf '==> starting %s\n' "${c}" >> "${LOG_FILE}" 2>&1
    "${ENGINE}" start "${c}" >> "${LOG_FILE}" 2>&1 || true
    sleep 1
    running="$("${ENGINE}" inspect -f '{{.State.Running}}' "${c}" 2>/dev/null)" || running=""
    case "${running}" in
      true) ;;
      false)
        stopped_marker="${RESTART_STATE_PREFIX}-stopped-${c}"
        if [ -f "${stopped_marker}" ]; then
          recreate_container "${c}" "restart loop: still stopped after start"
        else
          printf '==> %s still stopped after start; marking it for the next pass\n' "${c}" >> "${LOG_FILE}" 2>&1
          printf '%s\n' "$(date +%s)" > "${stopped_marker}" 2>/dev/null || true
        fi
        continue
        ;;
      *)
        printf '==> inspect failed for %s after start; skipping it\n' "${c}" >> "${LOG_FILE}" 2>&1
        continue
        ;;
    esac
  fi
  rm -f "${RESTART_STATE_PREFIX}-stopped-${c}" 2>/dev/null || true
  restart_count="$("${ENGINE}" inspect -f '{{.RestartCount}}' "${c}" 2>/dev/null || echo "")"
  if check_restart_loop "${c}" "${restart_count}"; then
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
        if ! huginn_compose "${ENGINE}" docker-compose.prod.yml .env.prod up -d \
          >> "${LOG_FILE}" 2>&1; then
          printf 'error: compose up -d failed while recreating the deploy project\n' >> "${LOG_FILE}" 2>&1
        fi
      fi
    fi
  fi
done

# A container that vanished entirely (not just stopped) needs the project
# to be recreated.
if [ "${missing}" = "1" ]; then
  printf '==> recreating the deploy project\n' >> "${LOG_FILE}" 2>&1
  if ! huginn_compose "${ENGINE}" docker-compose.prod.yml .env.prod up -d \
    >> "${LOG_FILE}" 2>&1; then
    printf 'error: compose up -d failed while recreating the deploy project\n' >> "${LOG_FILE}" 2>&1
  fi
fi
