#!/usr/bin/env bash
#
# Shared stack helpers: the project container list, the engine choice and the
# compose command. Sourced by the deploy and day-2 scripts.

# Startup order: removal walks this list backwards.
HUGINN_CONTAINERS="huginn-postgres huginn-hub huginn-mcp huginn-dashboard huginn-caddy"

huginn_pick_engine() {
  if [ -n "${CONTAINER_ENGINE:-}" ]; then
    case "${CONTAINER_ENGINE}" in
      docker|podman) echo "${CONTAINER_ENGINE}"; return 0 ;;
      *) echo "error: CONTAINER_ENGINE must be 'docker' or 'podman'" >&2; return 2 ;;
    esac
  fi
  # Prefer podman when both exist, as manage.sh has always done.
  if command -v podman >/dev/null 2>&1; then echo podman; return 0; fi
  if command -v docker >/dev/null 2>&1; then echo docker; return 0; fi
  echo "error: neither podman nor docker is installed" >&2
  return 2
}

huginn_compose() {
  local engine="$1" compose_file="$2" env_file="$3"
  shift 3
  case "${engine}" in
    docker)
      docker compose -f "${compose_file}" --env-file "${env_file}" "$@" ;;
    podman)
      if command -v podman-compose >/dev/null 2>&1; then
        podman-compose -f "${compose_file}" --env-file "${env_file}" "$@"
      elif podman compose version >/dev/null 2>&1; then
        podman compose -f "${compose_file}" --env-file "${env_file}" "$@"
      else
        echo "error: podman is installed but no compose plugin: install 'podman-compose' or the 'podman-docker' shim" >&2
        return 2
      fi ;;
    *)
      echo "error: unsupported container engine: ${engine}" >&2
      return 2 ;;
  esac
}

huginn_has_project_label() {
  local engine="$1" name="$2" labels
  if ! labels="$("${engine}" inspect -f '{{.Config.Labels}}' "${name}" 2>/dev/null)"; then
    return 2
  fi
  case "${labels}" in
    *"io.podman.compose.project:"*|*"com.docker.compose.project:"*) return 0 ;;
    *) return 1 ;;
  esac
}

huginn_remove_pod_if_project_only() {
  local engine="$1" pod="$2"
  local names name is_infra ok=1 count=0
  names="$("${engine}" ps -a --filter "pod=${pod}" --format '{{.Names}} {{.IsInfra}}' 2>/dev/null || true)"
  [ -n "${names}" ] || return 0
  while read -r name is_infra; do
    [ -n "${name}" ] || continue
    if [ "${is_infra}" = "true" ]; then
      continue
    fi
    count=$((count + 1))
    case " ${HUGINN_CONTAINERS} " in
      *" ${name} "*) ;;
      *) ok=0 ;;
    esac
  done <<< "${names}"
  if [ "${ok}" = "1" ] && [ "${count}" -gt 0 ]; then
    "${engine}" pod rm -f "${pod}" >/dev/null 2>&1 || true
  fi
}

huginn_remove_project_containers() {
  local engine="$1"
  local c pod pods="" failed=0
  local containers=() i
  read -r -a containers <<< "${HUGINN_CONTAINERS}"
  for (( i=${#containers[@]}-1; i>=0; i-- )); do
    c="${containers[$i]}"
    pod=""
    if [ "${engine}" = "podman" ]; then
      pod="$("${engine}" inspect -f '{{.Pod}}' "${c}" 2>/dev/null || true)"
      case "${pod}" in
        ""|"<no value>"|"0") ;;
        *) case " ${pods} " in
             *" ${pod} "*) ;;
             *) pods="${pods} ${pod}" ;;
           esac ;;
      esac
    fi
    if ! "${engine}" rm -f "${c}" >/dev/null 2>&1; then
      failed=1
    fi
  done
  if [ "${engine}" = "podman" ] && [ "${failed}" = "1" ] && [ -n "${pods}" ]; then
    for pod in ${pods}; do
      huginn_remove_pod_if_project_only "${engine}" "${pod}"
    done
  fi
}
