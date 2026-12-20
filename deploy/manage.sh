#!/usr/bin/env bash
#
# manage.sh — run the Huginn stack with Docker or Podman, your choice.
#
#   ./manage.sh up            # bring the stack up (builds if needed)
#   ./manage.sh down           # stop (data volumes are kept)
#   ./manage.sh ps             # status
#   ./manage.sh logs <service> # follow logs (hub, mcp, dashboard, caddy, postgres)
#   ./manage.sh build          # (re)build the images
#
# Engine selection (first match wins):
#   1. CONTAINER_ENGINE env var: CONTAINER_ENGINE=podman ./manage.sh up
#   2. The engine that is installed (podman preferred if both, so a migration
#      is a no-op on a machine that has both).
#
# Podman notes:
#   - rootless works: pods are namespaced under your user; the Caddy ports
#     (<1024) need either rootful podman or `sysctl net.ipv4.ip_unprivileged_port_start=80`.
#   - `podman-compose` OR `podman compose` (the docker-compatible shim) — this
#     script uses whichever is available, in that order of preference.
#   - migrating from docker: `podman system reset` is NOT needed; both can
#     coexist. To move existing volumes, see docs/deployment.md (Podman section).
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_FILE="${SCRIPT_DIR}/../scripts/lib/stack.sh"
if [ ! -r "${LIB_FILE}" ]; then
  echo "error: cannot load shared library: ${LIB_FILE}" >&2
  exit 1
fi
# shellcheck source=../scripts/lib/stack.sh
. "${LIB_FILE}"
cd "${SCRIPT_DIR}" || exit 1

ENGINE="$(huginn_pick_engine)" || exit $?
COMPOSE_FILE="docker-compose.prod.yml"
ENV_FILE=".env.prod"

compose() {
  huginn_compose "${ENGINE}" "${COMPOSE_FILE}" "${ENV_FILE}" "$@"
}

case "${1:-}" in
  up)
    compose build
    # podman-compose does NOT recreate a container whose image changed, and a
    # container of the project pod cannot be removed on its own — so a rebuilt
    # image could stay un-deployed (the old container keeps serving the old
    # files). The project is therefore recreated: its containers go, the
    # volumes (the database) stay.
    huginn_remove_project_containers "${ENGINE}"
    compose up -d
    # The containers being "Up" proves nothing: a database stuck in a
    # shutdown keeps its container running while the whole stack fails. The
    # smoke test checks the real paths, and a deploy that does not pass it
    # has broken the stack — so it fails here, loudly.
    sleep 5
    ../scripts/smoke.sh || {
      echo "the stack did not come up cleanly — see the smoke output above" >&2
      exit 1
    }
    ;;
  down)   compose down ;;
  ps)     compose ps ;;
  build)  compose build ;;
  logs)   shift; compose logs -f "${1:-}" ;;
  *)
    cat <<EOF
usage: ./manage.sh {up|down|ps|build|logs [service]}
engine: ${ENGINE} (override with CONTAINER_ENGINE=docker|podman)
EOF
    exit 2 ;;
esac
