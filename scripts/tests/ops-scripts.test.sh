#!/usr/bin/env bash
#
# ops-scripts.test.sh — verify the day-2 scripts only touch the Huginn project
# containers, honor CONTAINER_ENGINE, protect backups and smoke temp files.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BASH_BIN="$(command -v bash)"
REAL_MV="$(command -v mv)"
REAL_TOUCH="$(command -v touch)"
REAL_DATE="$(command -v date)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-ops-scripts.XXXXXX")"
mkdir -p "$WORK_DIR/home"

cleanup() {
  local rc=$?
  trap - EXIT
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

write_engine() {
  cat > "$1" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
name="$(basename "$0")"
printf '%s %s [pwd=%s]\n' "$name" "$*" "$PWD" >> "${FAKE_LOG:?}"

last=""
for arg in "$@"; do
  last="$arg"
done
state="${FAKE_LOG}.state"
mkdir -p "$state"

if [ "${1:-}" = "container" ] && [ "${2:-}" = "exists" ]; then
  exit 1
fi
if [ "${1:-}" = "container" ] && [ "${2:-}" = "inspect" ]; then
  if [ -n "${FAKE_MISSING_CONTAINER:-}" ] && [ "$last" = "${FAKE_MISSING_CONTAINER}" ]; then
    exit 1
  fi
  exit 0
fi
if [ "${1:-}" = "inspect" ]; then
  case "$*" in
    *"{{.Config.Labels}}"*)
      if [ -n "${FAKE_LABEL_INSPECT_FAIL_CONTAINER:-}" ] && [ "$last" = "${FAKE_LABEL_INSPECT_FAIL_CONTAINER}" ]; then
        echo "error: inspect failed" >&2
        exit 125
      fi ;;
    *"{{.State.Running}}"*)
      if [ -n "${FAKE_RUNNING_INSPECT_FAIL_CONTAINER:-}" ] && [ "$last" = "${FAKE_RUNNING_INSPECT_FAIL_CONTAINER}" ]; then
        echo "error: inspect failed" >&2
        exit 125
      fi ;;
  esac
  case "$*" in
    *"{{.Pod}}"*) printf '%s\n' "${FAKE_POD_ID:-}" ;;
    *"{{.Config.Labels}}"*)
      if [ -n "${FAKE_NO_LABEL_CONTAINER:-}" ] && [ "$last" = "${FAKE_NO_LABEL_CONTAINER}" ]; then
        echo 'map[]'
      else
        echo 'map[com.docker.compose.project:huginn]'
      fi ;;
    *"{{.RestartCount}}"*)
      if [ -n "${FAKE_RESTART_COUNT_CONTAINER:-}" ] && [ "$last" = "${FAKE_RESTART_COUNT_CONTAINER}" ]; then
        printf '%s\n' "${FAKE_RESTART_COUNT:-0}"
      else
        echo 0
      fi ;;
    *"{{.State.Running}}"*)
      if [ -n "${FAKE_STOPPED_CONTAINER:-}" ] && [ "$last" = "${FAKE_STOPPED_CONTAINER}" ]; then
        echo false
      else
        echo true
      fi ;;
    *"{{.State.Status}}"*) echo running ;;
    *"{{.State.Health.Status}}"*)
      if [ -n "${FAKE_UNHEALTHY_CONTAINER:-}" ] && [ "$last" = "${FAKE_UNHEALTHY_CONTAINER}" ]; then
        echo unhealthy
      else
        echo healthy
      fi ;;
    *)
      echo "fake $name: unexpected inspect format: $*" >&2
      exit 99 ;;
  esac
  exit 0
fi
if [ "${1:-}" = "ps" ]; then
  if [ -n "${FAKE_POD_CONTAINERS:-}" ]; then
    case "$*" in
      *IsInfra*)
        for name in ${FAKE_POD_CONTAINERS}; do
          printf '%s false\n' "$name"
        done
        if [ -n "${FAKE_POD_INFRA_CONTAINER:-}" ]; then
          printf '%s true\n' "${FAKE_POD_INFRA_CONTAINER}"
        fi ;;
      *)
        for name in ${FAKE_POD_CONTAINERS}; do
          printf '%s\n' "$name"
        done
        if [ -n "${FAKE_POD_INFRA_CONTAINER:-}" ]; then
          printf '%s\n' "${FAKE_POD_INFRA_CONTAINER}"
        fi ;;
    esac
  fi
  exit 0
fi
if [ "${1:-}" = "rm" ]; then
  target=""
  for arg in "${@:2}"; do
    case "$arg" in
      -f) ;;
      *) target="$arg" ;;
    esac
  done
  if [ "${FAKE_RM_DEPENDENCY:-0}" = "1" ]; then
    if [ "$target" = "huginn-hub" ]; then
      for dep in huginn-caddy huginn-dashboard huginn-mcp; do
        if [ ! -e "$state/removed-$dep" ]; then
          echo "Error: container $target has dependent containers" >&2
          exit 125
        fi
      done
    fi
    case "$target" in
      huginn-caddy|huginn-dashboard|huginn-mcp) : > "$state/removed-$target" ;;
    esac
  fi
  if [ "${FAKE_RM_FAIL:-0}" = "1" ]; then exit 1; fi
  exit 0
fi
if [ "${1:-}" = "pod" ] && [ "${2:-}" = "rm" ]; then
  exit 0
fi
if [ "${1:-}" = "kill" ]; then
  if [ "${FAKE_KILL_FAIL:-0}" = "1" ]; then exit 1; fi
  exit 0
fi
if [ "${1:-}" = "start" ]; then
  exit 0
fi
if [ "${1:-}" = "exec" ]; then
  if [ -n "${FAKE_PG_FAIL:-}" ]; then
    printf 'PARTIAL SQL\n'
    exit 1
  fi
  case "$*" in
    *"pg_dump"*) printf 'CREATE TABLE test (id int);\n' ;;
  esac
  exit 0
fi
if [ "${1:-}" = "compose" ]; then
  if [ "${FAKE_COMPOSE_FAIL:-0}" = "1" ]; then
    echo "Error: compose failed" >&2
    exit 1
  fi
  exit 0
fi
echo "fake $name: unexpected command: $*" >&2
exit 99
EOF
  chmod +x "$1"
}

write_engine "$FAKE_BIN/docker"
write_engine "$FAKE_BIN/podman"

cat > "$FAKE_BIN/podman-compose" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'podman-compose %s [pwd=%s]\n' "$*" "$PWD" >> "${FAKE_LOG:?}"
exit 0
EOF

cat > "$FAKE_BIN/sleep" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

cat > "$FAKE_BIN/date" <<EOF
#!/usr/bin/env bash
if [ -n "\${FAKE_DATE_FIXED:-}" ]; then
  printf '%s\n' "\${FAKE_DATE_FIXED}"
  exit 0
fi
exec "${REAL_DATE}" "\$@"
EOF

cat > "$FAKE_BIN/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'curl %s\n' "$*" >> "${FAKE_LOG:?}"
out=""
url=""
args=("$@")
i=0
while [ "$i" -lt "${#args[@]}" ]; do
  case "${args[i]}" in
    -o) i=$((i + 1)); out="${args[i]}" ;;
    -X|-H|-d|-m) i=$((i + 1)) ;;
    http://*|https://*) url="${args[i]}" ;;
  esac
  i=$((i + 1))
done
code=404
case "$url" in
  */healthz) code=200 ;;
  */mcp) code=200 ;;
  */) code=200 ;;
esac
if [ "$code" = "200" ] && [ -n "$out" ] && [ "$out" != "/dev/null" ]; then
  printf 'ok\n' > "$out"
fi
printf '%s' "$code"
EOF

cat > "$FAKE_BIN/mv" <<EOF
#!/usr/bin/env bash
set -euo pipefail
"${REAL_MV}" "\$@"
if [ -n "\${FAKE_MV_AGE_DAYS:-}" ]; then
  last=""
  for arg in "\$@"; do last="\$arg"; done
  "${REAL_TOUCH}" -d "\${FAKE_MV_AGE_DAYS} days ago" "\$last"
fi
EOF

cat > "$FAKE_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'cargo %s version=%s\n' "$*" "${HUGINN_WORKER_VERSION:-}" >> "${FAKE_LOG:?}"
target=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--target" ]; then target="$arg"; fi
  prev="$arg"
done
if [ -z "$target" ]; then
  echo "fake cargo: missing --target" >&2
  exit 1
fi
mkdir -p "target/${target}/release"
case "${target}" in
  *windows*) printf 'windows-binary\n' > "target/${target}/release/huginn-worker.exe" ;;
  *) printf 'linux-binary\n' > "target/${target}/release/huginn-worker" ;;
esac
EOF

cat > "$FAKE_BIN/cargo-zigbuild" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

chmod +x "$FAKE_BIN"/*
TEST_PATH="$FAKE_BIN:/usr/local/bin:/usr/bin:/bin"

# --- helpers -----------------------------------------------------------------
OUT_FILE=""
ERR_FILE=""
LAST_LOG=""
LAST_RC=0

run_script() {
  local name="$1"
  shift
  local case_tmp="$WORK_DIR/tmp-$name"
  mkdir -p "$case_tmp"
  LAST_LOG="$WORK_DIR/$name.log"
  OUT_FILE="$WORK_DIR/$name.out"
  ERR_FILE="$WORK_DIR/$name.err"
  rm -f "$LAST_LOG"
  rm -rf "$LAST_LOG.state"
  set +e
  env -i \
    PATH="$TEST_PATH" \
    HOME="$WORK_DIR/home" \
    TMPDIR="$case_tmp" \
    LANG=C \
    LC_ALL=C \
    FAKE_LOG="$LAST_LOG" \
    "$@" >"$OUT_FILE" 2>"$ERR_FILE"
  LAST_RC=$?
  set -e
}

assert_rc() {
  local expected="$1"
  local msg="$2"
  if [ "$LAST_RC" -ne "$expected" ]; then
    fail "$msg (expected exit $expected, got $LAST_RC; stderr: $(cat "$ERR_FILE" 2>/dev/null || true))"
  fi
}

assert_ok() {
  assert_rc 0 "$1"
}

assert_log_has() {
  local log="$1"
  local needle="$2"
  local msg="$3"
  if ! grep -qF -- "$needle" "$log" 2>/dev/null; then
    fail "$msg (missing '$needle' in $(cat "$log" 2>/dev/null || true))"
  fi
}

assert_log_lacks() {
  local log="$1"
  local needle="$2"
  local msg="$3"
  if [ -f "$log" ] && grep -qF -- "$needle" "$log"; then
    fail "$msg (unexpected '$needle' in $(cat "$log"))"
  fi
}

assert_log_safe() {
  local log="$1"
  local msg="$2"
  assert_log_lacks "$log" "--all" "$msg (found --all)"
  assert_log_lacks "$log" "ps -aq" "$msg (found ps -aq)"
}

assert_file_has() {
  local file="$1"
  local needle="$2"
  local msg="$3"
  if ! grep -qF -- "$needle" "$file" 2>/dev/null; then
    fail "$msg (missing '$needle' in $file)"
  fi
}

assert_file_lacks() {
  local file="$1"
  local needle="$2"
  local msg="$3"
  if [ -f "$file" ] && grep -qF -- "$needle" "$file"; then
    fail "$msg (unexpected '$needle' in $file)"
  fi
}

log_line_first() {
  grep -nF -- "$2" "$1" | sed -n '1s/:.*//p'
}

log_line_last() {
  grep -nF -- "$2" "$1" | sed -n '$s/:.*//p'
}

assert_log_before() {
  local log="$1"
  local first="$2"
  local second="$3"
  local msg="$4"
  local a b
  a="$(log_line_first "$log" "$first" || true)"
  b="$(log_line_last "$log" "$second" || true)"
  if [ -z "$a" ] || [ -z "$b" ] || [ "$a" -ge "$b" ]; then
    fail "$msg (expected '$first' before '$second' in $(cat "$log" 2>/dev/null || true))"
  fi
}

assert_log_last_before() {
  local log="$1"
  local first="$2"
  local second="$3"
  local msg="$4"
  local a b
  a="$(log_line_last "$log" "$first" || true)"
  b="$(log_line_first "$log" "$second" || true)"
  if [ -z "$a" ] || [ -z "$b" ] || [ "$a" -ge "$b" ]; then
    fail "$msg (expected the last '$first' before '$second' in $(cat "$log" 2>/dev/null || true))"
  fi
}

# --- manage.sh: CONTAINER_ENGINE=docker, project containers only -------------
MANAGE_REPO="$WORK_DIR/manage-repo"
mkdir -p "$MANAGE_REPO/deploy" "$MANAGE_REPO/scripts/lib"
cp "$REPO_DIR/deploy/manage.sh" "$MANAGE_REPO/deploy/manage.sh"
cp "$REPO_DIR/scripts/lib/stack.sh" "$MANAGE_REPO/scripts/lib/stack.sh"
cat > "$MANAGE_REPO/scripts/smoke.sh" <<'EOF'
#!/usr/bin/env bash
printf 'smoke called\n' >> "${FAKE_LOG:?}"
exit 0
EOF
chmod +x "$MANAGE_REPO/scripts/smoke.sh"

run_script manage-docker \
  CONTAINER_ENGINE=docker \
  "$BASH_BIN" "$MANAGE_REPO/deploy/manage.sh" up
assert_ok "manage up with CONTAINER_ENGINE=docker should succeed"
assert_log_has "$LAST_LOG" "docker compose -f docker-compose.prod.yml --env-file .env.prod build" \
  "manage up must use docker compose for build"
assert_log_has "$LAST_LOG" "docker compose -f docker-compose.prod.yml --env-file .env.prod up -d" \
  "manage up must use docker compose for up"
assert_log_has "$LAST_LOG" "smoke called" "manage up must run the smoke test"
assert_log_lacks "$LAST_LOG" "podman" "CONTAINER_ENGINE=docker must not use podman"
assert_log_safe "$LAST_LOG" "manage up must only remove project containers"
for c in huginn-caddy huginn-dashboard huginn-mcp huginn-hub huginn-postgres; do
  assert_log_has "$LAST_LOG" "docker rm -f $c" "manage up must remove $c"
done

# --- manage.sh: Podman pod with only project containers is removed -----------
run_script manage-pod-project \
  CONTAINER_ENGINE=podman \
  FAKE_POD_ID=project-pod \
  FAKE_RM_FAIL=1 \
  FAKE_POD_CONTAINERS="huginn-caddy huginn-dashboard huginn-mcp huginn-hub huginn-postgres" \
  "$BASH_BIN" "$MANAGE_REPO/deploy/manage.sh" up
assert_ok "manage up with a project-only pod should succeed"
assert_log_has "$LAST_LOG" "podman pod rm -f project-pod" \
  "a pod holding only project containers must be removed"
assert_log_has "$LAST_LOG" "podman-compose -f docker-compose.prod.yml --env-file .env.prod build" \
  "CONTAINER_ENGINE=podman must use podman-compose"
assert_log_safe "$LAST_LOG" "pod removal must never use global deletion"

# --- manage.sh: Podman pod with project containers and its infra is removed --
run_script manage-pod-infra \
  CONTAINER_ENGINE=podman \
  FAKE_POD_ID=project-pod \
  FAKE_RM_FAIL=1 \
  FAKE_POD_CONTAINERS="huginn-caddy huginn-dashboard huginn-mcp huginn-hub huginn-postgres" \
  FAKE_POD_INFRA_CONTAINER="project-pod-infra" \
  "$BASH_BIN" "$MANAGE_REPO/deploy/manage.sh" up
assert_ok "manage up with a pod holding its infra container should succeed"
assert_log_has "$LAST_LOG" "podman pod rm -f project-pod" \
  "a pod holding project containers and its infra container must be removed"
assert_log_safe "$LAST_LOG" "pod removal with an infra container must never use global deletion"

# --- manage.sh: Podman pod with a foreign container is left alone ------------
run_script manage-pod-foreign \
  CONTAINER_ENGINE=podman \
  FAKE_POD_ID=project-pod \
  FAKE_RM_FAIL=1 \
  FAKE_POD_CONTAINERS="huginn-caddy huginn-dashboard huginn-mcp huginn-hub huginn-postgres foreign-db" \
  "$BASH_BIN" "$MANAGE_REPO/deploy/manage.sh" up
assert_ok "manage up with a mixed pod should still succeed"
assert_log_lacks "$LAST_LOG" "pod rm" "a pod holding a foreign container must not be removed"
assert_log_lacks "$LAST_LOG" "foreign-db" "a foreign container must never be named"
assert_log_safe "$LAST_LOG" "mixed pod must never use global deletion"

# --- ensure-stack.sh: Docker uses container inspect and respects the engine --
ENSURE_DEPLOY="$WORK_DIR/ensure-deploy"
mkdir -p "$ENSURE_DEPLOY"
run_script ensure-docker \
  CONTAINER_ENGINE=docker \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-docker.stack.log" \
  HUGINN_LAST_RECREATE_FILE="$WORK_DIR/ensure-docker.last" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack with Docker and healthy containers should succeed"
for c in huginn-caddy huginn-dashboard huginn-mcp huginn-hub huginn-postgres; do
  assert_log_has "$LAST_LOG" "docker container inspect $c" "ensure-stack must inspect $c with docker"
done
assert_log_lacks "$LAST_LOG" "container exists" "ensure-stack must not use container exists"
assert_log_lacks "$LAST_LOG" "podman" "CONTAINER_ENGINE=docker must not use podman"
assert_log_lacks "$LAST_LOG" "rm -f" "a healthy stack must not remove any container"
assert_log_lacks "$LAST_LOG" "compose" "a healthy Docker stack must not be recreated"

# --- ensure-stack.sh: unhealthy container recreates only project containers --
run_script ensure-docker-recreate \
  CONTAINER_ENGINE=docker \
  FAKE_UNHEALTHY_CONTAINER=huginn-postgres \
  FAKE_KILL_FAIL=1 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-recreate.log" \
  HUGINN_LAST_RECREATE_FILE="$WORK_DIR/ensure-recreate.last" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack recreate should succeed"
assert_log_has "$LAST_LOG" "docker compose -f docker-compose.prod.yml --env-file .env.prod up -d" \
  "ensure-stack must run docker compose"
assert_log_has "$LAST_LOG" "[pwd=$ENSURE_DEPLOY]" \
  "ensure-stack must run from the deploy directory"
assert_log_lacks "$LAST_LOG" "podman" "ensure-stack with docker must not use podman"
for c in huginn-caddy huginn-dashboard huginn-mcp huginn-hub huginn-postgres; do
  assert_log_has "$LAST_LOG" "docker rm -f $c" "ensure-stack recreate must remove $c"
done
assert_log_safe "$LAST_LOG" "ensure-stack recreate must only remove project containers"

# The cooldown keeps a second recreate within 10 minutes from starting.
run_script ensure-docker-cooldown \
  CONTAINER_ENGINE=docker \
  FAKE_UNHEALTHY_CONTAINER=huginn-postgres \
  FAKE_KILL_FAIL=1 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-cooldown.log" \
  HUGINN_LAST_RECREATE_FILE="$WORK_DIR/ensure-recreate.last" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack cooldown run should succeed"
assert_log_lacks "$LAST_LOG" "rm -f" "the 10-minute cooldown must prevent a second recreate"
assert_log_lacks "$LAST_LOG" "compose" "the 10-minute cooldown must prevent a second compose up"

# --- ensure-stack.sh: unlabelled container is removed alone and recreated ---
ENSURE_LABEL_LAST="$WORK_DIR/ensure-unlabelled.last"
ENSURE_LABEL_LOG="$WORK_DIR/ensure-unlabelled.stack.log"
run_script ensure-unlabelled \
  CONTAINER_ENGINE=docker \
  FAKE_NO_LABEL_CONTAINER=huginn-caddy \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_LABEL_LOG" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_LABEL_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack with an unlabelled container should succeed"
assert_log_has "$LAST_LOG" "docker rm -f huginn-caddy" \
  "ensure-stack must remove an unlabelled container"
assert_log_has "$LAST_LOG" "docker compose -f docker-compose.prod.yml --env-file .env.prod up -d" \
  "ensure-stack must recreate the project after removing an unlabelled container"
for c in huginn-dashboard huginn-mcp huginn-hub huginn-postgres; do
  assert_log_lacks "$LAST_LOG" "docker rm -f $c" \
    "removing an unlabelled container must not remove $c"
done
assert_file_has "$ENSURE_LABEL_LOG" "not a compose project container" \
  "ensure-stack must log why the unlabelled container was recreated"

run_script ensure-unlabelled-cooldown \
  CONTAINER_ENGINE=docker \
  FAKE_NO_LABEL_CONTAINER=huginn-caddy \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-unlabelled-cooldown.stack.log" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_LABEL_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack cooldown after an unlabelled recreate should succeed"
assert_log_lacks "$LAST_LOG" "rm -f" \
  "the 10-minute cooldown must prevent a second unlabelled recreate"
assert_log_lacks "$LAST_LOG" "compose" \
  "the 10-minute cooldown must prevent a second unlabelled compose up"

# --- ensure-stack.sh: a failed inspect skips the container ------------------
ENSURE_INSPECT_LAST="$WORK_DIR/ensure-inspect-fail.last"
ENSURE_LABEL_FAIL_LOG="$WORK_DIR/ensure-label-inspect-fail.stack.log"
run_script ensure-label-inspect-fail \
  CONTAINER_ENGINE=docker \
  FAKE_LABEL_INSPECT_FAIL_CONTAINER=huginn-caddy \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_LABEL_FAIL_LOG" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_INSPECT_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack with a failed label inspect should succeed"
assert_log_lacks "$LAST_LOG" "docker rm -f" \
  "a failed label inspect must not remove anything"
assert_log_lacks "$LAST_LOG" "docker start" \
  "a failed label inspect must not start anything"
assert_log_lacks "$LAST_LOG" "compose" \
  "a failed label inspect must not run compose"
assert_file_has "$ENSURE_LABEL_FAIL_LOG" "inspect failed for huginn-caddy" \
  "ensure-stack must log the failed label inspect"

ENSURE_RUNNING_FAIL_LOG="$WORK_DIR/ensure-running-inspect-fail.stack.log"
run_script ensure-running-inspect-fail \
  CONTAINER_ENGINE=docker \
  FAKE_RUNNING_INSPECT_FAIL_CONTAINER=huginn-caddy \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_RUNNING_FAIL_LOG" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_INSPECT_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack with a failed State.Running inspect should succeed"
assert_log_lacks "$LAST_LOG" "docker rm -f" \
  "a failed State.Running inspect must not remove anything"
assert_log_lacks "$LAST_LOG" "docker start" \
  "a failed State.Running inspect must not start anything"
assert_log_lacks "$LAST_LOG" "compose" \
  "a failed State.Running inspect must not run compose"
assert_file_has "$ENSURE_RUNNING_FAIL_LOG" "inspect failed for huginn-caddy" \
  "ensure-stack must log the failed State.Running inspect"

# --- ensure-stack.sh: a first stopped pass marks, the second recreates ------
ENSURE_LOOP_LAST="$WORK_DIR/ensure-loop.last"
ENSURE_LOOP_LOG_1="$WORK_DIR/ensure-loop-1.stack.log"
ENSURE_LOOP_LOG_2="$WORK_DIR/ensure-loop-2.stack.log"
run_script ensure-loop-1 \
  CONTAINER_ENGINE=docker \
  FAKE_STOPPED_CONTAINER=huginn-caddy \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_LOOP_LOG_1" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_LOOP_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "first ensure-stack pass with a still-stopped container should succeed"
assert_log_has "$LAST_LOG" "docker start huginn-caddy" \
  "ensure-stack must try to start a stopped container"
assert_log_lacks "$LAST_LOG" "docker rm -f" \
  "a still-stopped container must not be removed on the first pass"
assert_log_lacks "$LAST_LOG" "compose" \
  "a still-stopped container must not recreate the stack on the first pass"
if [ ! -s "${ENSURE_LOOP_LAST}.restart-stopped-huginn-caddy" ]; then
  fail "the first still-stopped pass must write a marker"
fi
run_script ensure-loop-2 \
  CONTAINER_ENGINE=docker \
  FAKE_STOPPED_CONTAINER=huginn-caddy \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_LOOP_LOG_2" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_LOOP_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "second ensure-stack pass with a still-stopped container should succeed"
assert_log_has "$LAST_LOG" "docker start huginn-caddy" \
  "ensure-stack must try to start a stopped container again"
assert_log_has "$LAST_LOG" "docker rm -f huginn-caddy" \
  "ensure-stack must recreate a container still stopped after start on the second pass"
assert_log_has "$LAST_LOG" "docker compose -f docker-compose.prod.yml --env-file .env.prod up -d" \
  "ensure-stack must run compose after a restart-loop repair"
for c in huginn-dashboard huginn-mcp huginn-hub huginn-postgres; do
  assert_log_lacks "$LAST_LOG" "docker rm -f $c" \
    "repairing a restart loop must not remove $c"
done
assert_file_has "$ENSURE_LOOP_LOG_2" "restart loop" \
  "ensure-stack must log why the looping container was recreated"
if [ -e "${ENSURE_LOOP_LAST}.restart-stopped-huginn-caddy" ]; then
  fail "recreating the container must clear its stopped marker"
fi

# --- ensure-stack.sh: a rising RestartCount triggers the same repair ---------
ENSURE_RC_LAST="$WORK_DIR/ensure-restart-count.last"
run_script ensure-restart-count-1 \
  CONTAINER_ENGINE=docker \
  FAKE_RESTART_COUNT_CONTAINER=huginn-hub \
  FAKE_RESTART_COUNT=2 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-restart-count-1.stack.log" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_RC_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "first ensure-stack pass with a restart count should succeed"
assert_log_lacks "$LAST_LOG" "rm -f" \
  "a first observed RestartCount must not trigger a recreate"
run_script ensure-restart-count-2 \
  CONTAINER_ENGINE=docker \
  FAKE_RESTART_COUNT_CONTAINER=huginn-hub \
  FAKE_RESTART_COUNT=3 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-restart-count-2.stack.log" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_RC_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack pass with a small RestartCount rise should succeed"
assert_log_lacks "$LAST_LOG" "rm -f" \
  "a RestartCount rise of 1 must not trigger a recreate"
assert_log_lacks "$LAST_LOG" "compose" \
  "a RestartCount rise of 1 must not recreate the stack"
run_script ensure-restart-count-3 \
  CONTAINER_ENGINE=docker \
  FAKE_RESTART_COUNT_CONTAINER=huginn-hub \
  FAKE_RESTART_COUNT=6 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-restart-count-3.stack.log" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_RC_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack pass with a RestartCount rise of 3 should succeed"
assert_log_has "$LAST_LOG" "docker rm -f huginn-hub" \
  "a RestartCount rise of 3 must recreate the looping container"
assert_log_has "$LAST_LOG" "docker compose -f docker-compose.prod.yml --env-file .env.prod up -d" \
  "a RestartCount rise of 3 must recreate the stack through compose"
for c in huginn-caddy huginn-dashboard huginn-mcp huginn-postgres; do
  assert_log_lacks "$LAST_LOG" "docker rm -f $c" \
    "a rising RestartCount must not remove $c"
done
assert_file_has "$WORK_DIR/ensure-restart-count-3.stack.log" "RestartCount" \
  "ensure-stack must log the RestartCount reason"

# --- ensure-stack.sh: an unlabelled postgres is never removed ----------------
ENSURE_PG_LAST="$WORK_DIR/ensure-pg.last"
ENSURE_PG_LOG="$WORK_DIR/ensure-pg.stack.log"
run_script ensure-pg-unlabelled \
  CONTAINER_ENGINE=docker \
  FAKE_NO_LABEL_CONTAINER=huginn-postgres \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_PG_LOG" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_PG_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_rc 1 "an unlabelled postgres must stop ensure-stack"
assert_log_lacks "$LAST_LOG" "rm -f" \
  "an unlabelled postgres must never be removed"
assert_log_lacks "$LAST_LOG" "compose" \
  "an unlabelled postgres must stop before compose runs"
assert_file_has "$ENSURE_PG_LOG" "refusing to remove" \
  "ensure-stack must log the postgres refusal"
assert_file_has "$ERR_FILE" "refusing to remove" \
  "ensure-stack must report the postgres refusal on stderr"

# --- ensure-stack.sh: a stopped postgres is started but never removed --------
ENSURE_PG_STOP_LAST="$WORK_DIR/ensure-pg-stop.last"
ENSURE_PG_STOP_LOG_2="$WORK_DIR/ensure-pg-stop-2.stack.log"
run_script ensure-pg-stopped-1 \
  CONTAINER_ENGINE=docker \
  FAKE_STOPPED_CONTAINER=huginn-postgres \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-pg-stop-1.stack.log" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_PG_STOP_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack with a stopped postgres should succeed"
assert_log_has "$LAST_LOG" "docker start huginn-postgres" \
  "a stopped postgres must still get a simple start"
assert_log_lacks "$LAST_LOG" "docker rm -f huginn-postgres" \
  "a stopped postgres must never be removed"
assert_log_lacks "$LAST_LOG" "compose" \
  "a stopped postgres must not trigger compose on the first pass"
run_script ensure-pg-stopped-2 \
  CONTAINER_ENGINE=docker \
  FAKE_STOPPED_CONTAINER=huginn-postgres \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_PG_STOP_LOG_2" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_PG_STOP_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack with a postgres still stopped on the second pass should succeed"
assert_log_lacks "$LAST_LOG" "docker rm -f huginn-postgres" \
  "a postgres still stopped after start must never be removed"
assert_log_lacks "$LAST_LOG" "compose" \
  "a postgres still stopped after start must not trigger compose"
assert_file_has "$ENSURE_PG_STOP_LOG_2" "refusing to remove huginn-postgres" \
  "ensure-stack must log why it refuses to remove postgres"

# --- ensure-stack.sh: a postgres restart loop never removes postgres ---------
ENSURE_PG_RC_LAST="$WORK_DIR/ensure-pg-rc.last"
ENSURE_PG_RC_LOG_2="$WORK_DIR/ensure-pg-rc-2.stack.log"
run_script ensure-pg-rc-1 \
  CONTAINER_ENGINE=docker \
  FAKE_RESTART_COUNT_CONTAINER=huginn-postgres \
  FAKE_RESTART_COUNT=1 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$WORK_DIR/ensure-pg-rc-1.stack.log" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_PG_RC_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "first ensure-stack pass with a postgres restart count should succeed"
run_script ensure-pg-rc-2 \
  CONTAINER_ENGINE=docker \
  FAKE_RESTART_COUNT_CONTAINER=huginn-postgres \
  FAKE_RESTART_COUNT=4 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_PG_RC_LOG_2" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_PG_RC_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "second ensure-stack pass with a postgres restart count should succeed"
assert_log_lacks "$LAST_LOG" "docker rm -f huginn-postgres" \
  "a postgres RestartCount rise must never remove postgres"
assert_log_lacks "$LAST_LOG" "compose" \
  "a postgres RestartCount rise must not trigger compose"
assert_file_has "$ENSURE_PG_RC_LOG_2" "refusing to remove huginn-postgres" \
  "ensure-stack must log why it refuses to remove a looping postgres"

# --- ensure-stack.sh: podman dependents are removed in reverse order ---------
ENSURE_DEP_LAST="$WORK_DIR/ensure-dependents.last"
ENSURE_DEP_LOG="$WORK_DIR/ensure-dependents.stack.log"
run_script ensure-dependents \
  CONTAINER_ENGINE=podman \
  FAKE_NO_LABEL_CONTAINER=huginn-hub \
  FAKE_RM_DEPENDENCY=1 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_DEP_LOG" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_DEP_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack must handle podman dependents when removing the hub"
assert_log_has "$LAST_LOG" "podman rm -f huginn-caddy" \
  "a failed hub removal must remove caddy"
assert_log_has "$LAST_LOG" "podman rm -f huginn-dashboard" \
  "a failed hub removal must remove the dashboard"
assert_log_has "$LAST_LOG" "podman rm -f huginn-mcp" \
  "a failed hub removal must remove mcp"
assert_log_has "$LAST_LOG" "podman-compose -f docker-compose.prod.yml --env-file .env.prod up -d" \
  "ensure-stack must run compose after removing dependents"
assert_log_lacks "$LAST_LOG" "podman rm -f huginn-postgres" \
  "removing dependents must never remove postgres"
hub_rm_count="$(grep -cF -- "podman rm -f huginn-hub" "$LAST_LOG" || true)"
if [ "$hub_rm_count" != "2" ]; then
  fail "the hub removal must be retried exactly once (got $hub_rm_count attempts)"
fi
assert_log_before "$LAST_LOG" "podman rm -f huginn-hub" "podman rm -f huginn-caddy" \
  "removing dependents must start after the failed hub removal"
assert_log_before "$LAST_LOG" "podman rm -f huginn-caddy" "podman rm -f huginn-dashboard" \
  "caddy must be removed before the dashboard"
assert_log_before "$LAST_LOG" "podman rm -f huginn-dashboard" "podman rm -f huginn-mcp" \
  "the dashboard must be removed before mcp"
assert_log_before "$LAST_LOG" "podman rm -f huginn-mcp" "podman rm -f huginn-hub" \
  "mcp must be removed before the hub retry"
assert_log_last_before "$LAST_LOG" "podman rm -f huginn-hub" \
  "podman-compose -f docker-compose.prod.yml --env-file .env.prod up -d" \
  "the hub retry must succeed before compose runs"
assert_file_has "$ENSURE_DEP_LOG" "removing dependent container huginn-caddy" \
  "ensure-stack must log the dependent containers it removes"

# --- ensure-stack.sh: a failed compose up leaves a clear log line ------------
ENSURE_COMPOSE_FAIL_LAST="$WORK_DIR/ensure-compose-fail.last"
ENSURE_COMPOSE_FAIL_LOG="$WORK_DIR/ensure-compose-fail.stack.log"
run_script ensure-compose-fail \
  CONTAINER_ENGINE=docker \
  FAKE_NO_LABEL_CONTAINER=huginn-caddy \
  FAKE_COMPOSE_FAIL=1 \
  HUGINN_DEPLOY_DIR="$ENSURE_DEPLOY" \
  HUGINN_ENSURE_STACK_LOG="$ENSURE_COMPOSE_FAIL_LOG" \
  HUGINN_LAST_RECREATE_FILE="$ENSURE_COMPOSE_FAIL_LAST" \
  "$BASH_BIN" "$REPO_DIR/scripts/ensure-stack.sh"
assert_ok "ensure-stack with a failed compose up should finish"
assert_file_has "$ENSURE_COMPOSE_FAIL_LOG" "compose up -d failed" \
  "ensure-stack must log a clear error when compose up fails"

# --- ensure-stack.sh: missing shared library fails before any action ---------
BROKEN_ENSURE="$WORK_DIR/broken-ensure"
mkdir -p "$BROKEN_ENSURE"
cp "$REPO_DIR/scripts/ensure-stack.sh" "$BROKEN_ENSURE/ensure-stack.sh"
run_script ensure-no-lib \
  "$BASH_BIN" "$BROKEN_ENSURE/ensure-stack.sh"
assert_rc 1 "ensure-stack must stop when the shared library is missing"
assert_file_has "$ERR_FILE" "cannot load shared library" "missing library error must be clear"
assert_file_has "$ERR_FILE" "stack.sh" "missing library error must name the file"
if [ -s "$LAST_LOG" ]; then
  fail "missing library must not run any container command: $(cat "$LAST_LOG")"
fi

# --- backup-db.sh: mode 600 dump, engine choice, no leftover temp file -------
BACKUP_OK="$WORK_DIR/backup-ok"
run_script backup-ok \
  CONTAINER_ENGINE=docker \
  BACKUP_DIR="$BACKUP_OK" \
  RETENTION_DAYS=14 \
  "$BASH_BIN" "$REPO_DIR/scripts/backup-db.sh"
assert_ok "backup-db with docker should succeed"
dump="$(find "$BACKUP_OK" -maxdepth 1 -type f -name 'huginn-*.sql.gz')"
if [ -z "$dump" ]; then
  fail "backup-db did not create a dump"
fi
mode="$(stat -c '%a' "$dump")"
if [ "$mode" != "600" ]; then
  fail "backup dump must be mode 600, got $mode"
fi
assert_log_has "$LAST_LOG" "docker exec huginn-postgres pg_dump" "backup-db must use the configured engine"
assert_log_lacks "$LAST_LOG" "podman" "CONTAINER_ENGINE=docker must not use podman"
leftover="$(find "$BACKUP_OK" -maxdepth 1 -type f -name '.huginn-*' -print)"
if [ -n "$leftover" ]; then
  fail "a temporary backup file was left behind: $leftover"
fi

# --- backup-db.sh: two backups in the same second get distinct names ---------
BACKUP_UNIQUE="$WORK_DIR/backup-unique"
run_script backup-unique-1 \
  CONTAINER_ENGINE=docker \
  BACKUP_DIR="$BACKUP_UNIQUE" \
  FAKE_DATE_FIXED=20261220-120000 \
  "$BASH_BIN" "$REPO_DIR/scripts/backup-db.sh"
assert_ok "first same-second backup should succeed"
run_script backup-unique-2 \
  CONTAINER_ENGINE=docker \
  BACKUP_DIR="$BACKUP_UNIQUE" \
  FAKE_DATE_FIXED=20261220-120000 \
  "$BASH_BIN" "$REPO_DIR/scripts/backup-db.sh"
assert_ok "second same-second backup should succeed"
unique_count="$(find "$BACKUP_UNIQUE" -maxdepth 1 -type f -name 'huginn-*.sql.gz' | wc -l | tr -d ' ')"
if [ "$unique_count" != "2" ]; then
  fail "two backups in the same second must not overwrite each other (got $unique_count)"
fi

# --- backup-db.sh: failed pg_dump leaves no file -----------------------------
BACKUP_FAIL="$WORK_DIR/backup-fail"
run_script backup-fail \
  CONTAINER_ENGINE=docker \
  BACKUP_DIR="$BACKUP_FAIL" \
  FAKE_PG_FAIL=1 \
  "$BASH_BIN" "$REPO_DIR/scripts/backup-db.sh"
assert_rc 1 "a failed pg_dump must fail the backup"
leftover="$(find "$BACKUP_FAIL" -mindepth 1 -print)"
if [ -n "$leftover" ]; then
  fail "a failed backup left files behind: $leftover"
fi

# --- backup-db.sh: retention always keeps the newest dump --------------------
BACKUP_PURGE="$WORK_DIR/backup-purge"
mkdir -p "$BACKUP_PURGE"
old_dump="$BACKUP_PURGE/huginn-20000101-000000.sql.gz"
printf 'old backup\n' > "$old_dump"
touch -d '30 days ago' "$old_dump"
run_script backup-purge \
  CONTAINER_ENGINE=docker \
  BACKUP_DIR="$BACKUP_PURGE" \
  RETENTION_DAYS=1 \
  FAKE_MV_AGE_DAYS=10 \
  "$BASH_BIN" "$REPO_DIR/scripts/backup-db.sh"
assert_ok "backup-db retention run should succeed"
remaining="$(find "$BACKUP_PURGE" -maxdepth 1 -type f -name 'huginn-*.sql.gz' -print)"
if [ -z "$remaining" ]; then
  fail "retention must always keep the newest backup"
fi
if [ "$remaining" = "$old_dump" ]; then
  fail "retention kept the old backup instead of the newest one"
fi
if [ -e "$old_dump" ]; then
  fail "retention should have deleted the old backup"
fi
remaining_count="$(printf '%s\n' "$remaining" | wc -l | tr -d ' ')"
if [ "$remaining_count" != "1" ]; then
  fail "retention should leave exactly one backup, got: $remaining"
fi

# --- smoke.sh: no URL and no HUGINN_DOMAIN exits 2 ---------------------------
SMOKE_EMPTY="$WORK_DIR/smoke-empty"
mkdir -p "$SMOKE_EMPTY/scripts/lib" "$WORK_DIR/empty-deploy"
cp "$REPO_DIR/scripts/smoke.sh" "$SMOKE_EMPTY/scripts/smoke.sh"
cp "$REPO_DIR/scripts/lib/stack.sh" "$SMOKE_EMPTY/scripts/lib/stack.sh"
run_script smoke-no-domain \
  HUGINN_DEPLOY_DIR="$WORK_DIR/empty-deploy" \
  "$BASH_BIN" "$SMOKE_EMPTY/scripts/smoke.sh"
assert_rc 2 "smoke without a URL or HUGINN_DOMAIN must exit 2"
assert_file_has "$ERR_FILE" "HUGINN_DOMAIN" "smoke must explain the missing domain"
if [ -s "$LAST_LOG" ]; then
  fail "smoke without a domain must not call any command: $(cat "$LAST_LOG")"
fi

# --- smoke.sh: reads the sibling deploy dir, uses CONTAINER_ENGINE, cleans tmp
SMOKE_REPO="$WORK_DIR/smoke-repo"
mkdir -p "$SMOKE_REPO/scripts/lib" "$SMOKE_REPO/deploy"
cp "$REPO_DIR/scripts/smoke.sh" "$SMOKE_REPO/scripts/smoke.sh"
cp "$REPO_DIR/scripts/lib/stack.sh" "$SMOKE_REPO/scripts/lib/stack.sh"
printf 'HUGINN_DOMAIN=http://127.0.0.1:8000\n' > "$SMOKE_REPO/deploy/.env.prod"
run_script smoke-docker \
  CONTAINER_ENGINE=docker \
  "$BASH_BIN" "$SMOKE_REPO/scripts/smoke.sh"
assert_ok "smoke with a domain in the sibling deploy dir should succeed"
assert_log_has "$LAST_LOG" "http://127.0.0.1:8000/healthz" "smoke must read HUGINN_DOMAIN from the sibling deploy dir"
assert_log_has "$LAST_LOG" "docker inspect -f {{.State.Status}} huginn-postgres" \
  "smoke must use the configured engine"
assert_log_lacks "$LAST_LOG" "podman" "CONTAINER_ENGINE=docker must not use podman"
smoke_tmp="$WORK_DIR/tmp-smoke-docker"
leftover="$(find "$smoke_tmp" -mindepth 1 -print)"
if [ -n "$leftover" ]; then
  fail "smoke left temporary files behind: $leftover"
fi

# --- smoke.sh: reports a stack container without the compose label -----------
run_script smoke-unlabelled \
  CONTAINER_ENGINE=docker \
  FAKE_NO_LABEL_CONTAINER=huginn-caddy \
  "$BASH_BIN" "$SMOKE_REPO/scripts/smoke.sh"
assert_rc 1 "smoke must fail when a stack container has no compose label"
assert_file_has "$OUT_FILE" "huginn-caddy has no compose project label" \
  "smoke must name the unlabelled container"

# --- smoke.sh: a failed label inspect is not reported as a missing label -----
run_script smoke-label-inspect-fail \
  CONTAINER_ENGINE=docker \
  FAKE_LABEL_INSPECT_FAIL_CONTAINER=huginn-caddy \
  "$BASH_BIN" "$SMOKE_REPO/scripts/smoke.sh"
assert_rc 1 "smoke must fail when it cannot inspect a compose label"
assert_file_has "$OUT_FILE" "could not inspect the compose project label of huginn-caddy" \
  "smoke must report an inspect failure distinctly"
assert_file_lacks "$OUT_FILE" "huginn-caddy has no compose project label" \
  "a failed inspect must not be reported as a missing label"

# --- build-artifacts.sh: strict version validation ---------------------------
BUILD_BAD="$WORK_DIR/build-bad"
mkdir -p "$BUILD_BAD/deploy" "$BUILD_BAD/worker-rs"
cp "$REPO_DIR/deploy/build-artifacts.sh" "$BUILD_BAD/deploy/build-artifacts.sh"
run_script build-bad-version \
  "$BASH_BIN" "$BUILD_BAD/deploy/build-artifacts.sh" 1.2.3
assert_rc 2 "build-artifacts must reject a version without the vX.Y.Z form"
assert_file_has "$ERR_FILE" "vX.Y.Z" "version error must show the expected shape"
if [ -s "$LAST_LOG" ]; then
  fail "an invalid version must not invoke cargo: $(cat "$LAST_LOG")"
fi
if [ -e "$BUILD_BAD/deploy/artifacts" ]; then
  fail "an invalid version must not create the output directory"
fi

# --- build-artifacts.sh: cleans old workers, keeps unrelated files ----------
BUILD_REPO="$WORK_DIR/build-repo"
mkdir -p "$BUILD_REPO/deploy/artifacts" "$BUILD_REPO/worker-rs"
cp "$REPO_DIR/deploy/build-artifacts.sh" "$BUILD_REPO/deploy/build-artifacts.sh"
printf 'old\n' > "$BUILD_REPO/deploy/artifacts/huginn-worker-linux-amd64"
printf 'old\n' > "$BUILD_REPO/deploy/artifacts/huginn-worker-old-asset"
printf 'old checksums\n' > "$BUILD_REPO/deploy/artifacts/checksums.txt"
printf 'old signature\n' > "$BUILD_REPO/deploy/artifacts/checksums.txt.minisig"
printf 'keep me\n' > "$BUILD_REPO/deploy/artifacts/keep.txt"
run_script build-ok \
  "$BASH_BIN" "$BUILD_REPO/deploy/build-artifacts.sh" v1.2.3-rc.1
assert_ok "build-artifacts with a pre-release version should succeed"
if [ ! -f "$BUILD_REPO/deploy/artifacts/keep.txt" ]; then
  fail "build-artifacts must leave unrelated files in artifacts/"
fi
assert_file_has "$BUILD_REPO/deploy/artifacts/keep.txt" "keep me" \
  "build-artifacts must not modify unrelated files"
if [ -e "$BUILD_REPO/deploy/artifacts/huginn-worker-old-asset" ]; then
  fail "build-artifacts must remove old huginn-worker-* files"
fi
assert_file_has "$BUILD_REPO/deploy/artifacts/huginn-worker-linux-amd64" "linux-binary" \
  "build-artifacts must replace the old Linux binary"
assert_file_has "$BUILD_REPO/deploy/artifacts/huginn-worker-windows-amd64.exe" "windows-binary" \
  "build-artifacts must build the Windows binary"
assert_file_lacks "$BUILD_REPO/deploy/artifacts/checksums.txt" "old" \
  "old checksums must not survive"
assert_file_lacks "$BUILD_REPO/deploy/artifacts/checksums.txt" "old-asset" \
  "old workers must not enter checksums.txt"
assert_file_has "$BUILD_REPO/deploy/artifacts/checksums.txt" "huginn-worker-linux-amd64" \
  "checksums must list the Linux amd64 binary"
assert_file_has "$BUILD_REPO/deploy/artifacts/checksums.txt" "huginn-worker-linux-arm64" \
  "checksums must list the Linux arm64 binary"
assert_file_has "$BUILD_REPO/deploy/artifacts/checksums.txt" "huginn-worker-windows-amd64.exe" \
  "checksums must list the Windows binary"
assert_log_has "$LAST_LOG" "version=v1.2.3-rc.1" \
  "build-artifacts must pass the validated version to the build"

printf 'PASS: ops scripts tests\n'
