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
    *"{{.Pod}}"*) printf '%s\n' "${FAKE_POD_ID:-}" ;;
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
    *) echo "" ;;
  esac
  exit 0
fi
if [ "${1:-}" = "ps" ]; then
  if [ -n "${FAKE_POD_CONTAINERS:-}" ]; then
    printf '%s\n' "${FAKE_POD_CONTAINERS}"
  fi
  exit 0
fi
if [ "${1:-}" = "rm" ]; then
  if [ "${FAKE_RM_FAIL:-0}" = "1" ]; then exit 1; fi
  exit 0
fi
if [ "${1:-}" = "kill" ]; then
  if [ "${FAKE_KILL_FAIL:-0}" = "1" ]; then exit 1; fi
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
exit 0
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
