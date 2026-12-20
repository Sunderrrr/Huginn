#!/usr/bin/env bash
#
# Huginn database backup (pg_dump of the fleet DB + retention).
#
#   ./backup-db.sh            # backup into BACKUP_DIR (default /var/backups/huginn)
#
# Env:
#   BACKUP_DIR     destination (default /var/backups/huginn)
#   RETENTION_DAYS days of backups to keep (default 14)
#
# Restore:
#   gunzip -c <dump>.sql.gz | <engine> exec -i huginn-postgres psql -U huginn -d huginn
set -euo pipefail

umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_FILE="${SCRIPT_DIR}/lib/stack.sh"
if [ ! -r "${LIB_FILE}" ]; then
  echo "error: cannot load shared library: ${LIB_FILE}" >&2
  exit 1
fi
# shellcheck source=lib/stack.sh
. "${LIB_FILE}"

BACKUP_DIR="${BACKUP_DIR:-/var/backups/huginn}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
CONTAINER="${CONTAINER:-huginn-postgres}"
DB_USER="${DB_USER:-huginn}"
DB_NAME="${DB_NAME:-huginn}"

ENGINE="$(huginn_pick_engine)" || exit $?

mkdir -p "$BACKUP_DIR"
stamp="$(date +%Y%m%d-%H%M%S)"
out="$BACKUP_DIR/huginn-$stamp.sql.gz"

tmp=""
cleanup() {
  local rc=$?
  trap - EXIT
  if [ -n "$tmp" ]; then
    rm -f "$tmp"
  fi
  exit "$rc"
}
trap cleanup EXIT

tmp="$(mktemp "${BACKUP_DIR}/.huginn-${stamp}.XXXXXX")"
# Stream the dump straight to gzip; fail loudly if pg_dump errors.
if ! "${ENGINE}" exec "$CONTAINER" pg_dump -U "$DB_USER" -d "$DB_NAME" --clean --if-exists | gzip > "$tmp"; then
  echo "backup failed: pg_dump or gzip returned an error" >&2
  exit 1
fi

# Never keep an empty/failed dump around.
if [ ! -s "$tmp" ]; then
  echo "backup produced an empty file" >&2
  exit 1
fi

chmod 600 "$tmp"
mv "$tmp" "$out"
tmp=""

# Retention: drop dumps older than RETENTION_DAYS, but always keep the newest.
latest="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'huginn-*.sql.gz' -printf '%T@ %p\n' 2>/dev/null \
  | sort -nr | sed -n '1s/^[^ ]* //p' || true)"
if [ -n "$latest" ]; then
  find "$BACKUP_DIR" -maxdepth 1 -type f -name 'huginn-*.sql.gz' \
    -mtime +"$RETENTION_DAYS" ! -samefile "$latest" -delete 2>/dev/null || true
else
  find "$BACKUP_DIR" -maxdepth 1 -type f -name 'huginn-*.sql.gz' \
    -mtime +"$RETENTION_DAYS" -delete 2>/dev/null || true
fi

echo "backup ok: $out ($(du -h "$out" | cut -f1))"
