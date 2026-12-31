#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — cs-pg-backup: nightly dump of PostgreSQL
# ============================================================
# Installed by playbook 04.7 as /usr/local/sbin/cs-pg-backup, run by
# /etc/cron.d/cs-pg-backup (root) before the backup of the VMs, which
# carries the dumps to the backup disk.
#
#   cs-pg-backup run    dump the database and the roles, keep the last KEEP
#   cs-pg-backup list   dumps on this host
#   cs-pg-backup test   restore the newest dump into a throwaway container
#                       without a network and compare it with its own list
#                       of row counts; the running database is not touched
#
# Files (root only; roles.sql holds password hashes):
#   $DIR/<UTC time>/db.dump      pg_dump -Fc
#   $DIR/<UTC time>/roles.sql    pg_dumpall --roles-only
#   $DIR/<UTC time>/counts.txt   rows per table, from the same snapshot
# ============================================================
set -euo pipefail
umask 077
DIR=${CS_PG_BACKUP_DIR:-/var/backups/cyber-sentinel/postgres}
KEEP=${CS_PG_BACKUP_KEEP:-7}
CONTAINER=postgres_db
DB=cyber_intelligence
TEST=cs_pg_backup_test

sql() { docker exec -i "$1" psql -U postgres -d "$DB" -XAtq -v ON_ERROR_STOP=1; }

# Exact row count of every ordinary table of our schemas (partitions one by
# one). $2 = snapshot, so the counts and the dump see the same data.
counts() {
  sql "$1" <<SQL
BEGIN ISOLATION LEVEL REPEATABLE READ;
${2:+SET TRANSACTION SNAPSHOT '$2';}
SELECT format('SELECT %L, count(*) FROM %I.%I;', n.nspname || '.' || c.relname, n.nspname, c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r' AND n.nspname LIKE 'cyber_sentinel%'
ORDER BY 1 \gexec
COMMIT;
SQL
}

run() {
  local stamp tmp snapshot keeper
  mkdir -p "$DIR"
  exec 9>"$DIR/.lock"
  flock -n 9 || { echo "ERROR: another run is active" >&2; exit 1; }
  rm -rf "$DIR"/.tmp.*
  stamp=$(date -u +%Y-%m-%dT%H%M%SZ)
  tmp=$DIR/.tmp.$stamp
  mkdir "$tmp"

  # One session keeps the snapshot open while the dump and the counts use it.
  coproc KEEPER { docker exec -i "$CONTAINER" psql -U postgres -d "$DB" -XAtq; }
  keeper=$KEEPER_PID
  echo "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT pg_export_snapshot();" >&"${KEEPER[1]}"
  read -r -t 30 snapshot <&"${KEEPER[0]}"
  docker exec "$CONTAINER" pg_dump -U postgres -d "$DB" -Fc -Z zstd:3 --snapshot="$snapshot" > "$tmp/db.dump"
  counts "$CONTAINER" "$snapshot" > "$tmp/counts.txt"
  echo "COMMIT; \q" >&"${KEEPER[1]}"
  wait "$keeper" || true

  docker exec "$CONTAINER" pg_dumpall -U postgres --roles-only > "$tmp/roles.sql"
  docker exec -i "$CONTAINER" pg_restore --list < "$tmp/db.dump" | grep 'TABLE DATA cyber_sentinel ' >/dev/null \
    || { echo "ERROR: the dump has no table data" >&2; exit 1; }
  [ -s "$tmp/counts.txt" ] || { echo "ERROR: no row counts" >&2; exit 1; }
  mv "$tmp" "$DIR/$stamp"

  find "$DIR" -mindepth 1 -maxdepth 1 -type d -name '20*Z' | sort -r | tail -n "+$((KEEP + 1))" | while read -r old; do
    rm -rf -- "$old"; echo "deleted ${old##*/}"
  done
  sql "$CONTAINER" <<'SQL'
INSERT INTO cyber_sentinel_ai.host_status (name, ok_at) VALUES ('pg_backup', now())
ON CONFLICT (name) DO UPDATE SET ok_at = now(), reported_at = now();
SQL
  echo "ok $stamp $(du -sh "$DIR/$stamp" | cut -f1), $(wc -l < "$DIR/$stamp/counts.txt") tables"
}

newest() { find "$DIR" -mindepth 1 -maxdepth 1 -type d -name '20*Z' 2>/dev/null | sort | tail -1; }

test_restore() {
  local from image
  from=$(newest); [ -n "$from" ] || { echo "ERROR: no dump in $DIR" >&2; exit 1; }
  image=$(docker inspect -f '{{.Image}}' "$CONTAINER")
  trap 'docker rm -fv "$TEST" >/dev/null 2>&1 || true' EXIT
  docker rm -fv "$TEST" >/dev/null 2>&1 || true
  docker run -d --name "$TEST" --network none -e POSTGRES_PASSWORD=test -e POSTGRES_DB="$DB" \
    "$image" postgres -c shared_preload_libraries=pg_cron -c cron.database_name="$DB" -c cron.launch_active_jobs=off >/dev/null
  # The first start of the image ends with a restart: wait for the TCP port.
  for _ in $(seq 60); do docker exec "$TEST" pg_isready -q -h 127.0.0.1 -U postgres && break; sleep 1; done
  restore_into "$TEST" "$from"
  if diff <(counts "$TEST") "$from/counts.txt"; then
    echo "ok ${from##*/}: restored, $(wc -l < "$from/counts.txt") tables, $(awk -F'|' '{n += $2} END {print n}' "$from/counts.txt") rows, all equal"
  else
    echo "ERROR: ${from##*/}: row counts differ" >&2; exit 1
  fi
}

# The commands of the restore procedure (docs: Database, "Restore").
restore_into() {
  # "role postgres already exists" is expected.
  docker exec -i "$1" psql -U postgres -Xq < "$2/roles.sql" 2>&1 | grep -v 'role "postgres" already exists' >&2 || true
  docker exec -i "$1" pg_restore -U postgres -d "$DB" --clean --if-exists --exit-on-error < "$2/db.dump"
}

case "${1:-}" in
  run) run ;;
  list) [ -d "$DIR" ] && find "$DIR" -mindepth 1 -maxdepth 1 -type d -name '20*Z' -exec du -sh {} + | sort -k2 ;;
  test) test_restore ;;
  *) echo "usage: cs-pg-backup run|list|test" >&2; exit 2 ;;
esac
