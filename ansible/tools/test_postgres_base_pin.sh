#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #107 (pinned Postgres base image)
# ============================================================
# Dockerfile.postgres built FROM pgvector/pgvector:pg16 — a floating tag.
# BuildKit resolves it on every build, so a deploy silently moved the
# database from Debian bookworm (glibc 2.36, pgvector 0.8.7 — what the
# database was created with) to trixie (glibc 2.41) and pgvector 1.0.0:
# "collation version mismatch" warnings, text indexes possibly out of
# order, and the vector library ahead of the installed extension.
#
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_postgres_base_pin.sh dev
#   ansible/tools/test_postgres_base_pin.sh uat
#
# Read-only except B5, which runs amcheck inside BEGIN … ROLLBACK
# (CREATE EXTENSION amcheck is rolled back, nothing stays).
#
# Checks (exit code = number of failed checks)
#   B1  the deployed compose file builds postgres_db from a base pinned
#       by digest (build arg PGVECTOR_IMAGE = cs_base_images.postgres_db)
#   B2  postgres_db runs Debian 12 bookworm, glibc 2.36
#   B3  no database with a collation version mismatch
#   B4  pgvector library version = installed `vector` extension version
#   B5  amcheck bt_index_check passes on every btree index of
#       cyber_intelligence (no index out of order)
#   B6  postgres_db is healthy and cyber_sentinel.dns_queries has rows
#
# Baseline (before the fix): B1 FAIL (floating tag), B2 FAIL (trixie,
# glibc 2.41), B3 FAIL (2.36 vs 2.41), B4 FAIL (0.8.7 vs 1.0.0).
# After the fix: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) host=dev ;;
  uat) host=uat ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

repo="$(cd "$(dirname "$0")/../.." && pwd)"
want=$(sed -nE 's/^ *postgres_db: *"([^"]+)".*/\1/p' "$repo/ansible/group_vars/all/images.yml")

echo "== #107 Postgres base image test on $env ($host) — $(date '+%Y-%m-%d %H:%M:%S'), branch $(git -C "$repo" rev-parse --abbrev-ref HEAD) @ $(git -C "$repo" rev-parse --short HEAD)"

ssh -o BatchMode=yes "$host" WANT="$want" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
q() { docker exec -i postgres_db sh -c "psql -U \"\$POSTGRES_USER\" -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1" 2>&1 | grep -vE '^(WARNING|DETAIL|HINT):'; }

arg=$(cd ~ && docker compose -f docker-compose-cyber-sentinel.yml -p cyber-sentinel config --format json 2>/dev/null \
      | python3 -c 'import json,sys; b=json.load(sys.stdin)["services"]["postgres_db"]["build"]; print((b.get("args") or {}).get("PGVECTOR_IMAGE",""))')
from=$(grep -m1 '^FROM' ~/Dockerfile.postgres)
if [ -n "$WANT" ] && [ "$arg" = "$WANT" ] && [[ "$arg" == *@sha256:* ]] && [ "$from" = 'FROM ${PGVECTOR_IMAGE}' ]; then
  ok B1 1 "postgres_db base pinned: $arg"
else
  ok B1 0 "postgres_db base: Dockerfile '$from', build arg '${arg:-none}' (want ${WANT:-cs_base_images.postgres_db missing})"
fi

os=$(docker exec postgres_db sh -c '. /etc/os-release; echo "$VERSION_CODENAME"')
glibc=$(docker exec postgres_db sh -c 'ldd --version | head -1 | awk "{print \$NF}"')
ok B2 "$([ "$os" = bookworm ] && [ "$glibc" = 2.36 ] && echo 1)" "postgres_db OS $os, glibc $glibc (want bookworm, 2.36)"

mism=$(echo "SELECT string_agg(datname || ' ' || datcollversion || '->' || pg_database_collation_actual_version(oid), ', ')
             FROM pg_database WHERE datcollversion IS DISTINCT FROM pg_database_collation_actual_version(oid) AND datcollversion IS NOT NULL;" | q)
ok B3 "$([ -z "$mism" ] && echo 1)" "collation version mismatch: ${mism:-none}"

vec=$(echo "SELECT extversion || ' ' || (SELECT default_version FROM pg_available_extensions WHERE name = 'vector') FROM pg_extension WHERE extname = 'vector';" | q)
set -- $vec
ok B4 "$([ -n "${1:-}" ] && [ "${1:-}" = "${2:-}" ] && echo 1)" "vector extension installed ${1:-?}, library ${2:-?}"

amc=$(q <<'SQL'
BEGIN;
CREATE EXTENSION IF NOT EXISTS amcheck;
CREATE TEMP TABLE cs_amcheck (idx text, err text);
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT c.oid, c.oid::regclass::text AS name
             FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
             JOIN pg_am am ON am.oid = c.relam
             JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE am.amname = 'btree' AND c.relkind = 'i' AND i.indisvalid
              AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%'
  LOOP
    BEGIN
      PERFORM bt_index_check(r.oid);
      INSERT INTO cs_amcheck VALUES (r.name, NULL);
    EXCEPTION WHEN OTHERS THEN
      INSERT INTO cs_amcheck VALUES (r.name, SQLERRM);
    END;
  END LOOP;
END $$;
SELECT count(*) || ' ' || count(err) || ' ' || coalesce(string_agg(idx, ',') FILTER (WHERE err IS NOT NULL), '') FROM cs_amcheck;
ROLLBACK;
SQL
)
amc=$(echo "$amc" | grep -E '^[0-9]+ [0-9]+' | tail -1)
set -- $amc
ok B5 "$([ -n "${1:-}" ] && [ "${2:-x}" = 0 ] && echo 1)" "amcheck: ${1:-?} btree indexes checked, ${2:-?} failed ${3:-}"

health=$(docker inspect -f '{{.State.Health.Status}}' postgres_db)
rows=$(echo "SELECT count(*) FROM cyber_sentinel.dns_queries;" | q)
ok B6 "$([ "$health" = healthy ] && [ "${rows:-0}" -gt 0 ] 2>/dev/null && echo 1)" "postgres_db $health, dns_queries rows $rows"

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
