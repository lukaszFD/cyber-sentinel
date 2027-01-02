#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #237 (own database role for the DNS
# log processor)
# ============================================================
#   ansible/tools/test_dns_log_role.sh dev
#
# Logs in to PostgreSQL from inside dns_log_processor, with the login the
# container really has. Every write is rolled back.
#
# Checks (exit code = number of failed checks)
#   R1  it can add a DNS query
#   R2  it can read no table or view of the pipeline, its own included
#   R3  it can change, delete or empty no table, and add rows to no other one
#   R4  it can create nothing, call no pipeline function that writes, and is no superuser
#   R5  the container and .env of the DNS host hold no other database password
#   R6  a query sent to Pi-hole now arrives in dns_queries
#
# Baseline (before #237): R2-R5 FAIL. After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== #237 database role of the DNS log processor on dev — $(date '+%Y-%m-%d %H:%M:%S')"
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed + 1)); fi; }

out=$(ssh -o BatchMode=yes "$DEV_DNS" 'docker exec -i dns_log_processor python -' <<'PY'
import os, psycopg2
c = psycopg2.connect(host=os.environ["POSTGRES_HOST"], user=os.environ["POSTGRES_USER"],
                     password=os.environ["POSTGRES_PASSWORD"], dbname=os.environ["POSTGRES_DATABASE"], connect_timeout=5)
cur = c.cursor()
def allowed(sql):
    try:
        cur.execute(sql); return True
    except psycopg2.errors.InsufficientPrivilege:
        return False
    finally:
        c.rollback()
def row(n, good, text): print(f"{n}|{int(good)}|{text}")
me = os.environ["POSTGRES_USER"]
row("R1", allowed("INSERT INTO cyber_sentinel.dns_queries (timestamp, query_type, record_type, domain, source_ip, response_ip) "
                  "VALUES (LOCALTIMESTAMP, 'query', 'A', 't237.example', '192.0.2.10', NULL)"), f"{me} adds a DNS query")
cur.execute("""SELECT c.oid::int, n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname LIKE 'cyber_sentinel%' AND c.relkind IN ('r', 'p', 'v', 'm')""")
rel = cur.fetchall()
def having(priv, skip=()):
    hit = []
    for oid, name in rel:
        f = "has_table_privilege" if priv in ("DELETE", "TRUNCATE") else "has_any_column_privilege"
        cur.execute(f"SELECT {f}(%s::oid, %s)", (oid, priv))
        if cur.fetchone()[0] and name not in skip: hit.append(name)
    return hit
r = having("SELECT")
row("R2", rel and not r, f"reads {len(r)} of {len(rel)} tables and views")
w = {p: len(having(p, ("cyber_sentinel.dns_queries",) if p == "INSERT" else ())) for p in ("INSERT", "UPDATE", "DELETE", "TRUNCATE")}
row("R3", not any(w.values()), f"may write to other tables: {w}")
made = allowed("CREATE TABLE cyber_sentinel.t237 (x int)")
called = allowed("SELECT FROM cyber_sentinel_ai.claim_next_observable()")
cur.execute("SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls FROM pg_roles WHERE rolname = current_user")
row("R4", not (made or called or cur.fetchone()[0]), f"creates a table {made}, claims work of the main workflow {called}")
PY
)
for r in R1 R2 R3 R4; do
  line=$(grep "^$r|" <<<"$out"); ok "$r" "$(cut -d'|' -f2 <<<"$line")" "$(cut -d'|' -f3- <<<"$line")"
done

# Names only, no value leaves the host.
names=$(ssh -o BatchMode=yes "$DEV_DNS" '{ docker exec dns_log_processor env </dev/null; cat ~/.env; } | grep -oE "^[A-Z0-9_]*(PASSWORD|KEY|TOKEN|USERS)[A-Z0-9_]*=" | tr -d = | sort | uniq -c | tr -s " "' </dev/null)
extra=$(awk '{print $2}' <<<"$names" | grep -vxE 'DNS_LOG_DB_PASSWORD|POSTGRES_PASSWORD' | tr '\n' ' ')
inenv=$(ssh -o BatchMode=yes "$DEV_DNS" 'grep -c "^POSTGRES_PASSWORD=" ~/.env' </dev/null)
ok R5 "$([ -z "$extra" ] && [ "$inenv" = 0 ] && echo 1)" "other secrets: ${extra:-none}; password of the app role in .env: $inenv"

name="t237-$(date +%s).example.org"
dig +short +time=3 +tries=1 "$name" @"$DEV_DNS_ADDR" >/dev/null
n=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  n=$(ssh -o BatchMode=yes "$DEV_APP" "docker exec postgres_db psql -U postgres -d cyber_intelligence -XAtc \"SELECT count(*) FROM cyber_sentinel.dns_queries WHERE timestamp > LOCALTIMESTAMP - interval '5 minutes' AND domain = '$name'\"" </dev/null)
  [ "${n:-0}" -gt 0 ] && break; sleep 2
done
ok R6 "$([ "${n:-0}" -gt 0 ] && echo 1)" "$n row(s) of a query sent now"

[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
