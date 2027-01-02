#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — search of old DNS queries (#210)
# ============================================================
#   ansible/tools/test_retro_hunt.sh dev
#
# R1-R4 run in one transaction that is rolled back. R5 runs a copy of the
# workflow: one real ThreatFox request; real matches stay in retro_hits.
# Exit code = number of failed checks.
#   R1  finds the subdomain of a listed domain with its device, and says if
#       Pi-hole blocked it
#   R2  finds nothing for an allow-listed domain, low confidence, a subdomain
#       of a listed URL host, one page on a shared platform, an excluded device,
#       a query that is too old
#   R3  a second search returns nothing new
#   R4  the e-mail function names the match once
#   R5  switch off: no request; on: the workflow downloads and searches in
#       less than 30 seconds
#   R6  the page shows a match; the panel cannot change the table
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
wf="$(dirname "$0")/../../config/n8n/workflows/Retro Hunt.json"; failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
app() { ssh -o BatchMode=yes "$DEV_APP" "$@"; }
sql() { app "docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1" <<<"$1" 2>&1; }
echo "== retro hunt on dev — $(date '+%Y-%m-%d %H:%M:%S')"
[ "$(sql "SELECT to_regclass('cyber_sentinel_ai.retro_hits') IS NOT NULL")" = t ] || { echo "FAIL: this version has no retro hunt"; exit 9; }
iocs='[{"id":"1","type":"domain","host":"t210.example","malware":"Test","confidence":100},{"id":"2","type":"domain","host":"low.t210b.example","confidence":10},
{"id":"3","type":"url","host":"t210c.example","confidence":100},{"id":"4","type":"domain","host":"t210d.example","confidence":100},
{"id":"5","type":"domain","host":"t210e.example","confidence":100},{"id":"6","type":"domain","host":"t210f.example","confidence":100},
{"id":"7","type":"url","host":"raw.t210.github.io","whole_host":false,"confidence":100}]'
out=$(sql "BEGIN; DELETE FROM cyber_sentinel_ai.retro_hits; UPDATE cyber_sentinel_ai.ai_settings SET value = 30 WHERE key = 'retro_hunt_days'; UPDATE cyber_sentinel_ai.ai_settings SET value = 75 WHERE key = 'retro_hunt_min_confidence';
INSERT INTO cyber_sentinel_ai.excluded_clients (ip) VALUES ('192.0.2.99');
INSERT INTO cyber_sentinel_ai.domain_allowlist (domain, source) VALUES ('t210d.example', 'manual');
INSERT INTO cyber_sentinel.dns_queries (\"timestamp\", query_type, record_type, domain, source_ip) SELECT LOCALTIMESTAMP - make_interval(days => d), t, 'A', q, ip FROM (VALUES
 (20,'query','www.t210.example','192.0.2.7'),(10,'query','www.t210.example','192.0.2.7'),(10,'blocked','www.t210.example','192.0.2.7'),(5,'query','www.t210.example','192.0.2.8'),
 (5,'query','low.t210b.example','192.0.2.7'),(5,'query','sub.t210c.example','192.0.2.7'),(5,'query','t210d.example','192.0.2.7'),(5,'query','t210e.example','192.0.2.99'),(45,'query','t210f.example','192.0.2.7'),(5,'query','raw.t210.github.io','192.0.2.7')) v(d,t,q,ip);
SELECT 'first ' || string_agg(domain, ' ') FROM cyber_sentinel_ai.retro_hunt('$iocs');
SELECT 'row ' || queries || ' ' || blocked || ' ' || clients FROM cyber_sentinel_ai.retro_hits;
SELECT 'again ' || count(*) FROM cyber_sentinel_ai.retro_hunt('$iocs');
DELETE FROM cyber_sentinel_ai.health_alert_log WHERE check_name = 'retro_hunt';
SELECT 'mail ' || detail FROM cyber_sentinel_ai.health_alerts_due() WHERE check_name = 'retro_hunt';
SELECT 'mail2 ' || count(*) FROM cyber_sentinel_ai.health_alerts_due() WHERE check_name = 'retro_hunt';
ROLLBACK;")
line() { sed -n "s/^$1 //p" <<<"$out"; }
[ -n "$(line first)" ] || echo "$out" | head -5
ok R1 "$([ "$(line row)" = '3 1 {"192.0.2.7": 2, "192.0.2.8": 1}' ] && echo 1)" "queries, blocked, devices: $(line row)"
ok R2 "$([ "$(line first)" = www.t210.example ] && echo 1)" "found: $(line first)"
ok R3 "$([ "$(line again)" = 0 ] && echo 1)" "new in the second search: $(line again)"
ok R4 "$([[ "$(line mail)" == "1 domain(s)"*"www[.]t210[.]example (Test)"* ]] && [ "$(line mail2)" = 0 ] && echo 1)" "$(line mail) second time: $(line mail2)"

on=$(sql "SELECT value FROM cyber_sentinel_ai.ai_settings WHERE key = 'retro_hunt_enabled'")
# The lists of bad domains (#238) use the same workflow; off for this test.
lists=$(sql "SELECT value FROM cyber_sentinel_ai.ai_settings WHERE key = 'domain_lists_enabled'")
sql "UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key = 'domain_lists_enabled'" >/dev/null
cleanup() {
  sql "UPDATE cyber_sentinel_ai.ai_settings SET value = $on WHERE key = 'retro_hunt_enabled'; UPDATE cyber_sentinel_ai.ai_settings SET value = ${lists:-1} WHERE key = 'domain_lists_enabled'; DELETE FROM cyber_sentinel_ai.retro_hits WHERE domain = 'page.t210.example'" >/dev/null
  app 'docker exec n8n-server node -e "const {DatabaseSync}=require(\"node:sqlite\");const d=new DatabaseSync(\"/home/node/.n8n/database.sqlite\");d.exec(\"PRAGMA foreign_keys=ON\");d.prepare(\"DELETE FROM workflow_entity WHERE id=?\").run(\"RetroTest0000001\")"' </dev/null 2>/dev/null
}
trap cleanup EXIT
python3 - "$wf" <<'PY' | app 'docker exec -i n8n-server sh -c "cat > /tmp/rt.json; n8n import:workflow --input=/tmp/rt.json >/dev/null 2>&1; rm -f /tmp/rt.json"'
import json, sys
w = json.load(open(sys.argv[1]))
w.update(id="RetroTest0000001", name="TEST Retro Hunt", active=False); w.pop("versionId", None); w["settings"].pop("errorWorkflow", None); w["settings"]["saveDataSuccessExecution"] = "all"
w["nodes"] = [n for n in w["nodes"] if not n["type"].endswith("scheduleTrigger")]; w["connections"].pop("Schedule Trigger")
print(json.dumps(w))
PY
run() { app 'timeout 120 docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id RetroTest0000001 >/dev/null 2>&1' </dev/null; }
state() { app 'docker exec n8n-server node -e "const {DatabaseSync}=require(\"node:sqlite\");const d=new DatabaseSync(\"/home/node/.n8n/database.sqlite\",{readOnly:true});console.log(d.prepare(\"SELECT status FROM execution_entity WHERE workflowId=? ORDER BY id DESC LIMIT 1\").get(\"RetroTest0000001\").status)"' </dev/null 2>/dev/null; }
calls() { sql "SELECT count(*) FROM cyber_sentinel_ai.api_call_log WHERE caller = 'retro_hunt' AND outcome = 'ok'"; }
c0=$(calls); sql "UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key = 'retro_hunt_enabled'"; run >/dev/null; c1=$(calls)
sql "UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'retro_hunt_enabled'"; t=$(date +%s); run; t=$(($(date +%s) - t)); c2=$(calls)
s=$(state)
ok R5 "$([ "$c1" = "$c0" ] && [ "$c2" = $((c1+1)) ] && [ "$s" = success ] && [ "$t" -lt 30 ] && echo 1)" "requests off/on: $((c1-c0))/$((c2-c1)), result: $s, ${t} s with the start of n8n; matches stored: $(sql "SELECT count(*) FROM cyber_sentinel_ai.retro_hits")"

sql "INSERT INTO cyber_sentinel_ai.retro_hits (domain, ioc, malware, confidence, first_query, last_query, queries, blocked, clients) VALUES ('page.t210.example', 't210.example', 'Test', 100, LOCALTIMESTAMP, LOCALTIMESTAMP, 2, 0, '{\"192.0.2.7\": 2}')"
u=$(app 'docker exec -i ai-config-ui python -' <<'PY' 2>&1 | tail -1
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS))
h = c.get("/retro-hunt").get_data(as_text=True)
try:
    with m.app.test_request_context(), m.db() as conn:
        conn.execute("DELETE FROM retro_hits")
    w = "writes"
except Exception as exc:
    w = type(exc).__name__
print("page.t210.example" in h and "192.0.2.7 (2)" in h and "not blocked" in h, w)
PY
)
ok R6 "$([ "$u" = "True InsufficientPrivilege" ] && echo 1)" "shown, write access: $u"
[ "$failed" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $failed failed check(s)"
exit "$failed"
