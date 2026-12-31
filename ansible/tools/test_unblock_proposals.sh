#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — unblock proposals (#197)
# ============================================================
#   ansible/tools/test_unblock_proposals.sh dev            AI answer simulated
#   ansible/tools/test_unblock_proposals.sh dev --gemini   one real question
#
# Adds three test domains (block log + dev's Pi-hole), runs a copy of the
# workflow Unblock Review and removes everything again. About six VirusTotal
# requests. Exit code = number of failed checks.
#   B1  switch off: nothing is checked
#   B2  a domain that is still flagged stays blocked, the AI is not asked
#   B3  a clean domain becomes a proposal, Pi-hole is unchanged
#   B4  the daily limit holds
#   B5  the page shows the proposal; a click is stored with the user name; the
#       role of the panel cannot write to the table
#   B6  after the click the entry is gone from Pi-hole and the domain from the
#       malicious list
#   B7  an entry made by hand is not removed
#   B8  the main workflow blocks the domain again only with more detections
#   B9  an unusable answer of the AI makes no proposal
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev [--gemini]" >&2; exit 99 ;;
esac
real="${2:-}"; failed=0
CLEAN=cs-test-clean.example.org; BAD=malware.wicar.org; HAND=cs-test-hand.example.org
IN="'$CLEAN','$BAD','$HAND'"
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
app() { ssh -o BatchMode=yes "$DEV_APP" "$@"; }
sql() { app "docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1" <<<"$1" 2>&1; }
gravity() { ssh -o BatchMode=yes "$DEV_DNS" "docker exec -i pihole pihole-FTL sqlite3 /etc/pihole/gravity.db" <<<"$1" 2>&1; }
denied() { gravity "SELECT group_concat(domain, ' ') FROM (SELECT domain FROM domainlist WHERE type = 1 AND domain IN ($IN) ORDER BY domain);"; }
run() { app 'timeout 120 docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id UnblockTest0001 2>&1 | grep -c "\"status\": \"success\""' </dev/null; }
status() { sql "SELECT status FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn = '$1' ORDER BY id DESC LIMIT 1"; }
echo "== unblock proposals on dev — $(date '+%Y-%m-%d %H:%M:%S')"
old=$(sql "SELECT string_agg(format('UPDATE cyber_sentinel_ai.ai_settings SET value = %s WHERE key = %L;', value, key), ' ') FROM cyber_sentinel_ai.ai_settings WHERE key LIKE 'unblock\_%' OR key = 'ai_enabled'")
[ "$(sql "SELECT to_regclass('cyber_sentinel_ai.unblock_reviews') IS NOT NULL")" = t ] || { echo "FAIL: this version has no unblock proposals"; exit 9; }
cleanup() {
  sql "$old DELETE FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn IN ($IN); DELETE FROM cyber_sentinel_ai.pihole_block_log WHERE fqdn IN ($IN); DELETE FROM cyber_sentinel_ai.blocklist_entries WHERE fqdn IN ($IN);" >/dev/null
  gravity "DELETE FROM domainlist WHERE domain IN ($IN);" >/dev/null
  app 'docker exec n8n-server node -e "const {DatabaseSync}=require(\"node:sqlite\");const d=new DatabaseSync(\"/home/node/.n8n/database.sqlite\");d.exec(\"PRAGMA foreign_keys=ON\");d.prepare(\"DELETE FROM workflow_entity WHERE id=?\").run(\"UnblockTest0001\")"' </dev/null 2>/dev/null
}
trap cleanup EXIT
python3 - "$real" "$(dirname "$0")/../../config/n8n/workflows/Unblock Review.json" <<'PY' | app 'docker exec -i n8n-server sh -c "cat > /tmp/ut.json; n8n import:workflow --input=/tmp/ut.json >/dev/null 2>&1; rm -f /tmp/ut.json"'
import json, sys
w = json.load(open(sys.argv[2]))
w.update(id="UnblockTest0001", name="TEST Unblock Review", active=False)
w.pop("versionId", None); w["settings"].pop("errorWorkflow", None)
w["nodes"] = [n for n in w["nodes"] if not n["type"].endswith("scheduleTrigger")]; w["connections"].pop("Schedule Trigger")
if sys.argv[1] != "--gemini":
    n = next(n for n in w["nodes"] if n["name"] == "Unblock reviewer")
    n.update(type="n8n-nodes-base.code", typeVersion=2, parameters={"jsCode": "return [{json:{output:{decision:'unblock',reason:'TEST simulated answer'}}}];"})
    for k in ("retryOnFail", "maxTries", "waitBetweenTries"): n.pop(k, None)
    w["nodes"] = [n for n in w["nodes"] if n["name"] not in ("Google Gemini Chat Model", "Structured Output Parser")]
    for k in ("Google Gemini Chat Model", "Structured Output Parser"): w["connections"].pop(k)
print(json.dumps(w))
PY
sql "INSERT INTO cyber_sentinel_ai.pihole_block_log (fqdn, observable_ip, vt_malicious, status, created_at) VALUES
     ('$BAD', NULL, 9, 'blocked', '2000-01-01'), ('$CLEAN', '9.9.9.9', 7, 'blocked', '2000-01-02'), ('$HAND', '9.9.9.9', 7, 'blocked', LOCALTIMESTAMP);
     INSERT INTO cyber_sentinel_ai.blocklist_entries (fqdn, list_name, status, source) VALUES ('$CLEAN', 'malicious', 'approved', 'pipeline');
     UPDATE cyber_sentinel_ai.ai_settings SET value = 50 WHERE key = 'unblock_daily_limit'; UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key = 'unblock_review_enabled'; UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'ai_enabled'"
gravity "INSERT INTO domainlist (type, domain, comment) VALUES (1, '$BAD', 'Cyber Sentinel auto-block test'), (1, '$CLEAN', 'Cyber Sentinel auto-block test'), (1, '$HAND', 'my own entry');"
all="$CLEAN $HAND $BAD"

r=$(run); n=$(sql "SELECT count(*) FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn IN ($IN)")
ok B1 "$([ "$r" = 1 ] && [ "$n" = 0 ] && echo 1)" "run ok: $r, domains checked: $n"
sql "UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'unblock_review_enabled'"
r=$(run); s=$(sql "SELECT status || ': ' || COALESCE(reason, message, '') || ' / AI ' || COALESCE(ai_model, 'not asked') FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn = '$BAD'")
ok B2 "$([[ "$s" == kept_rule:*"not asked" ]] && echo 1)" "$s"
r=$(run); s=$(sql "SELECT status || ': ' || COALESCE(reason, message, '') FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn = '$CLEAN'"); d=$(denied)
if [ "$real" = --gemini ]; then
  ok B3 "$([[ "$s" == proposed:* || "$s" == kept_ai:* ]] && [ "$d" = "$all" ] && echo 1)" "$s; Pi-hole: $d"
  sql "UPDATE cyber_sentinel_ai.unblock_reviews SET status = 'proposed', hidden_until = NULL WHERE fqdn = '$CLEAN' AND status = 'kept_ai'"
else
  ok B3 "$([[ "$s" == proposed:* ]] && [ "$d" = "$all" ] && echo 1)" "$s; Pi-hole: $d"
fi
n=$(sql "BEGIN; INSERT INTO cyber_sentinel_ai.pihole_block_log (fqdn, observable_ip, vt_malicious, status, created_at) VALUES ('cs-test-more.example.org', '9.9.9.9', 7, 'blocked', '2000-01-03');
  UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'unblock_daily_limit'; SELECT 'limit ' || count(*) FROM cyber_sentinel_ai.unblock_claim(); ROLLBACK;")
ok B4 "$([ "$n" = "limit 0" ] && echo 1)" "claimed with the limit reached: $n"
u=$(app 'docker exec -i ai-config-ui python -' <<PY 2>&1 | tail -1
import re, app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = "test-user"; s["csrf"] = "t"
m.USERS.setdefault("test-user", next(iter(m.USERS.values())))
h = c.get("/unblock").get_data(as_text=True)
row = re.search(r'<tr data-proposal="(\d+)">(?:(?!</tr>).)*?$CLEAN', h, re.S)
code = c.post("/unblock", data={"_csrf": "t", "id": row.group(1), "decision": "unblock"}).status_code if row else None
again = "already decided" in c.post("/unblock", data={"_csrf": "t", "id": row.group(1), "decision": "keep"}, follow_redirects=True).get_data(as_text=True) if row else None
try:
    with m.app.test_request_context(), m.db() as conn:
        conn.execute("UPDATE unblock_reviews SET status = 'approved'")
    w = "writes"
except Exception as exc:
    w = type(exc).__name__
print("shown" if row else "not shown", code, again, w)
PY
)
s=$(sql "SELECT status || ' by ' || decided_by FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn = '$CLEAN'")
ok B5 "$([ "$u" = "shown 302 True InsufficientPrivilege" ] && [ "$s" = "approved by test-user" ] && echo 1)" "page: $u; stored: $s"
sql "UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key = 'unblock_review_enabled'"
r=$(run); d=$(denied); l=$(sql "SELECT status FROM cyber_sentinel_ai.blocklist_entries WHERE fqdn = '$CLEAN'"); s=$(status "$CLEAN")
ok B6 "$([ "$s" = unblocked ] && [ "$d" = "$HAND $BAD" ] && [ "$l" = rejected ] && echo 1)" "status $s, still in Pi-hole: $d, malicious list: $l"
sql "INSERT INTO cyber_sentinel_ai.unblock_reviews (fqdn, observable_ip, blocked_at, status) VALUES ('$HAND', '9.9.9.9', LOCALTIMESTAMP, 'proposed'); SELECT cyber_sentinel_ai.unblock_decide(max(id), true, 'test-user') FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn = '$HAND'" >/dev/null
r=$(run); d=$(denied); s=$(sql "SELECT status || ': ' || message FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn = '$HAND'")
ok B7 "$([[ "$s" == failed:*"by hand"* ]] && [ "$d" = "$HAND $BAD" ] && echo 1)" "$s; still in Pi-hole: $d"
v=$(sql "SELECT cyber_sentinel_ai.unblocked_vt('$CLEAN') || ',' || COALESCE(cyber_sentinel_ai.unblocked_vt('$BAD')::text, 'none')")
w=$(app 'docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server sh -c "n8n export:workflow --id=ILhKRbyvF5NaIRYL --output=/tmp/m.json >/dev/null 2>&1; grep -c unblocked_vt /tmp/m.json; rm -f /tmp/m.json"' </dev/null)
ok B8 "$([ "$v" = "7,none" ] && [ "$w" -ge 1 ] && echo 1)" "blocked again above: $v; main workflow asks: $w"
n=$(sql "BEGIN; INSERT INTO cyber_sentinel_ai.unblock_reviews (id, fqdn, blocked_at) VALUES (-1, 'x.example.org', now()), (-2, 'y.example.org', now());
  SELECT cyber_sentinel_ai.unblock_answer(-1, NULL, NULL, 'no answer', 'm', '1.0'), cyber_sentinel_ai.unblock_answer(-2, 'maybe', 'x', NULL, 'm', '1.0'); ROLLBACK;")
ok B9 "$([ "$n" = "failed|failed" ] && echo 1)" "no answer | unknown answer: $n"
[ "$failed" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $failed failed check(s)"
exit "$failed"
