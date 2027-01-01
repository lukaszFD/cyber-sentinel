#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — the workflow for the n8n library runs (#153)
# ============================================================
#   ansible/tools/test_library_workflow.sh dev
#
# Imports config/n8n/library/*.json into n8n on dev with test credentials and
# runs it twice: a domain that passes the VirusTotal gate (thresholds lowered
# in the copy only) and one that does not. E-mail and Pi-hole are small
# receivers inside the n8n container: nothing is sent and nothing is blocked.
# One Gemini review, 3 VirusTotal requests. Exit code = number of failed checks.
#   L1  no community node; the import works and both runs succeed
#   L2  the keys from n8n credentials are accepted by every source
#   L3  Gemini's verdict is stored
#   L4  the alert goes from and to the addresses in "Configuration"
#   L5  Pi-hole gets the password from the credential, the block is logged
#   L6  below the gate: a verdict without Gemini, no e-mail, no block
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
root="$(cd "$(dirname "$0")/../.." && pwd)"
file="$root/config/n8n/library/Score DNS threats.json"
[ -f "$file" ] || { echo "L1 FAIL  no file for the library"; exit 1; }
echo "== n8n library workflow on dev — $(date '+%Y-%m-%d %H:%M:%S')"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
python3 -I - "$file" "$root/config/n8n/workflows/Automated Domain & IP Reputation Guard.json" "$d" <<'PY'
import json, sys
new, ours, d = sys.argv[1:]
w, o = json.load(open(new)), json.load(open(ours))
print("community nodes:", sum(not n["type"].startswith(("n8n-nodes-base.", "@n8n/")) for n in w["nodes"]))
own = {n["name"]: n.get("credentials") for n in o["nodes"]}
key = "injected-by-egress"   # the proxy of dev puts the real key in
creds = {
    "virusTotalApi": {"accessToken": key}, "urlScanIoApi": {"apiKey": key},
    "httpHeaderAuth": {"name": "Auth-Key", "value": key},
    "httpCustomAuth": {"json": json.dumps({"body": {"password": "test-pw"}})},
    "smtp": {"user": "", "password": "", "host": "127.0.0.1", "port": 2525, "secure": False, "disableStartTls": True}}
json.dump([{"id": f"LibTest{k}"[:16], "name": f"TEST {k}", "type": k, "data": v} for k, v in creds.items()], open(f"{d}/creds.json", "w"))
ref = lambda k: {k: {"id": f"LibTest{k}"[:16], "name": f"TEST {k}"}}
over = {"gate": {"vt_gate_min_malicious": 0, "email_min_score": 1, "pihole_block_enabled": 1, "pihole_block_min_vt_malicious": 0, "pihole_block_min_score": 1, "ai_enabled": 1}, "below": {}}
for name, settings in over.items():
    c = json.loads(json.dumps(w))
    c.update(id=f"LibTest{name}", name=f"TEST library {name}")
    c["settings"]["saveDataSuccessExecution"] = "all"
    for n in c["nodes"]:
        p = n["parameters"]
        kind = p.get("nodeCredentialType") or p.get("genericAuthType") or ("smtp" if n["type"].endswith("emailSend") else None)
        if kind:
            n["credentials"] = ref(kind)
        elif own.get(n["name"]):
            n["credentials"] = own[n["name"]]
        if n["type"].endswith("scheduleTrigger"):   # the command line starts only a manual trigger
            n.update(type="n8n-nodes-base.manualTrigger", typeVersion=1, parameters={})
        if n["name"] == "Configuration":
            for a in p["assignments"]["assignments"]:
                a["value"] = {"pihole_url": "http://127.0.0.1:8899"}.get(a["name"], a["value"])
        if n["name"] == "Load AI configuration":
            a = "FROM cyber_sentinel_ai.ai_settings) AS settings"
            assert p["query"].count(a) == 1
            p["query"] = p["query"].replace(a, f"FROM cyber_sentinel_ai.ai_settings) || '{json.dumps(settings)}'::jsonb AS settings")
    json.dump(c, open(f"{d}/{name}.json", "w"))
PY
cat > "$d/sink.js" <<'JS'
const http = require('http'), net = require('net'), fs = require('fs');
const log = (o) => fs.appendFileSync('/tmp/libtest.log', JSON.stringify(o) + '\n');
http.createServer((q, r) => { let b = ''; q.on('data', (c) => { b += c; }); q.on('end', () => {
  let j = {}; try { j = JSON.parse(b); } catch (e) { /* empty */ }
  log({ pihole: q.method + ' ' + q.url, password: j.password, domain: j.domain, sid: q.headers['x-ftl-sid'] });
  const send = (c, o) => { r.writeHead(c, { 'content-type': 'application/json' }); r.end(c === 204 ? undefined : JSON.stringify(o)); };
  if (q.method === 'DELETE') return send(204);
  if (q.url === '/api/auth') return j.password === 'test-pw' ? send(200, { session: { valid: true, sid: 'sid1' } }) : send(401, { session: { valid: false } });
  return send(201, { processed: { success: [{ item: j.domain }], errors: [] } });
}); }).listen(8899, '127.0.0.1');
net.createServer((s) => { let data = false, buf = '', mail = {}; s.write('220 test\r\n'); s.on('error', () => {}); s.on('data', (c) => { buf += c; let i;
  while ((i = buf.indexOf('\r\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 2);
    if (data) { if (l === '.') { data = false; log({ mail }); s.write('250 ok\r\n'); } else if (/^subject:/i.test(l)) mail.subject = l; continue; }
    if (/^MAIL/i.test(l)) mail = { from: l }; if (/^RCPT/i.test(l)) mail.to = l;
    if (/^DATA/i.test(l)) { data = true; s.write('354 go\r\n'); } else if (/^QUIT/i.test(l)) { s.end('221 bye\r\n'); } else s.write('250 ok\r\n'); } }); }).listen(2525, '127.0.0.1');
setTimeout(() => process.exit(), 240000);
JS
tar -C "$d" -cf - creds.json gate.json below.json sink.js | ssh -o BatchMode=yes "$DEV_APP" 'docker exec -i n8n-server sh -c "mkdir -p /tmp/libtest && tar -xf - -C /tmp/libtest"'
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
sql() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1 -c "$1" </dev/null 2>&1; }
lite() { docker exec n8n-server node -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('/home/node/.n8n/database.sqlite');d.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000');$1" </dev/null 2>/dev/null; }
# a new name every time: a domain is not taken again for 15 minutes
T="t$(date +%s).example"; IN="'gate.$T','below.$T'"
cleanup() {
  sql "BEGIN;
CREATE TEMP TABLE a ON COMMIT DROP AS SELECT analysis_result_id AS id FROM cyber_sentinel_ai.verdict_audit WHERE fqdn IN ($IN);
CREATE TEMP TABLE r ON COMMIT DROP AS SELECT d.raw_data_id AS id FROM cyber_sentinel.threat_indicator_details d JOIN cyber_sentinel.threat_indicators i ON i.id = d.indicator_id WHERE i.analysis_result_id IN (SELECT id FROM a);
DELETE FROM cyber_sentinel_ai.pihole_block_log WHERE fqdn IN ($IN);
DELETE FROM cyber_sentinel_ai.verdict_vectors WHERE metadata->>'fqdn' IN ($IN);
DELETE FROM cyber_sentinel_ai.verdict_audit WHERE fqdn IN ($IN);
DELETE FROM cyber_sentinel.threat_indicator_details WHERE indicator_id IN (SELECT id FROM cyber_sentinel.threat_indicators WHERE analysis_result_id IN (SELECT id FROM a));
DELETE FROM cyber_sentinel.threat_indicators WHERE analysis_result_id IN (SELECT id FROM a);
DELETE FROM cyber_sentinel.ai_analysis_results WHERE id IN (SELECT id FROM a);
DELETE FROM cyber_sentinel.threat_data_raw WHERE id IN (SELECT id FROM r);
DELETE FROM cyber_sentinel.dns_queries WHERE domain IN ($IN);
COMMIT;" | grep -i error
  lite "d.prepare('DELETE FROM workflow_entity WHERE id IN (?,?)').run('LibTestgate','LibTestbelow');d.exec(\"DELETE FROM credentials_entity WHERE id LIKE 'LibTest%' AND name LIKE 'TEST %'\")"
  docker exec n8n-server sh -c 'kill $(cat /tmp/libtest/pid) 2>/dev/null; rm -rf /tmp/libtest /tmp/libtest.log' </dev/null
}
trap cleanup EXIT
docker exec n8n-server sh -c 'rm -f /tmp/libtest.log; cd /tmp/libtest && n8n import:credentials --input=creds.json >/dev/null 2>&1 && n8n import:workflow --input=gate.json >/dev/null 2>&1 && n8n import:workflow --input=below.json >/dev/null 2>&1' </dev/null; imported=$?
docker exec -d n8n-server sh -c 'echo $$ > /tmp/libtest/pid; exec node /tmp/libtest/sink.js'
run() { # <name> <public address>
  # one run needs up to two VirusTotal requests of this minute's budget
  for _ in $(seq 35); do [ "$(sql "SELECT used_last_minute + 2 <= per_minute_limit FROM cyber_sentinel_ai.v_vt_budget")" = t ] && break; sleep 2; done
  sql "INSERT INTO cyber_sentinel.dns_queries (timestamp, query_type, record_type, domain, source_ip, response_ip) VALUES (LOCALTIMESTAMP + interval '2 minutes', 'reply', 'A', '$1.$T', '192.0.2.7', '$2')"
  [ "$(sql "SELECT fqdn FROM cyber_sentinel_ai.v_pending_observables LIMIT 1")" = "$1.$T" ] || { echo "not started: another domain is first"; return; }
  timeout 150 docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id "LibTest$1" </dev/null >/dev/null 2>&1
  lite "const e=d.prepare('SELECT id,status FROM execution_entity WHERE workflowId=? ORDER BY id DESC LIMIT 1').get('LibTest$1');let m='';if(e&&e.status!=='success')m=(d.prepare('SELECT data FROM execution_data WHERE executionId=?').get(e.id).data.match(/\"message\":?,?\"?[^\"]*\"|[A-Z][a-z]+ HTTP [0-9]+[^\"]*/g)||[]).slice(0,2).join(' ');console.log(e?e.status:'not run',m)"
}
g=$(run gate 185.220.101.1); b=$(run below 8.8.8.8)
ok L1 "$([ "$imported" = 0 ] && [ "${g% *}${b% *}" = successsuccess ] && echo 1)" "import $imported, runs: $g/ $b"
r=$(sql "SELECT string_agg(DISTINCT provider || ':' || endpoint || ':' || COALESCE(http_status::text, outcome), ' ') FROM cyber_sentinel_ai.api_call_log WHERE fqdn = 'gate.$T' AND called_at > now() - interval '5 minutes'")
n=0; for p in virustotal:ip_report:200 shodan:internetdb: abusech:threatfox:200 abusech:urlhaus:200 urlscan:search:200 gemini:agent:200; do grep -q "$p" <<<"$r" && n=$((n+1)); done
ok L2 "$([ "$n" = 6 ] && ! grep -qE ':(401|403)' <<<"$r" && echo 1)" "$r"
r=$(sql "SELECT concat_ws(' ', ai_status, final_score, ai_model) FROM cyber_sentinel_ai.verdict_audit WHERE fqdn = 'gate.$T'")
ok L3 "$([[ "$r" = "ok "* ]] && echo 1)" "verdict: ${r:-none}"
l=$(docker exec n8n-server cat /tmp/libtest.log </dev/null 2>/dev/null)
m=$(grep '"mail"' <<<"$l")
ok L4 "$([ "$(grep -c . <<<"$m")" = 1 ] && grep -q 'FROM:<sender@example.com>' <<<"$m" && grep -q 'TO:<you@example.com>' <<<"$m" && echo 1)" "${m:0:200}"
p=$(sql "SELECT string_agg(fqdn || ' ' || status, ', ') FROM cyber_sentinel_ai.pihole_block_log WHERE fqdn IN ($IN)")
ok L5 "$([ "$p" = "gate.$T blocked" ] && grep -q '"POST /api/auth","password":"test-pw"' <<<"$l" && grep -q "\"domain\":\"gate.$T\",\"sid\":\"sid1\"" <<<"$l" && grep -q '"DELETE /api/auth"' <<<"$l" && echo 1)" "${p:-nothing logged}; requests: $(grep -c '"pihole"' <<<"$l")"
r=$(sql "SELECT concat_ws(' ', ai_status, final_score) FROM cyber_sentinel_ai.verdict_audit WHERE fqdn = 'below.$T'")
ok L6 "$([[ "$r" = "skipped "* ]] && ! grep -q below <<<"$l" && echo 1)" "verdict: ${r:-none}"
[ "$failed" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
