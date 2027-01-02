#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #230 (names of devices)
# ============================================================
#   ansible/tools/test_device_names.sh dev
#
#   N1  the page saves, changes and deletes a name; a bad address is refused
#   N2  the name is on the Allow-list, Retro hunt and verdict page
#   N3  the audit step of the workflow finds the names of the e-mail
#   N4  the alert e-mail has the address and the name, escaped
#   N5  nothing that goes to Gemini has the name or the address of a device
#   N6  the UI role still cannot read dns_queries
# Made-up address 192.0.2.230; its rows are deleted at the end. Sends nothing.
# Baseline: N1-N4 FAIL.
# ============================================================
set -uo pipefail
[ "${1:-}" = dev ] || { echo "usage: $0 dev" >&2; exit 99; }
. "$(dirname "$0")/_dev_env.sh"
echo "== #230 device names on dev — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
sql() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq 2>&1; }
cleanup() {
  sql <<<"DELETE FROM cyber_sentinel_ai.device_names WHERE ip = '192.0.2.230'; DELETE FROM cyber_sentinel_ai.excluded_clients WHERE ip = '192.0.2.230'; DELETE FROM cyber_sentinel_ai.retro_hits WHERE domain = 'n.t230.example'; DELETE FROM cyber_sentinel.dns_queries WHERE source_ip = '192.0.2.230';" >/dev/null
  docker exec n8n-server rm -f /tmp/cs_t230 </dev/null
}
trap cleanup EXIT; cleanup
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  ${3:0:200}"; failed=$((failed+1)); fi; }

# a device that is excluded, in a retro hit, and asked for the domain of the newest verdict
sql <<'SQL' >/dev/null
INSERT INTO cyber_sentinel_ai.excluded_clients (ip, is_active) VALUES ('192.0.2.230', false);
INSERT INTO cyber_sentinel_ai.retro_hits (domain, ioc, confidence, first_query, last_query, queries, blocked, clients)
  VALUES ('n.t230.example', 'n.t230.example', 100, now() - interval '1 day', now(), 1, 1, '{"192.0.2.230": 1}');
INSERT INTO cyber_sentinel.dns_queries ("timestamp", domain, query_type, source_ip, response_ip)
  SELECT analyzed_at - interval '1 minute', fqdn, 'query', '192.0.2.230', observable_ip FROM cyber_sentinel_ai.verdict_audit ORDER BY analysis_result_id DESC LIMIT 1;
SQL
id=$(sql <<<"SELECT analysis_result_id FROM cyber_sentinel_ai.verdict_audit ORDER BY 1 DESC LIMIT 1")
r=$(docker exec -i -e VID="$id" ai-config-ui python - 2>&1 <<'P' | tail -1
import os, re, app
app.app.config["TESTING"] = True
c = app.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(app.USERS)); s["csrf"] = "t"
def post(**f):
    return c.post("/devices", data={"_csrf": "t", "ip": "192.0.2.230", **f}).status_code
def shown():
    m = re.search(r'data-device="192\.0\.2\.230".*?name="name" value="([^"]*)"', c.get("/devices").get_data(as_text=True), re.S)
    return m.group(1) if m else "-"
out = []
post(action="save", name="Old"); out.append(shown())
post(action="save", name="Lap<b>"); out.append(shown())
post(action="save", ip="192.0.2.0/24", name="Net"); out.append(str("192.0.2.0/24" in c.get("/devices").get_data(as_text=True).split("<tbody>")[-1]))
pages = [c.get(u).get_data(as_text=True) for u in ("/allowlist", "/retro-hunt", f"/verdicts/{os.environ['VID']}")]
pages = "".join("1" if re.search(r"192\.0\.2\.230\s*<strong>Lap&lt;b&gt;</strong>", p) else "0" for p in pages)
post(action="delete"); out.append(shown())
post(action="save", name="Lap<b>")
print(" ".join(out) + "|" + pages)
P
)
ok N1 "$([ "${r%|*}" = "Old Lap&lt;b&gt; False -" ] && echo 1)" "saved, changed, network refused, deleted: ${r%|*}"
ok N2 "$([ "${r##*|}" = 111 ] && echo 1)" "Allow-list, Retro hunt, verdict: ${r##*|}"

docker exec n8n-server sh -c 'n8n export:workflow --id=ILhKRbyvF5NaIRYL --output=/tmp/cs_t230 >/dev/null 2>&1' </dev/null
q=$(docker exec n8n-server node -e "const n=JSON.parse(require('fs').readFileSync('/tmp/cs_t230'))[0].nodes.find((x)=>x.name==='Insert AI audit').parameters.query;const m=n.match(/\(SELECT jsonb_object_agg\(d\.ip[\s\S]*?AS device_names/);console.log(m?m[0]:'')" </dev/null)
names=$(sql <<<"WITH rec AS (SELECT '{\"observable\":{\"source_ips\":\"192.0.2.230, 192.0.2.231\"}}'::jsonb AS r) SELECT ${q:-NULL} FROM rec;")
ok N3 "$([ "$names" = '{"192.0.2.230": "Lap<b>"}' ] && echo 1)" "names for two devices: $names"
docker exec -i -e NAMES="$names" n8n-server node - <<'JS'
const N = {}; JSON.parse(require('fs').readFileSync('/tmp/cs_t230'))[0].nodes.forEach((n) => { N[n.name] = n; });
let failed = 0; const is = (id, fn, msg) => { let p = false, r = ''; try { [p, r] = fn(); } catch (e) { r = e.message; } if (!p) failed++; console.log(`${id} ${p ? 'PASS' : 'FAIL'}  ${msg}: ${String(r).slice(0, 160)}`); };
let names = null; try { names = JSON.parse(process.env.NAMES); } catch (e) { /* baseline */ }
const ev = { status: 'ok', malicious: 1, sites: [], open_ports: [], notable_services: [], software: [], tags: [] };
const record = { analysis_result_id: 1, indicator_id: 1, observable: { fqdn: 'x.example', observable_ip: '198.51.100.1', source_ips: '192.0.2.230, 192.0.2.231', query_count: 2 },
  vt: ev, virustotal: ev, threatfox: { status: 'no_data' }, urlhaus: { status: 'no_data' }, urlscan: { status: 'not_checked' }, shodan: { status: 'not_checked' }, lists: { level: 'none' }, gate: { passed: true },
  rule: { trace: [], rule_score: 4 }, verdict: { threat_score: 4, threat_label: 'x' }, audit: { ai_status: 'ok', rule_score: 4 } };
const config = { system_prompt: 'p [[THREAT_SCALE]]', threat_scale: 's', settings: { ai_max_deviation: 1 }, threat_levels: { 4: { description: 'd', action: 'a' } } };
const $ = (n) => ({ item: { json: { record, device_names: names } }, first: () => ({ json: n === 'Load AI configuration' ? config : { record, device_names: names } }) });
is('N4', () => { const h = new Function('$', N['Build alert e-mail'].parameters.jsCode)($).json.html; const m = h.match(/Klienci:<\/strong> (.*?) &middot;/); return [m && m[1] === '192.0.2.230 (Lap&lt;b&gt;), 192.0.2.231', m && m[1]]; }, 'devices in the e-mail');
is('N5', () => { const sent = { ...new Function('$', '$json', N['Build AI prompt'].parameters.jsCode)($, { record }).json }; delete sent.record;   // the record stays in n8n
  const out = JSON.stringify(sent), agent = JSON.stringify(N['AI Agent'].parameters); if (agent.includes('.record')) return [false, 'the agent reads the record'];
  const ai = Object.values(N).filter((n) => /agent|documentDefaultDataLoader|embeddings|lmChat|vectorStore/i.test(n.type)).map((n) => JSON.stringify(n.parameters)).join();
  const hit = out.match(/.{0,40}(Lap<b>|192\.0\.2\.23).{0,20}/) || ai.match(/.{0,40}(device_names|source_ips).{0,20}/); if (hit) return [false, hit[0]];
  return [out.includes('x.example') && !/Lap<b>|192\.0\.2\.23/.test(out) && !/device_names|source_ips/.test(ai), `${out.length} characters, without name and address`]; }, 'prompt and memory');
process.exit(failed);
JS
failed=$((failed + $?))
r=$(docker exec -i ai-config-ui python - 2>&1 <<'P' | tail -1
import app
with app.app.test_request_context("/"), app.db(readonly=True) as conn:
    print(conn.execute("SELECT has_table_privilege('cyber_sentinel.dns_queries', 'SELECT') AS x").fetchone()["x"])
P
)
ok N6 "$([ "$r" = False ] && echo 1)" "UI role reads dns_queries: $r"
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
