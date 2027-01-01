#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #143, end to end: token counts of real
# n8n executions reach the call log
# ============================================================
#   ansible/tools/test_llm_usage.sh dev
#
# Needs Gemini calls of the last 24 hours: start a test on the Prompt tests
# page first. Runs a copy of API Usage Monitor that has only the branch for the
# token counts (no VirusTotal, no e-mail) and deletes the copy. The counts it
# stores are real and stay.
#
#   U1  the run ends without an error
#   U2  every finished execution of the last day has token counts afterwards,
#       and they are plausible (over 100 tokens in for each request)
#   U3  the long-term table has the same sums per prompt version
#
# Baseline (monitor without this branch): U1-U3 FAIL.
# ============================================================
set -uo pipefail
case "${1:-}" in dev) ;; *) echo "usage: $0 dev" >&2; exit 99 ;; esac
. "$(dirname "$0")/_dev_env.sh"
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
COPY=TestLlmUsage0001; T=$(mktemp -d); failed=0
db() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq -F' '; }
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
cleanup() {
  docker exec -i n8n-server node - "$COPY" >/dev/null 2>&1 <<'JS'
const lib = require('child_process').execSync("find /usr/local/lib/node_modules/n8n -type d -name sqlite3 -path '*node_modules/sqlite3' | head -1").toString().trim();
const d = new (require(lib).Database)('/home/node/.n8n/database.sqlite');
d.serialize(() => { d.run('PRAGMA foreign_keys = ON'); d.run('PRAGMA busy_timeout = 10000'); d.run('DELETE FROM workflow_entity WHERE id = ?', [process.argv[2]]); });
JS
  docker exec -u root n8n-server rm -f /tmp/cs_usage.json </dev/null; rm -rf "$T"
}
trap cleanup EXIT
open="FROM cyber_sentinel_ai.api_call_log WHERE provider = 'gemini' AND execution_id IS NOT NULL AND called_at BETWEEN now() - interval '1 day' AND now() - interval '1 minute'"
read -r total before <<<"$(db <<<"SELECT count(*), count(tokens_in) $open")"
[ "$total" -gt 0 ] 2>/dev/null || { echo "No Gemini call in the last day: start a prompt test first."; exit 99; }
docker exec n8n-server n8n export:workflow --id=ApiUsageMonitor1 --output=/tmp/cs_usage.json >/dev/null 2>&1 </dev/null
docker cp n8n-server:/tmp/cs_usage.json "$T/src.json" >/dev/null
python3 - "$T/src.json" "$T/copy.json" "$COPY" <<'PY'
import json, sys
src, dst, copy_id = sys.argv[1:]
w = json.load(open(src)); w = w[0] if isinstance(w, list) else w
keep = ['Run now', 'Executions without token counts', 'Read execution', 'Sum Gemini usage', 'Store Gemini usage']
w['nodes'] = [n for n in w['nodes'] if n['name'] in keep]
w['connections'] = {a: {'main': [[{'node': b, 'type': 'main', 'index': 0}]]} for a, b in zip(keep, keep[1:])}
w.update(id=copy_id, name='TEST token counts (deleted by the test)', active=False)
for k in ('versionId', 'activeVersionId', 'activeVersion', 'shared', 'tags'): w.pop(k, None)
w.setdefault('settings', {}).pop('errorWorkflow', None)
json.dump(w, open(dst, 'w'))
PY
docker cp "$T/copy.json" n8n-server:/tmp/cs_usage.json >/dev/null
docker exec n8n-server n8n import:workflow --input=/tmp/cs_usage.json >/dev/null 2>&1 </dev/null
docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id "$COPY" > "$T/run.log" 2>&1 </dev/null; rc=$?
ok U1 "$([ $rc = 0 ] && grep -q 'Execution was successful' "$T/run.log" && echo 1)" "rc=$rc $([ $rc = 0 ] || tail -c 300 "$T/run.log" | tr '\n' ' ')"
read -r total after low <<<"$(db <<<"SELECT count(*), count(tokens_in), count(*) FILTER (WHERE tokens_in < 100 * requests OR latency_ms IS NULL) $open")"
ok U2 "$([ "$after" = "$total" ] && [ "$low" = 0 ] && echo 1)" "calls $total, with token counts before $before, after $after, implausible $low"
db <<<"SELECT cyber_sentinel_dw.load_day((now() AT TIME ZONE 'Europe/Warsaw')::date)" >/dev/null
r=$(db <<<"WITH a AS (SELECT prompt_version v, sum(requests) r, sum(tokens_in) i, sum(tokens_out) o FROM cyber_sentinel_ai.api_call_log WHERE provider = 'gemini' AND prompt_version IS NOT NULL AND (called_at AT TIME ZONE 'Europe/Warsaw')::date = (now() AT TIME ZONE 'Europe/Warsaw')::date GROUP BY 1),
 b AS (SELECT prompt_version v, sum(requests) r, sum(tokens_in) i, sum(tokens_out) o FROM cyber_sentinel_dw.fact_llm_daily WHERE day = (now() AT TIME ZONE 'Europe/Warsaw')::date AND prompt_version <> '-' GROUP BY 1)
 SELECT CASE WHEN count(*) > 0 AND bool_and(a.r = b.r AND a.i IS NOT DISTINCT FROM b.i AND a.o IS NOT DISTINCT FROM b.o) THEN 'same' ELSE 'different' END || ' ' || string_agg(concat_ws('/', v, a.r, a.i, a.o), ' ') FROM a FULL JOIN b USING (v)")
ok U3 "$([[ "$r" == same* ]] && echo 1)" "version/requests/in/out: $r"
exit $failed
REMOTE
rc=$?; echo "rc=$rc"; exit $rc
