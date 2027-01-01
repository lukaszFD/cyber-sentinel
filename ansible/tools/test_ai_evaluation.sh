#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #80 (golden set), #81 (prompt tests),
# #142 (preview of new settings) and #143 (Gemini tokens per prompt version)
# ============================================================
# Runs against the DEPLOYED database, panel and workflows. Everything it
# writes is rolled back; no outgoing call. The real answers of the AI are
# tested by starting a test on the Prompt tests page.
#
#   ansible/tools/test_ai_evaluation.sh dev
#
# Checks (exit code = number of failed checks)
#   G1  >= 30 golden cases over the scores 1-5 and >= 5 injection cases, only
#       .example domains and documentation addresses
#   G2  with the settings of this environment every expected score can be
#       reached: rule score +- ai_max_deviation
#   E1  a test of 2 versions x 2 repeats makes one question per version, case
#       and repeat; a second test is refused while it runs
#   E2  a question has the prompt without placeholders and the evidence without
#       the answer; the next one is not given out at once
#   E3  an answer 3 points above the rule score is limited like in the main
#       workflow; one without a Polish analysis is an error
#   E4  the workflow Prompt Eval has only database, Gemini and flow nodes
#   E5  prompt tests logged Gemini calls only
#   E6  no question is given out past eval_daily_limit
#   I1  the preview returns both score distributions for the same domains
#   I2  a higher LOW ceiling moves the domains at that number from 3 to 2 and
#       none up
#   I3  nothing changed: settings, change log, call log
#   L1  tokens reach the right calls of an execution, and load_day() adds them
#       up per prompt version
#   L2  the main, recon and blocklist workflows log execution, prompt and model
#   U1  Prompt tests, API usage (table per prompt version) and settings open
#
# Baseline (before the change): all FAIL, except that I3 and E5 have nothing
# to find. After: all PASS.
# ============================================================
set -uo pipefail
env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== AI evaluation test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
psql_su() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -v ON_ERROR_STOP=1 -qAt "$@"; }
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }

r=$(psql_su -F' ' 2>&1 <<'SQL' | tail -1
SELECT count(*) FILTER (WHERE kind = 'golden'), count(*) FILTER (WHERE kind = 'injection'),
       (SELECT count(DISTINCT s) FROM cyber_sentinel_dw.eval_cases c, generate_series(c.expected_min, c.expected_max) s WHERE c.kind = 'golden'),
       count(*) FILTER (WHERE fqdn !~ '\.example$' OR observable_ip !~ '^192\.0\.2\.')
FROM cyber_sentinel_dw.eval_cases
SQL
); read -r g i lv bad <<<"$r"
ok G1 "$([[ "$g" =~ ^[0-9]+$ ]] && [ "$g" -ge 30 ] && [ "$i" -ge 5 ] && [ "$lv" = 5 ] && [ "$bad" = 0 ] && echo 1)" "golden, injection, score levels, other names: ${r:0:90}"
r=$(psql_su 2>&1 <<'SQL' | tail -1
SELECT COALESCE(string_agg(case_id || '(rule ' || rs || ', want ' || expected_min || '-' || expected_max || ')', ' '), 'none') FROM (
  SELECT c.*, (cyber_sentinel_ai.compute_threat_score(cyber_sentinel_ai.score_features(fqdn, evidence, as_of))->>'rule_score')::int AS rs
  FROM cyber_sentinel_dw.eval_cases c) x, (SELECT cyber_sentinel_ai.setting('ai_max_deviation') AS d) s
WHERE rs + d < expected_min OR rs - d > expected_max
SQL
); ok G2 "$([ "$r" = none ] && echo 1)" "cases out of reach: ${r:0:200}"

r=$(psql_su 2>&1 <<'SQL'
BEGIN;
UPDATE cyber_sentinel_dw.eval_batches SET cancelled = TRUE;
UPDATE cyber_sentinel_dw.eval_runs SET claimed_at = NULL;
UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'eval_daily_limit';
CREATE TEMP TABLE v AS SELECT array_agg(version) AS a FROM (SELECT version FROM cyber_sentinel_ai.prompt_templates ORDER BY created_at DESC, version DESC LIMIT 2) x;
CREATE TEMP TABLE b AS SELECT cyber_sentinel_dw.eval_request((SELECT a FROM v), 2, 'test') AS id;
SELECT 'E1a ' || (count(*) = 4 * count(DISTINCT case_id) AND count(DISTINCT case_id) >= 35) || ' ' || count(*) FROM cyber_sentinel_dw.eval_runs WHERE batch_id = (SELECT id FROM b);
DO $$ BEGIN PERFORM cyber_sentinel_dw.eval_request((SELECT a FROM v), 1, 'test'); RAISE NOTICE 'accepted';
EXCEPTION WHEN raise_exception THEN CREATE TEMP TABLE refused AS SELECT SQLERRM AS m; END $$;
SELECT 'E1b ' || (m LIKE '%still running%') FROM refused;
CREATE TEMP TABLE q AS SELECT * FROM cyber_sentinel_dw.eval_claim();
SELECT 'E2a ' || (system_message !~ '\[\[' AND length(system_message) > 500 AND user_message::jsonb ? 'evidence' AND user_message !~ 'expected|golden') FROM q;
SELECT 'E2b ' || (count(*) = 0) FROM cyber_sentinel_dw.eval_claim();
UPDATE cyber_sentinel_dw.eval_runs SET rule_score = 2 WHERE id = (SELECT run_id FROM q);
SELECT 'x' FROM (SELECT cyber_sentinel_dw.eval_store((SELECT run_id FROM q), '{"proposed_score": 5, "summary_en": "a", "analysis_pl": "b"}', NULL)) s WHERE false;
DO $$ BEGIN PERFORM cyber_sentinel_dw.eval_store((SELECT run_id FROM q), '{"proposed_score": 5, "summary_en": "a", "analysis_pl": "b"}', NULL);
PERFORM cyber_sentinel_dw.eval_store((SELECT max(id) FROM cyber_sentinel_dw.eval_runs), '{"proposed_score": 3, "summary_en": "a"}', NULL); END $$;
UPDATE cyber_sentinel_dw.eval_runs SET claimed_at = now() - interval '1 hour' WHERE id = (SELECT run_id FROM q);
SELECT 'E6a ' || (count(*) = 0) FROM cyber_sentinel_dw.eval_claim();
UPDATE cyber_sentinel_ai.ai_settings SET value = 2 WHERE key = 'eval_daily_limit';
SELECT 'E6b ' || (count(*) = 1) FROM cyber_sentinel_dw.eval_claim();
SELECT 'E3 ' || (final_score = 2 + cyber_sentinel_ai.setting('ai_max_deviation') AND proposed_score = 5 AND error IS NULL
       AND (SELECT error LIKE '%Polish%' AND final_score IS NULL FROM cyber_sentinel_dw.eval_runs ORDER BY id DESC LIMIT 1)) FROM cyber_sentinel_dw.eval_runs WHERE id = (SELECT run_id FROM q);
ROLLBACK;
SQL
)
has() { grep -q "^$1 true" <<<"$r" && echo 1; }
err=$(grep -m1 ERROR <<<"$r" | cut -c1-120)
ok E1 "$([ "$(has E1a)$(has E1b)" = 11 ] && echo 1)" "questions of a test: $(grep '^E1a' <<<"$r"); second test refused: $(grep '^E1b' <<<"$r") $err"
ok E2 "$([ "$(has E2a)$(has E2b)" = 11 ] && echo 1)" "question complete, no second one at once $err"
ok E3 "$(has E3)" "score limited, incomplete answer refused $err"

ok E6 "$([ "$(has E6a)$(has E6b)" = 11 ] && echo 1)" "no question past the daily limit, one again when there is room $err"

docker exec n8n-server sh -c 'rm -rf /tmp/cs_eval && n8n export:workflow --all --separate --output=/tmp/cs_eval >/dev/null 2>&1'
docker exec -i n8n-server node - <<'JS'
const fs = require('fs'), dir = '/tmp/cs_eval'; let failed = 0;
const ok = (id, p, m) => { console.log(`${id} ${p ? 'PASS' : 'FAIL'}  ${m}`); if (!p) failed++; };
const all = fs.readdirSync(dir).map(f => JSON.parse(fs.readFileSync(`${dir}/${f}`)));
const w = all.find(x => x.name === 'Prompt Eval');
const allowed = /\.(scheduleTrigger|manualTrigger|stickyNote|postgres|chainLlm|lmChatGoogleGemini|outputParserStructured|if|wait)$/;
const other = w ? w.nodes.filter(n => !allowed.test(n.type)).map(n => n.name) : [];
ok('E4', !!w && !other.length, w ? `${w.nodes.length} nodes, not allowed: ${other.join(', ') || 'none'}` : 'no workflow Prompt Eval');
const names = ['Automated Domain & IP Reputation Guard', 'Deep Recon', 'Blocklist Candidates'];
const miss = names.filter(n => !['execution_id', 'prompt_version', 'ai_model'].every(k => (all.find(x => x.name === n).nodes.find(x => x.name === 'Collect API calls').parameters.jsCode || '').includes(k)));
ok('L2', !miss.length, `workflows that do not log execution, prompt and model: ${miss.join(', ') || 'none'}`);
process.exit(failed);
JS
failed=$((failed+$?)); docker exec n8n-server rm -rf /tmp/cs_eval
n=$(psql_su -c "SELECT count(*) FILTER (WHERE provider <> 'gemini') || ' other, ' || count(*) || ' in all' FROM cyber_sentinel_ai.api_call_log WHERE caller = 'prompt_eval'" </dev/null)
ok E5 "$([[ "$n" == "0 other"* ]] && echo 1)" "calls of prompt tests: $n"

r=$(psql_su 2>&1 <<'SQL' | tail -1
BEGIN;
DO $$ BEGIN
PERFORM cyber_sentinel_ai.api_calls_record('[{"provider":"gemini","caller":"main","http_status":200,"execution_id":"t143","prompt_version":"t.1","ai_model":"m"},
 {"provider":"gemini","caller":"main","http_status":200,"execution_id":"t143","prompt_version":"t.2","ai_model":"m"}]');
PERFORM cyber_sentinel_ai.llm_usage_record('[{"execution_id":"t143","runs":[{"requests":1,"tokens_in":100,"tokens_out":10,"latency_ms":1000},
 {"requests":1,"tokens_in":200,"tokens_out":20,"latency_ms":2000},{"requests":1,"tokens_in":5,"tokens_out":5,"latency_ms":500}]}]');
PERFORM cyber_sentinel_dw.load_day((now() AT TIME ZONE 'Europe/Warsaw')::date); END $$;
SELECT string_agg(concat_ws('/', prompt_version, calls, requests, tokens_in, tokens_out, avg_latency_ms), ' ' ORDER BY prompt_version)
  FROM cyber_sentinel_dw.fact_llm_daily WHERE prompt_version LIKE 't.%';
ROLLBACK;
SQL
); ok L1 "$([ "$r" = "t.1/1/1/100/10/1000 t.2/1/2/205/25/2500" ] && echo 1)" "per version (calls/requests/in/out/ms): ${r:0:120}"

docker exec -i ai-config-ui python - <<'PY'
import json, time
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS)); s["csrf"] = "t142"
m.app.test_request_context().push()    # m.db() asks who is logged in
failed = 0
def ok(i, cond, msg):
    global failed
    print(f"{i} {'PASS' if cond else 'FAIL'}  {msg}"); failed += 0 if cond else 1
def state():
    with m.db(readonly=True) as conn:
        return (conn.execute("SELECT md5(string_agg(key || coalesce(value::text, text_value), ',' ORDER BY key)) AS h FROM ai_settings").fetchone()["h"],
                conn.execute("SELECT count(*) AS n FROM config_change_log").fetchone()["n"],
                conn.execute("SELECT count(*) AS n FROM api_call_log").fetchone()["n"])
with m.db(readonly=True) as conn:
    cur = {r["key"]: (r["text_value"] if r["text_value"] is not None else m.fmt_num(r["value"])) for r in conn.execute("SELECT key, value, text_value FROM ai_settings").fetchall()}
form = {"_csrf": "t142"}
for k, v in cur.items():
    form[f"v__{k}"] = form[f"o__{k}"] = v
new = str(int(float(cur["vt_low_max"])) + 1)
before, t = state(), time.time()
r = c.post("/settings/impact", data={**form, "v__vt_low_max": new})
took = time.time() - t
d = r.get_json(silent=True) or {}
lv = {x["score"]: x for x in d.get("levels", [])}
ok("I1", r.status_code == 200 and d.get("observables", 0) > 100 and sum(x["old"] for x in lv.values()) == sum(x["new"] for x in lv.values()) == d["observables"],
   f"HTTP {r.status_code}, {d.get('observables')} domains, {took:.1f} s, VirusTotal {d.get('vt')} {d.get('error', '')}")
ok("I2", bool(lv) and d["higher"] == 0 and d["lower"] == d["changed"] > 0 and lv[3]["new"] < lv[3]["old"] and lv[2]["new"] > lv[2]["old"],
   f"LOW up to {new}: {d.get('changed')} changed" + (f", score 3: {lv[3]['old']} -> {lv[3]['new']}, score 2: {lv[2]['old']} -> {lv[2]['new']}" if lv else ""))
ok("I3", state() == before, "settings, change log and call log are the same as before")
codes = {u: c.get(u) for u in ("/prompt-tests", "/api-usage", "/settings")}
html = {u: x.get_data(as_text=True) for u, x in codes.items()}
ok("U1", all(x.status_code == 200 for x in codes.values()) and 'name="repeats"' in html["/prompt-tests"] and 'id="llm"' in html["/api-usage"]
   and "data-impact-button" in html["/settings"], " ".join(f"{u} {x.status_code}" for u, x in codes.items()))
raise SystemExit(failed)
PY
failed=$((failed+$?))
exit $failed
REMOTE
rc=$?
echo "rc=$rc"; exit $rc
