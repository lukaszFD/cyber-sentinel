#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #75 (audit attribution)
# ============================================================
# Every verdict must point to the exact prompt text and record what the
# model wanted before the clamp; a prompt version that produced verdicts is
# locked against edits and deletes (main, recon and blocklist prompts).
#
#   ansible/tools/test_audit_attribution.sh dev [--e2e]
#
# Static checks (writes only inside BEGIN … ROLLBACK, except A7, which
# creates a draft prompt + a synthetic verdict and removes both at the end):
#   A0  verdict_audit.proposed_score / prompt_sha256, the same two columns in
#       cyber_sentinel_dw.fact_verdict, function prompt_use_count() exist
#   A1  the deployed "Load AI configuration" query returns prompt_sha256 =
#       sha256 of the active template text
#   A2  the deployed "Parse AI Agent output" code: model proposes 5, rule 2,
#       ai_max_deviation 1 -> final 3, audit.proposed_score 5, prompt_sha256
#       passed through; a failed agent -> proposed_score null
#   A3  the deployed "Insert AI audit" query (executed, rolled back) stores
#       proposed_score and prompt_sha256
#   A4  as ai_config_editor: a version used by a verdict cannot get a new
#       text or be deleted, its note can change — main (verdict_audit), recon
#       (deep_recon), blocklist (blocklist_classifications) and main used only
#       in the long-term facts (fact_verdict, verdict already reset)
#   A5  as ai_config_editor: an unused draft can still be edited and deleted
#   A6  load_day() copies proposed_score and prompt_sha256 into fact_verdict
#   A7  AI Config UI (Flask test client in the ai-config-ui container): a used
#       draft shows the lock, saving a new text and deleting are refused with
#       "Copy it to a new version", the text in the database is unchanged
# End-to-end (--e2e), as in test_ai_model_single_source.sh: gate 0, e-mail /
# Pi-hole / Deep Recon off, main workflow published only for the test; waits
# for the next AI verdict:
#   E1  ai_status ok, proposed_score 1..5, prompt_sha256 = active template hash
#   The test verdict is removed and the settings restored at the end.
#
# Baseline (before #75): A0 FAIL and the rest not run. After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
mode="${2:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev [--e2e]" >&2; exit 99 ;;
esac
[ -z "$mode" ] || [ "$mode" = "--e2e" ] || { echo "usage: $0 dev [--e2e]" >&2; exit 99; }

echo "== #75 audit attribution test on $env ($DEV_APP_INV) ${mode} — $(date '+%Y-%m-%d %H:%M:%S')"
repo=$(cd "$(dirname "$0")/../.." && pwd)
if [ "$mode" = "--e2e" ]; then
  scp -q -o BatchMode=yes "$repo/.db/reset_ai_verdicts.sql" "$host:/tmp/cs_reset_ai_verdicts.sql" || exit 99
fi

ssh -o BatchMode=yes "$host" MODE="$mode" bash -s <<'REMOTE'
set -uo pipefail
q() { docker exec -i postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1' 2>&1 <<<"$1"; }
failed=0
ok() { echo "$1 $([ "$2" = 1 ] && echo PASS || echo FAIL)  $3"; [ "$2" = 1 ] || failed=$((failed+1)); }
is() { [ "$1" = "$2" ] && echo 1 || echo 0; }

r=$(q "SELECT (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'cyber_sentinel_ai'
                AND table_name = 'verdict_audit' AND column_name IN ('proposed_score', 'prompt_sha256'))
       || '/' || (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'cyber_sentinel_dw'
                AND table_name = 'fact_verdict' AND column_name IN ('proposed_score', 'prompt_sha256'))
       || '/' || (SELECT count(*) FROM pg_proc WHERE proname = 'prompt_use_count')")
ok A0 "$(is "$r" 2/2/1)" "columns verdict_audit/fact_verdict, prompt_use_count() = $r (want 2/2/1)"
if [ "$r" != 2/2/1 ]; then
  echo "A1–A7 not run: schema missing"; failed=$((failed+7))
  echo "FAIL: $failed failed check(s)"; exit $failed
fi

ACTIVE_SHA=$(q "SELECT encode(sha256(convert_to(system_prompt, 'UTF8')), 'hex') FROM cyber_sentinel_ai.prompt_templates WHERE is_active")
docker exec n8n-server sh -c 'rm -rf /tmp/cs_t75 && n8n export:workflow --id=ILhKRbyvF5NaIRYL --output=/tmp/cs_t75.json >/dev/null 2>&1'
WF=$(docker exec n8n-server cat /tmp/cs_t75.json); docker exec n8n-server rm -f /tmp/cs_t75.json
node_param() {  # $1 node, $2 param
  docker exec -e WF="$WF" -e NODE="$1" -e PARAM="$2" n8n-server node -e '
    let w = JSON.parse(process.env.WF); if (Array.isArray(w)) w = w[0];
    const n = w.nodes.find(x => x.name === process.env.NODE);
    process.stdout.write(n ? String(n.parameters[process.env.PARAM]) : "");'
}

LOAD_Q=$(node_param "Load AI configuration" query)
r=$(q "SELECT prompt_sha256 FROM ( ${LOAD_Q%;} ) t")
ok A1 "$( [ -n "$ACTIVE_SHA" ] && [ "$r" = "$ACTIVE_SHA" ] && echo 1 || echo 0)" "Load query prompt_sha256 = ${r:0:16}… (active template ${ACTIVE_SHA:0:16}…)"

LEVELS=$(q "SELECT jsonb_object_agg(score, jsonb_build_object('description', description)) FROM cyber_sentinel.dic_threat_levels")
r=$(docker exec -i -e WF="$WF" -e LEVELS="$LEVELS" n8n-server node - <<'JS'
let w = JSON.parse(process.env.WF); if (Array.isArray(w)) w = w[0];
const code = w.nodes.find(x => x.name === 'Parse AI Agent output').parameters.jsCode;
const config = { settings: { ai_max_deviation: 1, ai_model: 'gemini-test-75' }, threat_levels: JSON.parse(process.env.LEVELS),
                 prompt_version: 'v-test', prompt_sha256: 'a'.repeat(64) };
const record = { rule: { rule_score: 2, trace: ['rule 2'] },
  vt: { malicious: 12, engines_total: 90, flagged_by: [], as_owner: 'x', country: 'PL' },
  threatfox: { status: 'no_data' }, urlhaus: { status: 'no_data' }, urlscan: { status: 'skipped' }, shodan: { status: 'skipped' } };
const run = (agent) => {
  const $ = (n) => ({ first: () => ({ json: config }), item: { json: n === 'Build AI prompt' ? { record } : config } });
  return new Function('$', '$json', code)($, agent).json.record.audit;
};
const out = { verdict_label: 'Suspicious', summary_en: 's', primary_evidence: 'p', supporting_context: '', analysis_pl: 'a',
              proposed_score: 5, deviation_reason: 'r', historical_match_ids: [] };
const a = run({ output: out }), b = run({ error: { message: 'boom' } });
console.log(`${a.final_score},${a.proposed_score},${a.prompt_sha256 === 'a'.repeat(64)},${b.proposed_score}`);
JS
)
ok A2 "$(is "$r" "3,5,true,null")" "final, proposed, sha passed, proposed on failure = $r (want 3,5,true,null)"

INS_Q=$(node_param "Insert AI audit" query)
REC="{\"observable\":{\"fqdn\":\"a3.test.invalid\",\"observable_ip\":\"192.0.2.3\"},\"audit\":{\"vt_malicious\":1,\"rule_score\":2,\"final_score\":3,\"ai_status\":\"ok\",\"historical_match_ids\":[],\"ai_model\":\"m\",\"prompt_version\":\"1.0\",\"proposed_score\":5,\"prompt_sha256\":\"$(printf 'b%.0s' $(seq 64))\"}}"
r=$(q "BEGIN;
CREATE TEMP TABLE a3 (id INT);
WITH x AS (INSERT INTO cyber_sentinel.ai_analysis_results (threat_score, threat_label) VALUES (3, 'test') RETURNING id)
INSERT INTO a3 SELECT id FROM x;
$(sed "s/\\\$1::jsonb/(SELECT ('$REC'::jsonb || jsonb_build_object('analysis_result_id', (SELECT id FROM a3))))/" <<<"${INS_Q%;}");
SELECT 'A3=' || proposed_score || ',' || left(prompt_sha256, 3) FROM cyber_sentinel_ai.verdict_audit WHERE fqdn = 'a3.test.invalid';
ROLLBACK;" | grep '^A3=\|ERROR' | head -1)
ok A3 "$(is "$r" "A3=5,bbb")" "Insert AI audit stored proposed_score,sha = ${r#A3=} (want 5,bbb)"

# A4/A5: lock checks as the UI role, all rolled back.
lock_try() {  # $1 setup SQL (as postgres), $2 statement as ai_config_editor -> prints OK or the error
  q "BEGIN; $1
     SET LOCAL ROLE ai_config_editor;
     DO \$\$ BEGIN $2; RAISE NOTICE 'LOCKTEST OK'; EXCEPTION WHEN OTHERS THEN RAISE NOTICE 'LOCKTEST %', SQLERRM; END \$\$;
     ROLLBACK;" | grep -o 'LOCKTEST.*' | head -1 | sed 's/^LOCKTEST //'
}
MAIN_SETUP="INSERT INTO cyber_sentinel_ai.prompt_templates (version, system_prompt, notes) VALUES ('zz75', 'x', 'n');
  WITH ar AS (INSERT INTO cyber_sentinel.ai_analysis_results (threat_score) VALUES (1) RETURNING id)
  INSERT INTO cyber_sentinel_ai.verdict_audit (analysis_result_id, fqdn, observable_ip, rule_score, final_score, ai_status, prompt_version)
  SELECT id, 'a4.test.invalid', '192.0.2.4', 1, 1, 'ok', 'zz75' FROM ar;"
RECON_SETUP="INSERT INTO cyber_sentinel_ai.recon_prompt_templates (version, system_prompt) VALUES ('zz75', 'x');
  INSERT INTO cyber_sentinel_ai.deep_recon (fqdn, status, prompt_version) VALUES ('a4.test.invalid', 'done', 'zz75');"
BL_SETUP="INSERT INTO cyber_sentinel_ai.blocklist_prompt_templates (version, system_prompt) VALUES ('zz75', 'x');
  INSERT INTO cyber_sentinel_ai.blocklist_classifications (fqdn, category, confidence, breakage_risk, prompt_version)
  VALUES ('a4.test.invalid', 'unknown', 'low', 'low', 'zz75');"
DW_SETUP="INSERT INTO cyber_sentinel_ai.prompt_templates (version, system_prompt) VALUES ('zz75', 'x');
  INSERT INTO cyber_sentinel_dw.fact_verdict (analysis_result_id, day, analyzed_at, fqdn, rule_score, final_score, ai_status, prompt_version)
  VALUES (-75, CURRENT_DATE, now(), 'a4.test.invalid', 1, 1, 'ok', 'zz75');"
a=$(lock_try "$MAIN_SETUP" "UPDATE cyber_sentinel_ai.prompt_templates SET system_prompt = 'y' WHERE version = 'zz75'")
b=$(lock_try "$MAIN_SETUP" "UPDATE cyber_sentinel_ai.prompt_templates SET notes = 'changed' WHERE version = 'zz75'")
c=$(lock_try "$MAIN_SETUP" "DELETE FROM cyber_sentinel_ai.prompt_templates WHERE version = 'zz75'")
d=$(lock_try "$RECON_SETUP" "DELETE FROM cyber_sentinel_ai.recon_prompt_templates WHERE version = 'zz75'")
e=$(lock_try "$BL_SETUP" "DELETE FROM cyber_sentinel_ai.blocklist_prompt_templates WHERE version = 'zz75'")
f=$(lock_try "$DW_SETUP" "UPDATE cyber_sentinel_ai.prompt_templates SET system_prompt = 'y' WHERE version = 'zz75'")
pass=1
for x in "$a" "$c" "$d" "$e" "$f"; do [[ "$x" == *"was used by 1 verdict"* ]] || pass=0; done
[ "$b" = OK ] || pass=0
ok A4 "$pass" "main text: ${a:0:60}… | main note: $b | main delete: ${c:0:40}… | recon delete: ${d:0:40}… | blocklist delete: ${e:0:40}… | DW-only text: ${f:0:40}…"

UNUSED="INSERT INTO cyber_sentinel_ai.prompt_templates (version, system_prompt) VALUES ('zz75', 'x');"
a=$(lock_try "$UNUSED" "UPDATE cyber_sentinel_ai.prompt_templates SET system_prompt = 'y' WHERE version = 'zz75'")
c=$(lock_try "$UNUSED" "DELETE FROM cyber_sentinel_ai.prompt_templates WHERE version = 'zz75'")
ok A5 "$( [ "$a" = OK ] && [ "$c" = OK ] && echo 1 || echo 0)" "unused draft: edit $a, delete $c"

r=$(q "BEGIN;
WITH ar AS (INSERT INTO cyber_sentinel.ai_analysis_results (threat_score) VALUES (3) RETURNING id)
INSERT INTO cyber_sentinel_ai.verdict_audit (analysis_result_id, fqdn, observable_ip, rule_score, final_score, ai_status,
       prompt_version, proposed_score, prompt_sha256)
SELECT id, 'a6.test.invalid', '192.0.2.6', 2, 3, 'ok', '1.0', 5, repeat('c', 64) FROM ar;
SELECT 1 FROM cyber_sentinel_dw.load_day((now() AT TIME ZONE 'Europe/Warsaw')::date);
SELECT 'A6=' || proposed_score || ',' || left(prompt_sha256, 3) FROM cyber_sentinel_dw.fact_verdict WHERE fqdn = 'a6.test.invalid';
ROLLBACK;" | grep '^A6=\|ERROR' | head -1)
ok A6 "$(is "$r" "A6=5,ccc")" "fact_verdict proposed_score,sha after load_day = ${r#A6=} (want 5,ccc)"

# A7: real UI request handling. Committed test data, removed in the trap.
cleanup_a7() {
  q "DELETE FROM cyber_sentinel.ai_analysis_results WHERE id IN
       (SELECT analysis_result_id FROM cyber_sentinel_ai.verdict_audit WHERE fqdn = 'a7.test.invalid');
     DELETE FROM cyber_sentinel_ai.prompt_templates WHERE version = 'zz75ui';" >/dev/null
}
trap cleanup_a7 EXIT
q "INSERT INTO cyber_sentinel_ai.prompt_templates (version, system_prompt, notes) VALUES ('zz75ui', 'original text', 'a7');
   WITH ar AS (INSERT INTO cyber_sentinel.ai_analysis_results (threat_score) VALUES (1) RETURNING id)
   INSERT INTO cyber_sentinel_ai.verdict_audit (analysis_result_id, fqdn, observable_ip, rule_score, final_score, ai_status, prompt_version)
   SELECT id, 'a7.test.invalid', '192.0.2.7', 1, 1, 'ok', 'zz75ui' FROM ar;" >/dev/null
r=$(docker exec -i ai-config-ui python - <<'PY' 2>&1 | tail -1
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS)); s["csrf"] = "t75"
g = c.get("/prompts/zz75ui").get_data(as_text=True)
p = c.post("/prompts/zz75ui", data={"_csrf": "t75", "action": "save", "system_prompt": "new text", "notes": "a7"}).get_data(as_text=True)
d = c.post("/prompts/zz75ui/delete", data={"_csrf": "t75"}, follow_redirects=True).get_data(as_text=True)
lst = c.get("/prompts").get_data(as_text=True)
print("A7=%s,%s,%s,%s" % ("verdict(s) were made with this text" in g and "readonly" in g,
                          "Copy it to a new version" in p, "Copy it to a new version" in d, "used · 1" in lst))
PY
)
txt=$(q "SELECT system_prompt FROM cyber_sentinel_ai.prompt_templates WHERE version = 'zz75ui'")
ok A7 "$( [ "$r" = "A7=True,True,True,True" ] && [ "$txt" = "original text" ] && echo 1 || echo 0)" \
   "UI lock shown, save refused, delete refused, list tag = ${r#A7=}; text in DB: '$txt'"
cleanup_a7; trap - EXIT

if [ "$MODE" = "--e2e" ]; then
  echo "-- e2e"
  KEYS="'email_min_score','pihole_block_enabled','recon_enabled','vt_gate_min_malicious'"
  orig=$(q "SELECT jsonb_object_agg(key, value::text) FROM cyber_sentinel_ai.ai_settings WHERE key IN ($KEYS)")
  echo "   saved: $orig"
  published=0; created=""
  n8n_restart() { docker restart n8n-server >/dev/null; for _ in $(seq 1 30); do
      docker exec n8n-server wget -qO- http://localhost:5678/healthz >/dev/null 2>&1 && return 0; sleep 5; done; }
  requeue() { sed "s/unnest(ARRAY\[[0-9, ]*\])/unnest(ARRAY[$1])/" /tmp/cs_reset_ai_verdicts.sql \
      | docker exec -i postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1' 2>&1 | tail -2 | head -1; }
  restore() {
    if [ "$published" = 1 ]; then docker exec n8n-server n8n unpublish:workflow --id=ILhKRbyvF5NaIRYL >/dev/null 2>&1; n8n_restart
      echo "   main workflow unpublished again"; fi
    for id in $created; do d=$(q "SELECT max(dq.id) FROM cyber_sentinel.dns_queries dq JOIN cyber_sentinel_ai.verdict_audit va
          ON dq.domain = va.fqdn AND dq.response_ip = va.observable_ip WHERE va.analysis_result_id = $id")
      [ -n "$d" ] && echo "   cleanup verdict $id: $(requeue "$d")"; done
    q "UPDATE cyber_sentinel_ai.ai_settings s SET value = (o->>s.key)::numeric FROM (SELECT '$orig'::jsonb AS o) x WHERE s.key IN ($KEYS)" >/dev/null
    echo "   restored: $(q "SELECT string_agg(key || '=' || value, ', ' ORDER BY key) FROM cyber_sentinel_ai.ai_settings WHERE key IN ($KEYS)")"
  }
  trap restore EXIT
  q "UPDATE cyber_sentinel_ai.ai_settings SET value = 99 WHERE key = 'email_min_score';
     UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key IN ('pihole_block_enabled', 'recon_enabled', 'vt_gate_min_malicious');" >/dev/null
  if [ "$(q "SELECT count(*) FROM cyber_sentinel_ai.v_pending_observables")" = 0 ]; then
    d=$(q "SELECT max(dq.id) FROM cyber_sentinel.dns_queries dq JOIN cyber_sentinel_ai.verdict_audit va
           ON dq.domain = va.fqdn AND dq.response_ip = va.observable_ip
           WHERE va.analyzed_at = (SELECT max(analyzed_at) FROM cyber_sentinel_ai.verdict_audit)")
    [ -n "$d" ] && echo "   queue empty — requeue newest verdict: $(requeue "$d")"
  fi
  docker exec n8n-server n8n publish:workflow --id=ILhKRbyvF5NaIRYL >/dev/null 2>&1; published=1; n8n_restart
  echo "   main workflow published for the test, waiting for a new AI verdict…"
  t0=$(q "SELECT LOCALTIMESTAMP"); row=""
  for _ in $(seq 1 120); do
    row=$(q "SELECT analysis_result_id || '|' || fqdn || '|' || ai_status || '|' || COALESCE(proposed_score::text, 'null')
               || '|' || COALESCE(prompt_sha256, 'null') FROM cyber_sentinel_ai.verdict_audit
             WHERE analyzed_at > '$t0' AND ai_status IN ('ok', 'failed') ORDER BY analyzed_at LIMIT 1")
    [ -n "$row" ] && break; sleep 10
  done
  IFS='|' read -r id fqdn status prop sha <<<"$row"
  [ -n "${id:-}" ] && created="$id"
  ok E1 "$( [ "${status:-}" = ok ] && [[ "${prop:-}" =~ ^[1-5]$ ]] && [ "${sha:-}" = "$ACTIVE_SHA" ] && echo 1 || echo 0)" \
     "verdict ${id:-none} ${fqdn:-}: ai_status=${status:-timeout}, proposed_score=${prop:-}, prompt_sha256 matches active: $( [ "${sha:-}" = "$ACTIVE_SHA" ] && echo yes || echo no)"
fi

echo "$([ $failed = 0 ] && echo PASS || echo FAIL): $failed failed check(s)"
exit $failed
REMOTE
