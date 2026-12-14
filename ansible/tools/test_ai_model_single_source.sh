#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #144 (one source for the AI model)
# ============================================================
# The Gemini chat model must come from ONE place, ai_settings.ai_model
# (text_value), in all three AI workflows (Automated Domain & IP Reputation
# Guard, Deep Recon, Blocklist Candidates): the "Google Gemini Chat Model"
# node calls 'models/' + ai_model and the audit (verdict_audit /
# deep_recon / blocklist_classifications.ai_model) records the same name.
# Before #144 the name was a constant AI_MODEL in each workflow's Code node,
# kept in sync by hand with the model node.
#
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_ai_model_single_source.sh dev            # static checks
#   ansible/tools/test_ai_model_single_source.sh dev --e2e      # + live verdicts
#   ansible/tools/test_ai_model_single_source.sh uat [--e2e]
#
# Static checks (M*) read the DEPLOYED workflows (n8n export) and the
# host's database; nothing runs in n8n and nothing is written (the
# constraint/grant checks run in BEGIN … ROLLBACK).
#   M0  the three deployed workflows and their nodes found (test valid)
#   M1  ai_settings has the text setting ai_model, a valid Gemini model id
#   M2  each workflow's deployed "Load … configuration" query returns
#       settings.ai_model equal to the database value
#   M3  each "Google Gemini Chat Model" node has no hard-coded model and
#       resolves to 'models/' + settings.ai_model (probe value)
#   M4  each audit Code node has no hard-coded AI_MODEL and takes it from
#       settings.ai_model (probe value)
#   M5  the AI config UI role (ai_config_editor) may UPDATE text_value
#   M6  the database refuses an invalid model id ('models/x') for ai_model
#
# End-to-end (--e2e): sets vt_gate_min_malicious = 0 so the next observable
#   of the queue goes to the AI (if the queue is empty, the verdict from
#   E1 is re-queued with the steps of .db/reset_ai_verdicts.sql), and waits
#   for the next new AI verdict, twice:
#   E1  ai_model = a non-existent probe model -> the new verdict_audit row
#       has ai_model = the probe and ai_status = 'failed' (Gemini was really
#       called with the setting, not with a hard-coded name)
#   E2  ai_model = $CS_ALT_MODEL (default gemini-flash-lite-latest) -> new
#       row has ai_model = that model and ai_status = 'ok'
#   For the test e-mail alerts, Pi-hole auto-block and Deep Recon are
#   switched off; ai_model and the switches are restored at the end (trap).
#   An inactive main workflow is published for the test and unpublished
#   again at the end (n8n restarts twice).
#   The verdicts made by the test are deleted at the end (their pairs go
#   back to the queue, as before the test); no older data is touched.
#
# Baseline (before the fix): M1–M4 FAIL (no setting, hard-coded model),
# M5/M6 FAIL (no column). After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
mode="${2:-}"
case "$env" in
  dev) host=dev ;;
  uat) host=uat ;;
  *) echo "usage: $0 dev|uat [--e2e]" >&2; exit 99 ;;
esac
[ -z "$mode" ] || [ "$mode" = "--e2e" ] || { echo "usage: $0 dev|uat [--e2e]" >&2; exit 99; }

echo "== #144 ai_model test on $env ($host) ${mode} — $(date '+%Y-%m-%d %H:%M:%S')"

if [ "$mode" = "--e2e" ]; then
  repo=$(cd "$(dirname "$0")/../.." && pwd)
  scp -q -o BatchMode=yes "$repo/.db/reset_ai_verdicts.sql" "$host:/tmp/cs_reset_ai_verdicts.sql" || exit 99
fi

ssh -o BatchMode=yes "$host" MODE="$mode" ALT="${CS_ALT_MODEL:-gemini-flash-lite-latest}" bash -s <<'REMOTE'
set -uo pipefail
q() { docker exec -i postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1' 2>&1 <<<"$1"; }
failed=0
ok() { echo "$1 $([ "$2" = 1 ] && echo PASS || echo FAIL)  $3"; [ "$2" = 1 ] || failed=$((failed+1)); }

docker exec n8n-server sh -c 'rm -rf /tmp/cs_t144 && n8n export:workflow --all --separate --output=/tmp/cs_t144 >/dev/null 2>&1'

db_model=$(q "SELECT text_value FROM cyber_sentinel_ai.ai_settings WHERE key = 'ai_model'")

# ---- workflow facts from the deployed JSON (node inside the n8n container)
facts=$(docker exec -i n8n-server node - <<'JS'
const fs = require('fs');
const dir = '/tmp/cs_t144';
const spec = {
  'Automated Domain & IP Reputation Guard': ['Load AI configuration', 'Parse AI Agent output'],
  'Deep Recon': ['Load recon configuration', 'Parse recon analyst output'],
  'Blocklist Candidates': ['Load blocklist configuration', 'Validate classifications'],
};
const all = fs.readdirSync(dir).map(f => JSON.parse(fs.readFileSync(`${dir}/${f}`, 'utf8')));
const PROBE = 'gemini-probe-144';
const out = [];
for (const [name, [load, parse]] of Object.entries(spec)) {
  const wf = all.find(w => w.name === name);
  const N = {}; (wf ? wf.nodes : []).forEach(n => { N[n.name] = n; });
  const chat = N['Google Gemini Chat Model'];
  const r = { name, found: !!(wf && N[load] && N[parse] && chat), active: !!(wf && wf.active), load, query: '', m3: '', m4: '' };
  if (r.found) {
    r.query = N[load].parameters.query;
    const settings = { ai_model: PROBE };
    const $ = (n) => { if (n !== load) throw new Error(`no data for node "${n}"`);
      return { first: () => ({ json: { settings } }), item: { json: { settings } } }; };
    const mn = String(chat.parameters.modelName || '');
    try {
      const got = mn.startsWith('=')
        ? new Function('$', `return (${mn.replace(/^=\{\{/, '').replace(/\}\}\s*$/, '')});`)($)
        : mn;
      r.m3 = `${got === 'models/' + PROBE ? 1 : 0}|modelName ${mn.slice(0, 90)} -> ${got}`;
    } catch (e) { r.m3 = `0|modelName ${mn.slice(0, 90)} -> error ${e.message}`; }
    const code = N[parse].parameters.jsCode;
    const line = (code.split('\n').find(l => /^\s*const AI_MODEL\s*=/.test(l)) || '').trim();
    let got;
    try { got = line ? new Function('$', `${line}\nreturn AI_MODEL;`)($) : '(no AI_MODEL line)'; }
    catch (e) { got = `error ${e.message}`; }
    const literal = /AI_MODEL\s*=\s*['"`]/.test(code) || /['"]gemini-[0-9]/.test(code);
    r.m4 = `${!literal && got === PROBE ? 1 : 0}|${line.slice(0, 100)} -> ${got}`;
  }
  out.push(r);
}
console.log(JSON.stringify(out));
JS
)
docker exec n8n-server rm -rf /tmp/cs_t144

n_found=$(jq '[.[] | select(.found)] | length' <<<"$facts" 2>/dev/null || echo 0)
if [ "$n_found" != 3 ]; then
  echo "M0 FAIL  deployed workflows/nodes missing: $(jq -c '[.[] | select(.found | not) | .name]' <<<"$facts" 2>/dev/null || echo "$facts")"
  exit 99
fi
echo "M0 PASS  3 deployed workflows found (active: $(jq -r '[.[] | "\(.name)=\(.active)"] | join(", ")' <<<"$facts"))"

if [[ "$db_model" =~ ^gemini-[a-z0-9][a-z0-9.-]{0,58}$ ]]; then ok M1 1 "ai_settings.ai_model = $db_model"
else ok M1 0 "ai_settings.ai_model: ${db_model:-missing}"; fi

for i in 0 1 2; do
  name=$(jq -r ".[$i].name" <<<"$facts")
  query=$(jq -r ".[$i].query" <<<"$facts")
  got=$(q "SELECT settings ->> 'ai_model' FROM ( ${query%;} ) AS t" | head -1)
  ok "M2" "$([ -n "$db_model" ] && [ "$got" = "$db_model" ] && echo 1 || echo 0)" "$name: Load query -> settings.ai_model = ${got:-null} (db ${db_model:-missing})"
done
for i in 0 1 2; do
  name=$(jq -r ".[$i].name" <<<"$facts"); m=$(jq -r ".[$i].m3" <<<"$facts")
  ok M3 "${m%%|*}" "$name: ${m#*|}"
done
for i in 0 1 2; do
  name=$(jq -r ".[$i].name" <<<"$facts"); m=$(jq -r ".[$i].m4" <<<"$facts")
  ok M4 "${m%%|*}" "$name: ${m#*|}"
done

r=$(q "BEGIN; SET LOCAL ROLE ai_config_editor;
UPDATE cyber_sentinel_ai.ai_settings SET text_value = 'gemini-probe-144' WHERE key = 'ai_model';
SELECT text_value FROM cyber_sentinel_ai.ai_settings WHERE key = 'ai_model'; ROLLBACK;" | grep -v '^\(BEGIN\|SET\|UPDATE\|ROLLBACK\)' | tail -1)
ok M5 "$([ "$r" = gemini-probe-144 ] && echo 1 || echo 0)" "ai_config_editor UPDATE text_value -> ${r}"

r=$(q "BEGIN; UPDATE cyber_sentinel_ai.ai_settings SET text_value = 'models/x' WHERE key = 'ai_model'; ROLLBACK;" | grep -m1 'ERROR\|UPDATE')
ok M6 "$(grep -q 'ai_settings_ai_model_format' <<<"$r" && echo 1 || echo 0)" "ai_model = 'models/x' -> ${r:0:140}"

if [ "$MODE" = "--e2e" ]; then
  echo "-- e2e (alt model $ALT)"
  KEYS="'ai_model','email_min_score','pihole_block_enabled','recon_enabled','vt_gate_min_malicious'"
  orig=$(q "SELECT jsonb_object_agg(key, COALESCE(text_value, value::text)) FROM cyber_sentinel_ai.ai_settings WHERE key IN ($KEYS)")
  echo "   saved: $orig"
  published=0; created=""
  n8n_restart() {
    docker restart n8n-server >/dev/null
    for _ in $(seq 1 30); do
      docker exec n8n-server wget -qO- http://localhost:5678/healthz >/dev/null 2>&1 && return 0; sleep 5
    done
    echo "   WARN n8n not healthy after restart"
  }
  requeue() {  # $1 = dns_queries.id — deletes the verdict(s) of that domain + IP pair (reset_ai_verdicts.sql)
    sed "s/unnest(ARRAY\[[0-9, ]*\])/unnest(ARRAY[$1])/" /tmp/cs_reset_ai_verdicts.sql \
      | docker exec -i postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1' 2>&1 | tail -2 | head -1
  }
  dq_of() {  # newest dns_queries.id of the pair behind verdict_audit.analysis_result_id $1
    q "SELECT max(d.id) FROM cyber_sentinel.dns_queries d JOIN cyber_sentinel_ai.verdict_audit va
         ON d.domain = va.fqdn AND d.response_ip = va.observable_ip WHERE va.analysis_result_id = $1"
  }
  restore() {
    if [ "$published" = 1 ]; then
      docker exec n8n-server n8n unpublish:workflow --id=ILhKRbyvF5NaIRYL >/dev/null 2>&1
      n8n_restart; echo "   main workflow unpublished again (it was inactive before the test)"
    fi
    # Test verdicts are removed: their pairs go back to the queue as before the test.
    for id in $created; do d=$(dq_of "$id"); [ -n "$d" ] && echo "   cleanup verdict $id (dns_queries.id $d): $(requeue "$d")"; done
    q "UPDATE cyber_sentinel_ai.ai_settings s SET
         text_value = CASE WHEN s.text_value IS NOT NULL THEN o->>s.key END,
         value      = CASE WHEN s.text_value IS NULL THEN (o->>s.key)::numeric END
       FROM (SELECT '$orig'::jsonb AS o) x
       WHERE s.key IN ($KEYS)" >/dev/null
    echo "   restored: $(q "SELECT string_agg(key || '=' || COALESCE(text_value, value::text), ', ' ORDER BY key) FROM cyber_sentinel_ai.ai_settings WHERE key IN ($KEYS)")"
  }
  trap restore EXIT
  # No e-mail, no Pi-hole block, no Deep Recon; gate 0 = every observable in the queue goes to the AI.
  q "UPDATE cyber_sentinel_ai.ai_settings SET value = 99 WHERE key = 'email_min_score';
     UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key IN ('pihole_block_enabled', 'recon_enabled', 'vt_gate_min_malicious');" >/dev/null

  main_active=$(jq -r '.[0].active' <<<"$facts")
  if [ "$main_active" != true ]; then
    # Published only for the test (switches above are already off); restore() unpublishes it.
    docker exec n8n-server n8n publish:workflow --id=ILhKRbyvF5NaIRYL >/dev/null 2>&1
    published=1; n8n_restart
    echo "   main workflow published for the test"
  fi

  wait_verdict() {  # $1 = start time; prints "id|fqdn|ai_model|ai_status|ai_error" of the first new AI row
    for _ in $(seq 1 120); do
      row=$(q "SELECT analysis_result_id || '|' || fqdn || '|' || COALESCE(ai_model, '') || '|' || ai_status || '|' || left(COALESCE(ai_error, ''), 160)
               FROM cyber_sentinel_ai.verdict_audit
               WHERE analyzed_at > '$1' AND ai_status IN ('ok', 'failed')
               ORDER BY analyzed_at LIMIT 1")
      [ -n "$row" ] && { echo "$row"; return; }
      sleep 10
    done
    echo "||timeout||no new AI verdict within 20 min"
  }

  for step in E1 E2; do
    model=$([ $step = E1 ] && echo gemini-cs-probe-nonexistent-144 || echo "$ALT")
    q "UPDATE cyber_sentinel_ai.ai_settings SET text_value = '$model' WHERE key = 'ai_model'" >/dev/null
    t0=$(q "SELECT LOCALTIMESTAMP")
    pending=$(q "SELECT count(*) FROM cyber_sentinel_ai.v_pending_observables")
    if [ "${pending:-0}" = 0 ] && [ -n "$created" ]; then
      last=${created##* }; echo "   $step queue empty — requeue verdict $last: $(requeue "$(dq_of "$last")")"
    fi
    echo "   $step ai_model=$model, queue=$pending, waiting for a new AI verdict…"
    IFS='|' read -r id fqdn got status err <<<"$(wait_verdict "$t0")"
    [ -n "$id" ] && created="$created $id"
    if [ $step = E1 ]; then
      ok E1 "$([ "$got" = "$model" ] && [ "$status" = failed ] && echo 1 || echo 0)" \
         "ai_model=$model -> verdict $id $fqdn: ai_model=$got, ai_status=$status, error: ${err:0:120}"
    else
      ok E2 "$([ "$got" = "$model" ] && [ "$status" = ok ] && echo 1 || echo 0)" \
         "ai_model=$model -> verdict $id $fqdn: ai_model=$got, ai_status=$status ${err:+(error: ${err:0:120})}"
    fi
  done
fi

echo "$([ $failed = 0 ] && echo PASS || echo FAIL): $failed failed check(s)"
exit $failed
REMOTE
