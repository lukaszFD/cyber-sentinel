#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #117 (ai_enabled switch)
# ============================================================
# ai_enabled = 0 must stop the main workflow from calling Gemini while
# verdicts keep coming from the rule engine (and alerts still go out for
# high rule scores). ai_enabled = 1 (default) keeps today's behaviour.
#
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_ai_enabled_switch.sh dev
#   ansible/tools/test_ai_enabled_switch.sh uat
#
# How: exports the DEPLOYED main workflow (Automated Domain & IP Reputation
# Guard) from n8n-server and evaluates, inside the n8n container, with the
# host's real ai_settings and threat levels:
#   - the condition of "AI analysis required?",
#   - the code of "Build clean scan verdict",
#   - the condition of "Send alert?",
# for synthetic records; and checks the node graph. Nothing runs in n8n, no
# e-mail is sent, nothing is written.
#
# Checks (exit code = number of failed checks)
#   A0  deployed workflow and its nodes found (test valid)
#   A1  setting ai_enabled exists and is 1 (default on)
#   A2  gate passed, ai_enabled = 1      -> AI branch
#   A3  gate passed, ai_enabled = 0      -> rule-only branch (no AI)
#   A4  gate not passed                  -> rule-only branch
#   A5  rule-only verdict with AI off: final = rule score, ai_status skipped,
#       the reason says the AI was switched off (not "below the gate")
#   A6  AI off, gate passed, rule score 4 >= email_min_score -> alert sent
#   A7  below the gate, rule score 1     -> no alert
#   A8  graph: the AI Agent and the Gemini key are reachable only through
#       the TRUE branch of "AI analysis required?"
#
# Baseline (before the fix): A1 FAIL (missing), A3 FAIL (AI still called),
# A5 FAIL (says "below VirusTotal gate"), A6 FAIL (no alert). After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) host=dev ;;
  uat) host=uat ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

echo "== #117 ai_enabled test on $env ($host) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
q() { docker exec postgres_db sh -c "psql -U \"\$POSTGRES_USER\" -d cyber_intelligence -XAtqc \"$1\"" 2>/dev/null; }
settings=$(q "SELECT jsonb_object_agg(key, value) FROM cyber_sentinel_ai.ai_settings")
levels=$(q "SELECT jsonb_object_agg(score, jsonb_build_object('description', description)) FROM cyber_sentinel.dic_threat_levels")
docker exec n8n-server sh -c 'rm -rf /tmp/cs_t117 && n8n export:workflow --all --separate --output=/tmp/cs_t117 >/dev/null 2>&1'

docker exec -i -e SETTINGS="$settings" -e LEVELS="$levels" n8n-server node - <<'JS'
const fs = require('fs');
const dir = '/tmp/cs_t117';
let failed = 0;
const ok = (id, pass, msg) => { console.log(`${id} ${pass ? 'PASS' : 'FAIL'}  ${msg}`); if (!pass) failed++; };

const wf = fs.readdirSync(dir).map(f => JSON.parse(fs.readFileSync(`${dir}/${f}`, 'utf8')))
  .find(w => w.name === 'Automated Domain & IP Reputation Guard');
const N = {}; (wf ? wf.nodes : []).forEach(n => { N[n.name] = n; });
const need = ['AI analysis required?', 'Build clean scan verdict', 'Send alert?', 'AI Agent'];
if (!wf || need.some(n => !N[n])) { console.log(`A0 FAIL  workflow or nodes missing: ${need.filter(n => !N[n])}`); process.exit(99); }
console.log(`A0 PASS  deployed main workflow (versionId ${wf.versionId || '?'})`);

const base = JSON.parse(process.env.SETTINGS || '{}');
let levels = JSON.parse(process.env.LEVELS || '{}');
const v = base.ai_enabled;
ok('A1', v !== undefined && Number(v) === 1, `ai_enabled = ${v === undefined ? 'missing' : v}`);

const mkRecord = (passed, score) => ({
  gate: { passed, min_malicious: 3 },
  rule: { rule_score: score, trace: [`rule score ${score}`] },
  vt: { status: 'ok', malicious: passed ? 5 : 0, engines_total: 90 },
  threatfox: { status: 'no_data' }, urlhaus: { status: 'no_data' },
  urlscan: { status: 'skipped' }, shodan: { status: 'skipped' },
});
const ctx = (settings, json) => {
  const config = { settings, threat_levels: levels };
  const $ = (name) => {
    if (name === 'Load AI configuration') return { first: () => ({ json: config }), item: { json: config } };
    throw new Error(`test has no data for node "${name}"`);
  };
  return { $, $json: json };
};
const cond = (node, settings, json) => {
  const e = N[node].parameters.conditions.conditions[0].leftValue.replace(/^=\{\{/, '').replace(/\}\}\s*$/, '');
  const c = ctx(settings, json);
  return new Function('$json', '$', `return (${e});`)(c.$json, c.$) === true;
};
const code = (node, settings, json) => {
  const c = ctx(settings, json);
  return new Function('$json', '$', N[node].parameters.jsCode)(c.$json, c.$);
};
const on = { ...base, ai_enabled: 1 }, off = { ...base, ai_enabled: 0 };
const t = (id, fn, want, label) => {
  let got; try { got = fn(); } catch (e) { got = `error: ${e.message}`; }
  ok(id, got === want, `${label}: ${got} (want ${want})`);
};
t('A2', () => cond('AI analysis required?', on, { record: mkRecord(true, 3) }), true, 'gate passed, ai_enabled=1 -> AI branch');
t('A3', () => cond('AI analysis required?', off, { record: mkRecord(true, 3) }), false, 'gate passed, ai_enabled=0 -> AI branch');
t('A4', () => cond('AI analysis required?', on, { record: mkRecord(false, 1) }), false, 'gate not passed -> AI branch');

let out; try { out = code('Build clean scan verdict', off, { record: mkRecord(true, 4) }).json.record; } catch (e) { out = null; console.log(`   error: ${e.message}`); }
const a = out && out.audit, s = out && out.verdict && out.verdict.summary_en || '';
ok('A5', !!a && a.final_score === 4 && a.ai_status === 'skipped' && /switched off|ai_enabled/i.test(s + ' ' + (a.ai_error || '')) && !/below VirusTotal gate/i.test(s),
   `AI off, rule score 4: final ${a && a.final_score}, ai_status ${a && a.ai_status}, summary "${s.slice(0, 90)}"`);

const email = Number(base.email_min_score);
const alertRec = (passed, score) => ({ record: { ...mkRecord(passed, score), audit: { ai_status: 'skipped' }, verdict: { threat_score: score } } });
t('A6', () => cond('Send alert?', off, alertRec(true, 4)), true, `AI off, gate passed, score 4 >= email_min_score ${email} -> alert`);
t('A7', () => cond('Send alert?', on, alertRec(false, 1)), false, 'below gate, score 1 -> alert');

// A8: AI Agent / Gemini key only behind the TRUE branch of the gate
const C = wf.connections;
const reach = (starts) => { const seen = new Set(); const q = [...starts];
  while (q.length) { const n = q.shift(); if (seen.has(n)) continue; seen.add(n);
    ((C[n] || {}).main || []).forEach(br => (br || []).forEach(x => q.push(x.node))); } return seen; };
const br = (C['AI analysis required?'] || {}).main || [];
const viaTrue = reach((br[0] || []).map(x => x.node)), viaFalse = reach((br[1] || []).map(x => x.node));
const geminiNodes = ['AI Agent', 'Gemini AI Studio', 'Build AI prompt'];
ok('A8', geminiNodes.every(n => viaTrue.has(n) && !viaFalse.has(n)),
   `true branch reaches ${geminiNodes.filter(n => viaTrue.has(n))}; false branch reaches none of them: ${!geminiNodes.some(n => viaFalse.has(n))}`);

console.log(`${failed === 0 ? 'PASS' : 'FAIL'}: ${failed} failed check(s)`);
process.exit(failed);
JS
rc=$?
docker exec n8n-server rm -rf /tmp/cs_t117
exit $rc
REMOTE
