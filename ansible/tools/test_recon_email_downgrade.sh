#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #66 (recon e-mail on raise only)
# ============================================================
# Deep Recon's "Score changed?" node decides whether a second e-mail goes
# out for a verdict. #66: recon almost always lowers 3/5 to 2/5, so the user
# got two e-mails per verdict. After the fix a lowered score is e-mailed only
# when recon_email_on_downgrade = 1 (default 0); a raised score still is.
#
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_recon_email_downgrade.sh dev
#   ansible/tools/test_recon_email_downgrade.sh uat
#
# How: exports the DEPLOYED Deep Recon workflow from n8n-server, takes the
# condition of its "Score changed?" node and evaluates it (node inside the
# n8n container) for synthetic recon results, with the real ai_settings
# from the host's database. Nothing is executed in n8n, no e-mail is sent,
# no data is written.
#
# Checks (exit code = number of failed checks)
#   R0  deployed Deep Recon workflow and its "Score changed?" node found (test valid)
#   R1  setting recon_email_on_downgrade exists and is 0
#   R2  3 -> 2 (lowered), defaults           -> no e-mail
#   R3  3 -> 4 (raised),  defaults           -> e-mail
#   R4  3 -> 3 (unchanged)                   -> no e-mail
#   R5  3 -> 2 with recon_email_on_downgrade=1 -> e-mail (switch works)
#   R6  3 -> 4 with recon_email_enabled=0      -> no e-mail (master switch)
#
# Baseline (before the fix): R1 FAIL (missing), R2 FAIL (e-mail sent),
# R5 trivially PASS. After the fix: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) host=dev ;;
  uat) host=uat ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

echo "== #66 recon e-mail test on $env ($host) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
settings=$(docker exec postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtqc "SELECT jsonb_object_agg(key, value) FROM cyber_sentinel_ai.ai_settings"' 2>/dev/null)
docker exec n8n-server sh -c 'rm -rf /tmp/cs_test_wf && n8n export:workflow --all --separate --output=/tmp/cs_test_wf >/dev/null 2>&1'

docker exec -i -e SETTINGS="$settings" n8n-server node - <<'JS'
const fs = require('fs');
const dir = '/tmp/cs_test_wf';
let failed = 0;
const ok = (id, pass, msg) => { console.log(`${id} ${pass ? 'PASS' : 'FAIL'}  ${msg}`); if (!pass) failed++; };

const wf = fs.readdirSync(dir).map(f => JSON.parse(fs.readFileSync(`${dir}/${f}`, 'utf8')))
  .find(w => w.name === 'Deep Recon');
const node = wf && wf.nodes.find(n => n.name === 'Score changed?');
const cond = node && node.parameters.conditions.conditions[0].leftValue;
if (!cond) { console.log('R0 FAIL  Deep Recon / "Score changed?" not found — test not valid'); process.exit(99); }
console.log(`R0 PASS  deployed Deep Recon (versionId ${wf.versionId || '?'}, active=${wf.active}) — condition: ${cond.slice(0, 160)}…`);

const body = cond.replace(/^=\{\{/, '').replace(/\}\}\s*$/, '');
const fn = new Function('$json', '$', `return (${body});`);
const base = JSON.parse(process.env.SETTINGS || '{}');

// One synthetic recon result: what "Save recon result" ($json) and the nodes
// read by name would hold.
const decide = (orig, prop, overrides = {}) => {
  const settings = { ...base, ...overrides };
  const recon = { original_score: orig, proposed_score: prop, score_changed: orig !== prop };
  const nodes = {
    'Load recon configuration': { settings },
    'Parse recon analyst output': { recon },
  };
  const $ = (name) => {
    const json = nodes[name];
    if (!json) throw new Error(`test has no data for node "${name}"`);
    return { first: () => ({ json }), item: { json }, all: () => [{ json }] };
  };
  return fn({ score_changed: orig !== prop, original_score: orig, proposed_score: prop }, $) === true;
};

const v = base.recon_email_on_downgrade;
ok('R1', v !== undefined && Number(v) === 0, `recon_email_on_downgrade = ${v === undefined ? 'missing' : v}`);
const t = (id, o, p, ov, want, label) => {
  let got; try { got = decide(o, p, ov); } catch (e) { got = `error: ${e.message}`; }
  ok(id, got === want, `${o} -> ${p} ${label}: e-mail ${got === true ? 'sent' : got === false ? 'not sent' : got} (want ${want ? 'sent' : 'not sent'})`);
};
t('R2', 3, 2, { recon_email_enabled: 1 },                                false, 'lowered, defaults');
t('R3', 3, 4, { recon_email_enabled: 1 },                                true,  'raised, defaults');
t('R4', 3, 3, { recon_email_enabled: 1 },                                false, 'unchanged');
t('R5', 3, 2, { recon_email_enabled: 1, recon_email_on_downgrade: 1 },   true,  'lowered, recon_email_on_downgrade=1');
t('R6', 3, 4, { recon_email_enabled: 0 },                                false, 'raised, recon_email_enabled=0');

console.log(`${failed === 0 ? 'PASS' : 'FAIL'}: ${failed} failed check(s)`);
process.exit(failed);
JS
rc=$?
docker exec n8n-server rm -rf /tmp/cs_test_wf
exit $rc
REMOTE
