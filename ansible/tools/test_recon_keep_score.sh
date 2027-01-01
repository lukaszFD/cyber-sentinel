#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #90 (Deep Recon keeps the score when
# it saw nothing of the domain itself)
# ============================================================
#   ansible/tools/test_recon_keep_score.sh dev
#
# Takes the code of "Parse recon analyst output" from the DEPLOYED Deep Recon
# workflow and runs it (node inside the n8n container) with made-up answers of
# the model. Nothing is executed in n8n, no data is written.
#
# Checks (exit code = number of failed checks), verdict score always 3
#   K1  inconclusive, model lowers to 2             -> 3
#   K2  page redirects elsewhere, contradicts, 2    -> 3, inconclusive
#   K3  page redirects elsewhere, confirms, 4       -> 3, inconclusive
#   K4  page on the domain itself, contradicts, 2   -> 2 (still allowed)
#   K5  page on www or another subdomain of the same registrable domain -> 2
#   K6  redirect to a page that asks for a password -> 4 (still allowed)
#   K7  shared platform: redirect to another subdomain of it -> 3
#
# Baseline (before the change): K1, K2, K3, K7 FAIL. After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== #90 recon score test on dev ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
docker exec n8n-server sh -c 'rm -rf /tmp/cs_t90 && n8n export:workflow --all --separate --output=/tmp/cs_t90 >/dev/null 2>&1' </dev/null
docker exec -i n8n-server node - <<'JS'
const fs = require('fs');
const wf = fs.readdirSync('/tmp/cs_t90').map((f) => JSON.parse(fs.readFileSync(`/tmp/cs_t90/${f}`, 'utf8'))).find((w) => w.name === 'Deep Recon');
const code = wf.nodes.find((n) => n.name === 'Parse recon analyst output').parameters.jsCode;
let failed = 0;
const t = (id, want, fqdn, url, supports, score, extra = {}) => {
  const recon = { original_score: 3, fqdn, facts: { page: { status: 'scanned', final_url: url },
    domain: { registrable_domain: fqdn.split('.').slice(-2).join('.'), shared_platform: !!extra.shared } } };
  const nodes = { 'Load recon configuration': { settings: { ai_model: 'x' } }, 'Build recon prompt': { recon, max_deviation: 1 } };
  const answer = { page_type: 'unknown', impersonated_brand: '', credential_harvesting: !!extra.cred, supports_verdict: supports,
    confidence: 'low', proposed_score: score, score_reason: 'r', indicators: [], summary_en: 's', analysis_pl: 'a' };
  const r = new Function('$json', '$', code)({ output: answer }, (n) => ({ first: () => ({ json: nodes[n] }) })).json.recon;
  const got = `${r.proposed_score} ${r.supports_verdict}`;
  if (got !== want) failed++;
  console.log(`${id} ${got === want ? 'PASS' : 'FAIL'}  ${supports}, model ${score}, page ${url}: ${got} (want ${want})${r.ai_error ? ' ' + r.ai_error : ''}`);
};
t('K1', '3 inconclusive', 'shop.example', 'hxxps://shop[.]example/', 'inconclusive', 2);
t('K2', '3 inconclusive', 'track.shop.example', 'hxxps://www[.]brand[.]test/x', 'contradicts', 2);
t('K3', '3 inconclusive', 'track.shop.example', 'hxxps://www[.]brand[.]test/x', 'confirms', 4);
t('K4', '2 contradicts', 'shop.example', 'hxxps://shop[.]example/a', 'contradicts', 2);
t('K5', '2 contradicts', 'track.shop.example', 'hxxps://www[.]shop[.]example/', 'contradicts', 2);
t('K6', '4 confirms', 'track.shop.example', 'hxxps://login[.]brand[.]test/', 'confirms', 4, { cred: true });
t('K7', '3 inconclusive', 'club.pages.example', 'hxxps://other[.]pages[.]example/', 'contradicts', 2, { shared: true });
console.log(`${failed ? 'FAIL' : 'PASS'}: ${failed} failed check(s)`);
process.exit(failed);
JS
rc=$?
docker exec n8n-server rm -rf /tmp/cs_t90 </dev/null
exit $rc
REMOTE
