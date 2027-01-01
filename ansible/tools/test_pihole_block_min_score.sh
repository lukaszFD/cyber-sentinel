#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #166 (the AI verdict can stop a
# Pi-hole auto-block) and #153 (no unused secret reads in the main workflow)
# ============================================================
# Runs the expressions and Code nodes of the DEPLOYED main workflow with
# synthetic verdicts. No verdict, no Pi-hole call: the database part runs in
# a transaction that is rolled back.
#
#   ansible/tools/test_pihole_block_min_score.sh dev
#
# Checks (exit code = number of failed checks)
#   B1  detections >= threshold, final score below the minimum -> not
#       blocked, one 'skipped_score' row
#   B2  same detections, final score = the minimum -> blocked
#   B3  detections below the threshold, score 4 -> not blocked, no row
#   B4  trusted infrastructure -> not blocked, no row
#   B5  setting pihole_block_min_score exists (1-5)
#   B6  a skipped row is stored, and blocklist_sync_malicious() does not put
#       the domain on the public list; a blocked one still gets there
#   B7  a domain a person unblocked is blocked again only with more
#       detections than then (#197)
#   S1  no node of any workflow reads credentials/postgres/* or a Gemini key
#       from Vault
#   S2  the Vault token of n8n may not read credentials/postgres/app_manager
#   S3  the trigger still leads to the AI Agent and to the Pi-hole step
#
# Baseline (before the change): B1, B5, B6, S1, S2 FAIL. After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

echo "== #166 / #153 block score test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

out=$(mktemp); trap 'rm -f "$out"' EXIT
ssh -o BatchMode=yes "$host" bash -s <<'REMOTE' | tee "$out"
set -uo pipefail
psql_su() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -v ON_ERROR_STOP=1 -qAt "$@"; }
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }

settings=$(psql_su -c "SELECT jsonb_object_agg(key, COALESCE(to_jsonb(text_value), to_jsonb(value))) FROM cyber_sentinel_ai.ai_settings" </dev/null)
docker exec n8n-server sh -c 'rm -rf /tmp/cs_t166 && n8n export:workflow --all --separate --output=/tmp/cs_t166 >/dev/null 2>&1'
docker exec -i -e SETTINGS="$settings" n8n-server node - <<'JS'
const fs = require('fs');
const dir = '/tmp/cs_t166';
let failed = 0;
const ok = (id, pass, msg) => { console.log(`${id} ${pass ? 'PASS' : 'FAIL'}  ${msg}`); if (!pass) failed++; };
const all = fs.readdirSync(dir).map(f => JSON.parse(fs.readFileSync(`${dir}/${f}`, 'utf8')));
const wf = all.find(w => w.name === 'Automated Domain & IP Reputation Guard');
const N = {}; wf.nodes.forEach(n => { N[n.name] = n; });
const base = JSON.parse(process.env.SETTINGS);
const settings = { ...base, pihole_block_enabled: 1, pihole_block_min_vt_malicious: 5 };
const min = Number(base.pihole_block_min_score ?? 3);

const rec = (vt, score, trusted = false) => ({ record: {
  analysis_result_id: null, observable: { fqdn: 't166.example', observable_ip: '192.0.2.166' },
  vt: { status: 'ok', malicious: vt }, rule: { trusted_infrastructure: trusted }, verdict: { threat_score: score } } });
const $ = () => ({ first: () => ({ json: { settings } }) });
const blocks = (j) => {
  const e = N['Block in Pi-hole?'].parameters.conditions.conditions[0].leftValue.replace(/^=\{\{/, '').replace(/\}\}\s*$/, '');
  return new Function('$json', '$', `return (${e});`)(j, $) === true;
};
const rows = (j) => {
  const next = ((wf.connections['Block in Pi-hole?'].main || [])[1] || []).map(x => N[x.node]);
  if (!next.length || !next[0].parameters.jsCode) return [];
  return new Function('$input', '$', next[0].parameters.jsCode)({ all: () => [{ json: j }] }, $).map(r => r.json.block);
};
const low = rec(9, min - 1), at = rec(9, min), few = rec(4, 4), trusted = rec(9, 4, true);
const lr = rows(low)[0] || {};
ok('B1', !blocks(low) && lr.status === 'skipped_score' && lr.final_score === min - 1,
   `9 detections, final ${min - 1}: blocked ${blocks(low)}, logged ${JSON.stringify(lr.status)}`);
ok('B2', blocks(at), `9 detections, final ${min}: blocked ${blocks(at)}`);
ok('B3', !blocks(few) && rows(few).length === 0, `4 detections, final 4: blocked ${blocks(few)}, rows ${rows(few).length}`);
ok('B4', !blocks(trusted) && rows(trusted).length === 0, `trusted: blocked ${blocks(trusted)}, rows ${rows(trusted).length}`);

const again = (vt) => ({ ...rec(vt, 4), unblocked_vt: 9 });
ok('B7', !blocks(again(9)) && blocks(again(10)) && rows(again(9)).length === 0,
   `unblocked by a person at 9 detections: blocked at 9 ${blocks(again(9))}, at 10 ${blocks(again(10))}`);

const bad = all.flatMap(w => w.nodes.filter(n => /credentials\/postgres|api-keys\/gemini/.test(n.parameters?.secretPath || ''))
  .map(n => `${w.name}: ${n.name}`));
ok('S1', bad.length === 0, bad.length ? `unused secret reads: ${bad.join(', ')}` : `no such read in ${all.length} workflows`);
const seen = new Set(), todo = ['Schedule Trigger'];
while (todo.length) { const n = todo.shift(); if (seen.has(n)) continue; seen.add(n);
  ((wf.connections[n] || {}).main || []).forEach(b => (b || []).forEach(x => todo.push(x.node))); }
ok('S3', ['AI Agent', 'Pi-hole add to denylist', 'Log Pi-hole block'].every(n => seen.has(n)), `the trigger reaches ${seen.size} nodes`);
process.exit(failed);
JS
failed=$((failed+$?))
docker exec n8n-server rm -rf /tmp/cs_t166

v=$(psql_su -c "SELECT value::int FROM cyber_sentinel_ai.ai_settings WHERE key = 'pihole_block_min_score'" </dev/null)
ok B5 "$([[ "$v" =~ ^[1-5]$ ]] && echo 1)" "pihole_block_min_score = ${v:-missing}"

got=$(psql_su 2>&1 <<'SQL'
BEGIN;
INSERT INTO cyber_sentinel_ai.pihole_block_log (fqdn, vt_malicious, final_score, status)
VALUES ('skipped.t166.example', 9, 2, 'skipped_score'), ('blocked.t166.example', 9, 4, 'blocked');
DO $$ BEGIN PERFORM cyber_sentinel_ai.blocklist_sync_malicious(); END $$;
SELECT string_agg(fqdn || '=' || status, ' ' ORDER BY fqdn) FROM cyber_sentinel_ai.blocklist_entries
 WHERE fqdn LIKE '%.t166.example';
ROLLBACK;
SQL
)
ok B6 "$([ "$got" = "blocked.t166.example=approved" ] && echo 1)" "public list after the sync: $(echo "$got" | head -1)"
exit $failed
REMOTE
rc=${PIPESTATUS[0]}
# 9 checks have to answer: a script that stopped early is no pass.
n=$(grep -cE '^[BS][0-9] (PASS|FAIL)' "$out"); [ "$n" -eq 9 ] || { echo "FAIL: only $n of 9 checks ran"; rc=$((rc+9-n)); }

# S2: asked of Vault itself, with the token n8n uses (Ansible decrypts it).
got=$(cd "$(dirname "$0")/.." && "${PLAYBOOK_BIN:-$HOME/ansible_mac_venv/bin/ansible-playbook}" -i hosts.ini tools/n8n_vault_tokens.yml --limit "$DEV_APP_INV" 2>/dev/null \
      | grep -oE 'app_manager=[a-z,]+ virustotal=[a-z,]+')
if [ "$got" = "app_manager=deny virustotal=read" ]; then echo "S2 PASS  n8n's token: $got"
else echo "S2 FAIL  n8n's token: ${got:-no answer}"; rc=$((rc+1)); fi
echo "$( [ $rc -eq 0 ] && echo PASS || echo FAIL ): $rc failed check(s)"
exit $rc
