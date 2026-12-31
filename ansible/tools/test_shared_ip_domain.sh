#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #88 (a clean domain on a flagged
# shared IP is no longer scored 3/5)
# ============================================================
# Uses the DEPLOYED scoring function and main workflow with made-up evidence,
# and the verdicts stored on dev. No outgoing call; every write is rolled back.
#
#   ansible/tools/test_shared_ip_domain.sh dev
#
# Checks (exit code = number of failed checks)
#   D1  4 IP detections, clean domain record, 99 other sites on the IP -> 2
#   D2  same, but only 2 other sites (a dedicated server) -> 3
#   D3  same as D1 without a domain record (lookup failed) -> 3
#   D4  D1 with a ThreatFox entry / an online URLhaus URL / a malicious page
#       scan -> never below 3
#   D5  4 IP detections, 12 engines flag the domain itself -> 4
#   D6  12 IP detections (HIGH), clean domain, shared IP -> stays 4
#   D7  a host on a free-subdomain platform (domain_allowlist_exclusions)
#       counts as shared without urlscan data -> 2
#   D8  stored verdicts with 3-9 detections on an IP with >= 10 other sites:
#       with a clean domain record none reaches 3
#   D9  the lookup is budgeted: it is logged as a VirusTotal call, refused when
#       the day's budget is used up, and refused when switched off
#   W1  the workflow asks for the domain only past the gate, and the AI and the
#       audit get the result
#
# Baseline (before the change): D1, D5, D7, D8, D9, W1 FAIL. After: all PASS.
# ============================================================
set -uo pipefail
env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== #88 shared IP test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
psql_su() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -v ON_ERROR_STOP=1 -qAt "$@"; }
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
score() { psql_su -c "SELECT cyber_sentinel_ai.compute_threat_score('$BASE'::jsonb || '$1'::jsonb)->>'rule_score'" </dev/null 2>&1 | tail -1; }
BASE='{"fqdn":"club.t88.example","vt_status":"ok","vt_malicious":4,"vt_as_owner":"Example Hosting","tf_status":"no_data","uh_status":"no_data"}'
CLEAN='"vt_domain_status":"ok","vt_domain_malicious":0'

s=$(score "{$CLEAN,\"ip_other_sites\":99}");           ok D1 "$([ "$s" = 2 ] && echo 1)" "clean domain, shared IP: $s (want 2)"
s=$(score "{$CLEAN,\"ip_other_sites\":2}");            ok D2 "$([ "$s" = 3 ] && echo 1)" "clean domain, own server: $s (want 3)"
s=$(score '{"vt_domain_status":"error","ip_other_sites":99}'); ok D3 "$([ "$s" = 3 ] && echo 1)" "domain lookup failed: $s (want 3)"
a=$(score "{$CLEAN,\"ip_other_sites\":99,\"tf_status\":\"ok\",\"tf_ioc_count\":1}")
b=$(score "{$CLEAN,\"ip_other_sites\":99,\"uh_status\":\"ok\",\"uh_urls_online\":2}")
c=$(score "{$CLEAN,\"ip_other_sites\":99,\"urlscan_malicious_scans\":1}")
ok D4 "$([ "$a" -ge 3 ] && [ "$b" -ge 3 ] && [ "$c" -ge 3 ] && echo 1)" "ThreatFox $a, URLhaus $b, urlscan $c (want >= 3)"
s=$(score '{"vt_domain_status":"ok","vt_domain_malicious":12,"ip_other_sites":99}'); ok D5 "$([ "$s" = 4 ] && echo 1)" "domain flagged by 12: $s (want 4)"
s=$(score "{$CLEAN,\"vt_malicious\":12,\"ip_other_sites\":99}"); ok D6 "$([ "$s" = 4 ] && echo 1)" "IP flagged by 12: $s (want 4)"
s=$(score "{$CLEAN,\"fqdn\":\"club-t88.github.io\"}"); ok D7 "$([ "$s" = 2 ] && echo 1)" "free-subdomain platform: $s (want 2)"

r=$(psql_su -F' ' 2>&1 <<'SQL' | tail -1
SELECT count(*), count(*) FILTER (WHERE (cyber_sentinel_ai.compute_threat_score(f)->>'rule_score')::int >= 3),
       count(*) FILTER (WHERE (cyber_sentinel_ai.compute_threat_score(f || '{"vt_domain_status":"ok","vt_domain_malicious":0}')->>'rule_score')::int >= 3)
FROM cyber_sentinel_ai.verdict_audit va,
     LATERAL cyber_sentinel_ai.score_features(va.fqdn, va.evidence, va.analyzed_at) f
WHERE va.vt_malicious BETWEEN 4 AND 9 AND (f->>'ip_other_sites')::int >= 10
  AND COALESCE((f->>'tf_ioc_count')::int, 0) = 0 AND COALESCE((f->>'uh_urls_online')::int, 0) = 0
SQL
); read -r n before after <<<"$r"
ok D8 "$([[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -gt 0 ] && [ "$before" -gt 0 ] && [ "$after" = 0 ] && echo 1)" "stored verdicts on shared IPs: $n; score >= 3 without a domain record: $before, with a clean one: $after"

r=$(psql_su 2>&1 <<'SQL' | tail -4 | tr '\n' ' '
BEGIN;
DELETE FROM cyber_sentinel_ai.api_provider_quota WHERE provider = 'virustotal';
UPDATE cyber_sentinel_ai.ai_settings SET value = 1000000 WHERE key = 'vt_daily_limit';
UPDATE cyber_sentinel_ai.ai_settings SET value = 1000 WHERE key = 'vt_per_minute_limit';
UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'vt_domain_lookup_enabled';
SELECT (cyber_sentinel_ai.claim_domain_report('a.t88.example', '192.0.2.88') IS NOT NULL)::text;
SELECT count(*) FROM cyber_sentinel_ai.api_call_log WHERE fqdn = 'a.t88.example' AND provider = 'virustotal' AND endpoint = 'domain_report';
UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'vt_daily_limit';
SELECT (cyber_sentinel_ai.claim_domain_report('b.t88.example', '192.0.2.88') IS NULL)::text;
UPDATE cyber_sentinel_ai.ai_settings SET value = 1000000 WHERE key = 'vt_daily_limit';
UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key = 'vt_domain_lookup_enabled';
SELECT (cyber_sentinel_ai.claim_domain_report('c.t88.example', '192.0.2.88') IS NULL)::text;
ROLLBACK;
SQL
)
ok D9 "$([ "$r" = "true 1 true true " ] && echo 1)" "claimed, logged, refused without budget, refused when off: $r"

docker exec n8n-server sh -c 'rm -rf /tmp/cs_t88 && n8n export:workflow --all --separate --output=/tmp/cs_t88 >/dev/null 2>&1'
docker exec -i n8n-server node - <<'JS'
const fs = require('fs'), dir = '/tmp/cs_t88';
const wf = fs.readdirSync(dir).map(f => JSON.parse(fs.readFileSync(`${dir}/${f}`))).find(w => w.name === 'Automated Domain & IP Reputation Guard');
const N = {}; wf.nodes.forEach(n => { N[n.name] = n; });
const next = (n, i = 0) => (((wf.connections[n] || {}).main || [])[i] || []).map(x => x.node);
const dom = wf.nodes.find(n => /api\/v3\/domains\//.test(n.parameters.url || ''));
const reach = (from, i) => { const s = new Set(), q = next(from, i); while (q.length) { const x = q.shift(); if (!s.has(x)) { s.add(x); q.push(...next(x), ...next(x, 1)); } } return s; };
const past = reach('VirusTotal detections ≥ threshold?', 0), below = reach('VirusTotal detections ≥ threshold?', 1);
let msg = 'no domain request in the workflow', pass = false;
if (dom) {
  const red = N['Data reduction - VirusTotal domain'];
  const rec = { observable: { fqdn: 'x.example' }, vt: { status: 'ok', malicious: 4 }, raw: [] };
  const res = { statusCode: 200, body: { data: { attributes: { last_analysis_stats: { malicious: 1, harmless: 60, undetected: 30 }, last_analysis_results: { A: { category: 'malicious', result: 'phishing' } } } } } };
  const $ = (n) => ({ isExecuted: true, item: { json: n === 'VirusTotal domain report' ? res : { record: rec } }, first: () => ({ json: {} }) });
  const out = red && new Function('$', '$json', red.parameters.jsCode)($, {}).json.record;
  pass = past.has(dom.name) && !below.has(dom.name) && out && out.vt.domain && out.vt.domain.malicious === 1
    && next(red.name).includes('Abuse API TOKEN') && past.has('AI Agent');
  msg = `past the gate ${past.has(dom.name)}, below it ${below.has(dom.name)}, evidence ${JSON.stringify(out && out.vt.domain).slice(0, 120)}`;
}
console.log(`W1 ${pass ? 'PASS' : 'FAIL'}  ${msg}`); process.exit(pass ? 0 : 1);
JS
failed=$((failed+$?)); docker exec n8n-server rm -rf /tmp/cs_t88
echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
