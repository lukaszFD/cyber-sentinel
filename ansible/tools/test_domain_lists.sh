#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #238 (lists of bad domains first)
# ============================================================
#   ansible/tools/test_domain_lists.sh dev [--load] [--run]
#
# Made-up entries, rolled back. --load runs Retro Hunt once (two requests to
# abuse.ch). --run sends two made-up domains through the main workflow with
# e-mail and blocking off (at most 4 VirusTotal requests and 1 AI run).
#
# Checks (exit code = number of failed checks)
#   L1  clean IP: a listed domain and its subdomain score 4, an unlisted one 1
#   L2  an uncertain entry scores 3, a single page on the host 2
#   L3  a page on a shared platform, and the platform itself, are not a hit
#   L4  a listed domain behind a trusted provider scores 4 and may be blocked,
#       a trusted domain name is neither
#   L5  loading: an entry missing in a whole list goes away, an empty answer
#       deletes nothing, the app role cannot write the table
#   L6  workflow: a listed domain with a clean IP passes the gate, an unlisted
#       one does not
#   L7  workflow: a listed domain is blocked without detections; not below the
#       score limit, not when it was unblocked before, not with the switch off
#   L8  (--load) both lists are loaded
#   L9  (--run) the listed domain gets the AI analysis and 3 or more, the
#       other one only the quick check
#
# Baseline (before the change): every check FAILs. After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev [--load] [--run]" >&2; exit 99 ;;
esac
echo "== #238 lists of bad domains on dev — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$DEV_APP" "OPTS='${*:2}' bash -s" <<'REMOTE'
set -uo pipefail
psql_su() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XqAt "$@" 2>&1; }
psql_c() { psql_su "$@" </dev/null; }   # -c: must not eat this script
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  ${3:0:200}"; failed=$((failed + 1)); fi; }
is() { ok "$1" "$([ "$2" = "$3" ] && echo 1)" "$4: $2"; }
out=$(psql_su -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key = 'domain_lists_enabled';
UPDATE cyber_sentinel_ai.ai_settings SET value = 75 WHERE key = 'domain_list_min_confidence';
SELECT 'load ' || cyber_sentinel_ai.domain_list_load('threatfox', '[
  {"host":"bad.t238.example","whole_host":true,"confidence":100,"malware":"Test","first_seen":"2026-12-01T00:00:00Z"},
  {"host":"maybe.t238.example","whole_host":true,"confidence":50},
  {"host":"page.t238.example","whole_host":false,"confidence":100},
  {"host":"x.github.io","whole_host":false,"confidence":100},
  {"host":"github.io","whole_host":true,"confidence":100},
  {"host":"update.microsoft.com","whole_host":true,"confidence":100}]', 180);
CREATE FUNCTION pg_temp.s(f text, owner text) RETURNS text LANGUAGE sql AS $$
  SELECT (r->>'rule_score') || COALESCE(left(r->>'list_block', 1), '-') FROM (SELECT cyber_sentinel_ai.compute_threat_score(cyber_sentinel_ai.score_features(f,
    jsonb_build_object('virustotal', jsonb_build_object('status', 'ok', 'malicious', 0, 'as_owner', owner), 'lists', cyber_sentinel_ai.domain_list_lookup(f)), now()::timestamp)) r) x $$;
SELECT 'L1 ' || concat_ws(' ', pg_temp.s('bad.t238.example', 'Example'), pg_temp.s('a.b.bad.t238.example', 'Example'), pg_temp.s('good.t238.example', 'Example'));
SELECT 'L2 ' || concat_ws(' ', pg_temp.s('maybe.t238.example', 'Example'), pg_temp.s('page.t238.example', 'Example'), pg_temp.s('sub.page.t238.example', 'Example'));
SELECT 'L3 ' || concat_ws(' ', pg_temp.s('x.github.io', 'Example'), pg_temp.s('other.github.io', 'Example'));
SELECT 'L4 ' || concat_ws(' ', pg_temp.s('bad.t238.example', 'MICROSOFT-CORP-MSN-AS-BLOCK'), pg_temp.s('update.microsoft.com', 'MICROSOFT-CORP-MSN-AS-BLOCK'));
SELECT cyber_sentinel_ai.domain_list_load('urlhaus', '[{"host":"one.t238.example"},{"host":"two.t238.example"}]', 0);
UPDATE cyber_sentinel_ai.domain_list_entries SET loaded_at = now() - interval '1 hour' WHERE source = 'urlhaus';
SELECT cyber_sentinel_ai.domain_list_load('urlhaus', '[{"host":"two.t238.example"}]', 0);
UPDATE cyber_sentinel_ai.domain_list_entries SET loaded_at = now() - interval '1 hour' WHERE source = 'urlhaus';
SELECT cyber_sentinel_ai.domain_list_load('urlhaus', '[]', 0);
SELECT 'L5 ' || string_agg(host, ' ') || ' ' || (SELECT count(*) FROM information_schema.role_table_grants g, pg_roles r
    WHERE g.table_name = 'domain_list_entries' AND g.grantee = r.rolname AND NOT r.rolsuper AND g.privilege_type IN ('INSERT', 'UPDATE', 'DELETE'))
  FROM cyber_sentinel_ai.domain_list_entries WHERE source = 'urlhaus';
ROLLBACK;
SQL
)
get() { sed -n "s/^$1 //p" <<<"$out"; }
is L1 "$(get L1)" "4t 4t 1f" "listed, subdomain, unlisted"
is L2 "$(get L2)" "3f 2f 1f" "uncertain, page, subdomain of the page's host"
is L3 "$(get L3)" "1f 1f" "page on a platform, the platform"
is L4 "$(get L4)" "4t 2f" "behind a trusted provider, trusted name"
is L5 "$(get L5)" "two.t238.example 0" "left after loading, rights of others to write"
[ -n "$(get L1)" ] || grep -m1 ERROR <<<"$out"

docker exec n8n-server sh -c 'rm -rf /tmp/cs_t238 && n8n export:workflow --id=ILhKRbyvF5NaIRYL --output=/tmp/cs_t238 >/dev/null 2>&1'
docker exec -i n8n-server node - <<'JS'
const N = {}; JSON.parse(require('fs').readFileSync('/tmp/cs_t238'))[0].nodes.forEach((n) => { N[n.name] = n; });
let failed = 0;
const settings = { vt_gate_min_malicious: 3, pihole_block_enabled: 1, pihole_block_min_vt_malicious: 3, pihole_block_min_score: 3 };
const is = (id, fn, want, msg) => { let r; try { r = String(fn()); } catch (e) { r = `error: ${e.message}`; } const p = r === want; if (!p) failed++; console.log(`${id} ${p ? 'PASS' : 'FAIL'}  ${msg}: ${r}`); };
const cond = (name, $json, s = settings) => { const c = N[name].parameters.conditions.conditions[0]; const $ = () => ({ first: () => ({ json: { settings: s } }) });
  const v = (e) => (typeof e === 'string' && e.startsWith('=') ? new Function('$json', '$', `return (${e.replace(/^=\{\{|\}\}\s*$/g, '')})`)($json, $) : e);
  return c.operator.operation === 'gte' ? v(c.leftValue) >= v(c.rightValue) : v(c.leftValue) === true; };
const gate = (level) => { const data = { 'Select pending observable': { fqdn: 'x.example', query_count: '1' }, 'VirusTotal IP Scan': { statusCode: 200, body: { data: { attributes: { last_analysis_stats: { malicious: 0, harmless: 60 } } } } }, 'Look up in domain lists': { lists: { level } } };
  const $ = (n) => { if (n !== 'Load AI configuration' && !data[n]) throw new Error(n); return { item: { json: data[n] }, first: () => ({ json: { settings } }) }; };
  return cond('VirusTotal detections ≥ threshold?', new Function('$', N['Data reduction - VirusTotal'].parameters.jsCode)($).json); };
is('L6', () => `${gate('high')} ${gate('low')} ${gate('none')} ${!!N['Look up in domain lists']}`, 'true true false true', 'gate for listed, page, unlisted; lookup in the workflow');
const block = (list_block, score, unblocked_vt = null, s = settings) => cond('Block in Pi-hole?', { unblocked_vt, record: { vt: { status: 'ok', malicious: 0 }, rule: { list_block, trusted_infrastructure: true }, verdict: { threat_score: score } } }, s);
is('L7', () => [block(true, 4), block(false, 4), block(true, 2), block(true, 4, 0), block(true, 4, null, { ...settings, pihole_block_enabled: 0 })].join(' '), 'true false false false false', 'block: listed, not listed, low score, unblocked before, switch off');
process.exit(failed);
JS
failed=$((failed + $?)); docker exec n8n-server rm -rf /tmp/cs_t238
run() { timeout 150 docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id="$1" >/tmp/t238.log 2>&1 </dev/null; }

if [[ "$OPTS" == *--load* ]]; then
  run RetroHunt0000001
  r=$(psql_c -F' ' -c "SELECT count(*) FILTER (WHERE source = 'threatfox'), count(*) FILTER (WHERE source = 'urlhaus') FROM cyber_sentinel_ai.domain_list_entries WHERE loaded_at > now() - interval '10 minutes'")
  read -r a b <<<"$r"; ok L8 "$([[ "$a" =~ ^[0-9]+$ ]] && [ "$a" -gt 100 ] && [ "$b" -gt 0 ] && echo 1)" "loaded: ThreatFox $a, URLhaus $b"
fi
if [[ "$OPTS" == *--run* ]]; then
  old=$(psql_c -c "SELECT string_agg(format('UPDATE cyber_sentinel_ai.ai_settings SET value = %s WHERE key = %L;', value, key), ' ') FROM cyber_sentinel_ai.ai_settings WHERE key IN ('email_min_score', 'pihole_block_enabled')")
  clean() {
    psql_c -c "BEGIN; $old DELETE FROM cyber_sentinel_ai.domain_list_entries WHERE host LIKE '%.t238.example';
      CREATE TEMP TABLE a ON COMMIT DROP AS SELECT analysis_result_id AS id FROM cyber_sentinel_ai.verdict_audit WHERE fqdn LIKE '%.t238.example';
      CREATE TEMP TABLE r ON COMMIT DROP AS SELECT d.raw_data_id AS id FROM cyber_sentinel.threat_indicator_details d JOIN cyber_sentinel.threat_indicators i ON i.id = d.indicator_id WHERE i.analysis_result_id IN (SELECT id FROM a);
      DELETE FROM cyber_sentinel_ai.pihole_block_log WHERE fqdn LIKE '%.t238.example';
      DELETE FROM cyber_sentinel_ai.verdict_vectors WHERE metadata->>'fqdn' LIKE '%.t238.example';
      DELETE FROM cyber_sentinel_ai.verdict_audit WHERE fqdn LIKE '%.t238.example';
      DELETE FROM cyber_sentinel.threat_indicator_details WHERE indicator_id IN (SELECT id FROM cyber_sentinel.threat_indicators WHERE analysis_result_id IN (SELECT id FROM a));
      DELETE FROM cyber_sentinel.threat_indicators WHERE analysis_result_id IN (SELECT id FROM a);
      DELETE FROM cyber_sentinel.ai_analysis_results WHERE id IN (SELECT id FROM a);
      DELETE FROM cyber_sentinel.threat_data_raw WHERE id IN (SELECT id FROM r);
      DELETE FROM cyber_sentinel.dns_queries WHERE domain LIKE '%.t238.example'; COMMIT;" | grep -i error
    docker exec n8n-server node -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('/home/node/.n8n/database.sqlite');d.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000');d.prepare('DELETE FROM workflow_entity WHERE id=?').run('DomainListTest01')" </dev/null 2>/dev/null
  }
  trap clean EXIT
  # The command line starts only a manual trigger: run a copy.
  docker exec n8n-server sh -c "n8n export:workflow --id=ILhKRbyvF5NaIRYL --output=/tmp/cs_t238 >/dev/null 2>&1 && node -e \"const fs=require('fs');const w=JSON.parse(fs.readFileSync('/tmp/cs_t238'))[0];w.id='DomainListTest01';w.name='TEST domain lists';w.active=false;for(const k of ['shared','versionId','activeVersionId','activeVersion'])delete w[k];const t=w.nodes.find((n)=>n.type.endsWith('scheduleTrigger'));Object.assign(t,{type:'n8n-nodes-base.manualTrigger',typeVersion:1,parameters:{}});fs.writeFileSync('/tmp/cs_t238',JSON.stringify([w]))\" && n8n import:workflow --input=/tmp/cs_t238 >/dev/null 2>&1; rm -f /tmp/cs_t238" </dev/null
  psql_c -c "UPDATE cyber_sentinel_ai.ai_settings SET value = 9 WHERE key = 'email_min_score'; UPDATE cyber_sentinel_ai.ai_settings SET value = 0 WHERE key = 'pihole_block_enabled';
    INSERT INTO cyber_sentinel_ai.domain_list_entries (source, host, whole_host, malware, confidence, listed_at) VALUES ('threatfox', 'bad.t238.example', true, 'Test', 100, now()) ON CONFLICT DO NOTHING;"
  for d in bad good; do
    psql_c -c "INSERT INTO cyber_sentinel.dns_queries (\"timestamp\", domain, query_type, source_ip, response_ip) VALUES (LOCALTIMESTAMP + interval '1 hour', 'n$RANDOM.$d.t238.example', 'query', '192.0.2.38', '9.9.9.9')"
    run DomainListTest01
  done
  r=$(psql_c -c "SELECT string_agg(k || ':' || ai_status || ':' || final_score || ':' || vt_malicious, ' ' ORDER BY k) FROM (SELECT DISTINCT ON (split_part(fqdn, '.', 2)) split_part(fqdn, '.', 2) k, * FROM cyber_sentinel_ai.verdict_audit
    WHERE fqdn LIKE '%.t238.example' AND analyzed_at > LOCALTIMESTAMP - interval '5 minutes' ORDER BY split_part(fqdn, '.', 2), analyzed_at DESC) x")
  ok L9 "$([[ "$r" =~ ^bad:ok:[345]:[0-2]\ good:skipped:1:[0-2]$ ]] && echo 1)" "domain:AI:score:detections $r"
fi
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
