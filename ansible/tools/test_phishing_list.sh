#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #231 (warning list of CERT Polska)
# ============================================================
#   ansible/tools/test_phishing_list.sh dev [--load]
#
# Made-up entries, rolled back. --load runs Retro Hunt twice (real requests
# to abuse.ch and hole.cert.pl); the list and real matches stay.
#
# Checks (exit code = number of failed checks)
#   F1  a listed domain and its subdomain score 4 and may be blocked, another
#       domain scores 1
#   F2  a shared platform on the list says nothing about the sites there, a
#       single site on it is a hit
#   F3  the second load writes only the differences and drops what is gone
#   F4  a broken answer (empty, or much shorter) changes nothing
#   F5  a domain asked for before it was listed is found in the old queries
#   F6  n8n may reach the list and nothing else on that host; the app role
#       cannot write the table
#   F7  (--load) the real list is stored, the second run writes little, n8n
#       stays up; prints time and matches
#
# Baseline (before the change): every check FAILs. After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev [--load]" >&2; exit 99 ;;
esac
echo "== #231 warning list of CERT Polska on dev — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$DEV_APP" "OPTS='${*:2}' bash -s" <<'REMOTE'
set -uo pipefail
psql_su() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XqAt "$@" 2>&1; }
psql_c() { psql_su "$@" </dev/null; }   # -c: must not eat this script
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  ${3:0:200}"; failed=$((failed + 1)); fi; }
is() { ok "$1" "$([ "$2" = "$3" ] && echo 1)" "$4: $2"; }
out=$(psql_su <<'SQL'
BEGIN;
UPDATE cyber_sentinel_ai.ai_settings SET value = 1 WHERE key IN ('domain_lists_enabled', 'retro_hunt_enabled');
UPDATE cyber_sentinel_ai.ai_settings SET value = 75 WHERE key IN ('domain_list_min_confidence', 'retro_hunt_min_confidence');
DELETE FROM cyber_sentinel_ai.domain_list_entries WHERE source = 'certpl';
INSERT INTO cyber_sentinel.dns_queries ("timestamp", domain, query_type, source_ip, response_ip)
  VALUES (LOCALTIMESTAMP - interval '1 hour', 'login.late.t231.example', 'query', '192.0.2.31', '198.51.100.31');
CREATE FUNCTION pg_temp.s(f text) RETURNS text LANGUAGE sql AS $$
  SELECT (r->>'rule_score') || COALESCE(left(r->>'list_block', 1), '-') FROM (SELECT cyber_sentinel_ai.compute_threat_score(cyber_sentinel_ai.score_features(f,
    jsonb_build_object('virustotal', jsonb_build_object('status', 'ok', 'malicious', 0, 'as_owner', 'Example'), 'lists', cyber_sentinel_ai.domain_list_lookup(f)), now()::timestamp)) r) x $$;
SAVEPOINT a;
SELECT 'A ' || concat_ws(' ', listed, added, removed, matches) FROM cyber_sentinel_ai.domain_list_load_certpl(E'bad.t231.example\nBAD.t231.example.\ngone.t231.example\ngithub.io\nx.github.io\r\n192.0.2.1\nno name\n\n');
SELECT 'F1 ' || concat_ws(' ', pg_temp.s('bad.t231.example'), pg_temp.s('a.b.bad.t231.example'), pg_temp.s('good.t231.example'));
SELECT 'F2 ' || concat_ws(' ', pg_temp.s('other.github.io'), pg_temp.s('x.github.io'));
SELECT 'B ' || concat_ws(' ', listed, added, removed, matches) FROM cyber_sentinel_ai.domain_list_load_certpl(E'bad.t231.example\ngithub.io\nx.github.io\nlate.t231.example');
SELECT 'F5 ' || ioc || ' ' || queries || ' ' || clients FROM cyber_sentinel_ai.retro_hits WHERE domain = 'login.late.t231.example';
SAVEPOINT b;
SELECT 'X ' || listed FROM cyber_sentinel_ai.domain_list_load_certpl('');
ROLLBACK TO b;
SELECT 'X ' || listed FROM cyber_sentinel_ai.domain_list_load_certpl('bad.t231.example');
ROLLBACK TO b;
SELECT 'F4 ' || count(*) FROM cyber_sentinel_ai.domain_list_entries WHERE source = 'certpl';
ROLLBACK;
SQL
)
get() { sed -n "s/^$1 //p" <<<"$out"; }
is F1 "$(get F1)" "4t 4t 1f" "listed, subdomain, unlisted"
is F2 "$(get F2)" "1f 4t" "other site on a platform, listed site on it"
is F3 "$(get A) / $(get B)" "4 4 0 0 / 4 1 1 1" "names, added, removed, matches: first / second load"
is F4 "$(get F4) $(grep -c 'nothing changed' <<<"$out") $(get X)" "4 2 " "names left, refused loads"
is F5 "$(get F5)" 'late.t231.example 1 {"192.0.2.31": 1}' "listed name, queries, device"
code() { docker exec -e NODE_USE_ENV_PROXY=1 n8n-server node -e "fetch('$1').then(async r=>{const t=await r.text();console.log(r.status+(r.status==200&&t.length>1e6?'-list':''))}).catch(e=>console.log('error'))" </dev/null 2>/dev/null; }
w=$(psql_c -c "SELECT count(*) FROM information_schema.role_table_grants g JOIN pg_roles r ON r.rolname = g.grantee WHERE g.table_name = 'domain_list_entries' AND NOT r.rolsuper AND g.privilege_type IN ('INSERT', 'UPDATE', 'DELETE')")
is F6 "$(code https://hole.cert.pl/domains/v2/domains.txt) $(code https://hole.cert.pl/domains/v2/domains.json) $w" "200-list 403 0" "list, other address there, roles that may write"
if [[ "$OPTS" == *--load* ]]; then
  kills() { awk '$1 == "oom_kill" {print $2}' "/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' n8n-server).scope/memory.events"; }
  k=$(kills); start=$(psql_c -c "SELECT now()"); t=(); for _ in 1 2; do
    s=$SECONDS; timeout 240 docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id=RetroHunt0000001 >/tmp/t231.log 2>&1 </dev/null; t+=("$((SECONDS - s))s")
  done
  r=$(psql_c -F' ' -c "SELECT count(*), count(*) FILTER (WHERE listed_at > now() - interval '5 minutes') FROM cyber_sentinel_ai.domain_list_entries WHERE source = 'certpl'")
  c=$(psql_c -c "SELECT count(*) FROM cyber_sentinel_ai.api_call_log WHERE provider = 'certpl' AND outcome = 'ok' AND called_at > '$start'")
  h="$(docker inspect -f '{{.State.Running}}' n8n-server) $(($(kills) - k))"
  m=$(psql_c -c "SELECT count(*) || ' (not blocked: ' || count(*) FILTER (WHERE queries > blocked) || ')' FROM cyber_sentinel_ai.retro_hits WHERE threat_type = 'warning list of CERT Polska'")
  read -r n late <<<"$r"
  ok F7 "$([[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -gt 50000 ] && [ "$late" -lt 500 ] && [ "$c" = 2 ] && [ "$h" = "true 0" ] && echo 1)" "stored $n, new in the second run $late, good answers $c, n8n running, processes killed for memory: $h, runs ${t[*]}, matches $m"
  rm -f /tmp/t231.log
fi
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
