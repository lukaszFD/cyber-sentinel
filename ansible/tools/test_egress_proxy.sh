#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — n8n reaches the internet only through egress (#83)
# ============================================================
#   ansible/tools/test_egress_proxy.sh dev
#
# Uses no quota of Gemini or VirusTotal. Exit code = number of failed checks.
#   E1  n8n has no direct way out, neither by name nor by address
#   E2  an address without a rule is refused (HTTP 403), also through the proxy
#   E3  an allowed host with another path or method is refused
#   E4  an allowed request works, and egress_log has it, without the query
#   E5  the refused requests are in egress_log with their reason
#   E6  n8n's role cannot change egress_log; egress_writer can only add rows
#   E7  Pi-hole, Vault, PostgreSQL and the mail server answer n8n
#   E8  n8n answers on the host's loopback and behind Nginx
#   E9  a refused request is due as a health alert
#   E10 n8n itself asks for nothing that is refused
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== egress proxy on dev — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
sql() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1 -c "$1" </dev/null 2>&1; }
# node in the n8n container: the same proxy variables and certificate as n8n
tcp() { docker exec n8n-server node -e 'const s=require("net").connect({host:process.argv[1],port:+process.argv[2],timeout:5000});s.on("connect",()=>{console.log("open");process.exit()});for(const e of ["error","timeout"])s.on(e,()=>{console.log("closed");process.exit()})' "$1" "$2" </dev/null; }
req() { docker exec n8n-server node -e '
const http=require("http"),tls=require("tls"),fs=require("fs");const [m,u]=process.argv.slice(1);const t=new URL(u);
const out=(x)=>{console.log(x);process.exit()};setTimeout(()=>out("timeout"),25000);
if(!process.env.HTTPS_PROXY)out("no proxy");const p=new URL(process.env.HTTPS_PROXY);
const c=http.request({host:p.hostname,port:p.port,method:"CONNECT",path:t.hostname+":443"});
c.on("error",(e)=>out(e.code));c.on("connect",(r,s)=>{if(r.statusCode!==200)return out(r.statusCode);
const q=require("https").request({method:m,path:t.pathname+t.search,headers:{host:t.hostname},createConnection:()=>tls.connect({socket:s,servername:t.hostname,ca:fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS)})},(a)=>out(a.statusCode));
q.on("error",(e)=>out(e.code));q.end()});c.end()' "$1" "$2" </dev/null; }

a=$(tcp example.com 443); b=$(tcp 1.1.1.1 443)
ok E1 "$([ "$a$b" = closedclosed ] && echo 1)" "direct: name $a, address $b"
t0=$(date -u '+%Y-%m-%d %H:%M:%S+00')
a=$(req GET 'https://example.com/?secret=CSTEST')
ok E2 "$([ "$a" = 403 ] && echo 1)" "example.com through the proxy: $a"
a=$(req GET 'https://api.github.com/user?secret=CSTEST'); b=$(req POST 'https://crt.sh/cstest')
ok E3 "$([ "$a" = 403 ] && [ "$b" = 403 ] && echo 1)" "other path: $a, other method: $b"
a=$(req GET 'https://internetdb.shodan.io/1.1.1.1?secret=CSTEST'); sleep 3
n=$(sql "SELECT count(*) FROM cyber_sentinel_ai.egress_log WHERE at >= '$t0' AND host='internetdb.shodan.io' AND path='/1.1.1.1' AND provider='shodan' AND denied IS NULL AND status=$( [[ $a =~ ^[0-9]+$ ]] && echo "$a" || echo 0)")
k=$(sql "SELECT count(*) FROM cyber_sentinel_ai.egress_log l WHERE at >= '$t0' AND l::text LIKE '%CSTEST%'")
ok E4 "$([ "$a" = 200 ] && [ "$n" = 1 ] && [ "$k" = 0 ] && echo 1)" "allowed: HTTP $a, rows: ${n:0:60}, rows with the query: ${k:0:60}"
r=$(sql "SELECT string_agg(DISTINCT host||'='||denied, ' ' ORDER BY host||'='||denied) FROM cyber_sentinel_ai.egress_log WHERE at >= '$t0' AND denied IS NOT NULL AND host IN ('example.com','api.github.com','crt.sh')")
ok E5 "$([ "$r" = "api.github.com=path crt.sh=method example.com=host" ] && echo 1)" "refused: ${r:0:90}"
u=$(docker exec n8n-server true </dev/null; grep -E '^POSTGRES_USER=' ~/.env | cut -d= -f2- | tr -d "'\"")
r=$(sql "SELECT concat_ws(',', has_table_privilege('$u','cyber_sentinel_ai.egress_log','SELECT'), has_table_privilege('$u','cyber_sentinel_ai.egress_log','INSERT,UPDATE,DELETE'), has_table_privilege('egress_writer','cyber_sentinel_ai.egress_log','INSERT'), has_table_privilege('egress_writer','cyber_sentinel_ai.egress_log','SELECT,UPDATE,DELETE'), has_table_privilege('egress_writer','cyber_sentinel.dns_queries','SELECT'))")
ok E6 "$([ "$r" = "t,f,t,f,f" ] && echo 1)" "rights: ${r:0:90}"
r="$(tcp pihole 80) $(tcp hashicorp_vault 8200) $(tcp postgres_db 5432) $(tcp smtp.gmail.com 465)"
v=$(docker exec -e N8N_RUNNERS_BROKER_PORT=5691 n8n-server sh -c 'n8n export:credentials --id=1QU8HZJWvrIPg75B --decrypted --output=/run/n8n/c.json >/dev/null 2>&1; node -p "JSON.parse(require(\"fs\").readFileSync(\"/run/n8n/c.json\",\"utf8\"))[0].data.url"; rm -f /run/n8n/c.json' </dev/null 2>/dev/null)  # gitleaks:allow (an id, not a key)
m=$(docker exec n8n-server node -e 'const s=require("tls").connect({host:"smtp.gmail.com",port:465,servername:"smtp.gmail.com",timeout:9000});s.on("data",(d)=>{console.log((s.authorized?"trusted ":"untrusted ")+s.getPeerCertificate().subject.CN+" "+String(d).slice(0,3));process.exit()});for(const e of ["error","timeout"])s.on(e,(x)=>{console.log("no answer");process.exit()})' </dev/null)
ok E7 "$([ "$r" = "open open open open" ] && [ "$m" = "trusted smtp.gmail.com 220" ] && [ "$v" = http://hashicorp_vault:8200 ] && echo 1)" "Pi-hole, Vault, PostgreSQL, mail: $r; certificate of the mail server: $m; Vault address in n8n: ${v:-none}"
a=$(curl -s -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:5678/healthz)
b=$(docker exec nginx-proxy curl -s -m 10 -o /dev/null -w '%{http_code}' http://n8n-server:5678/healthz </dev/null)
ok E8 "$([ "$a" = 200 ] && [ "$b" = 200 ] && echo 1)" "loopback: $a, from Nginx: $b"
r=$(sql "BEGIN; DELETE FROM cyber_sentinel_ai.health_alert_log WHERE check_name='egress_denied'; SELECT detail FROM cyber_sentinel_ai.health_alerts_due() WHERE check_name='egress_denied'; ROLLBACK;")
ok E9 "$(grep -q 'refused: .*example.com' <<<"$r" && echo 1)" "alert: ${r:0:110}"
# The refused requests of this test must not end up in tonight's e-mail.
sql "DELETE FROM cyber_sentinel_ai.egress_log WHERE at >= '$t0' AND host IN ('example.com','api.github.com','crt.sh') AND denied IS NOT NULL" >/dev/null
r=$(sql "SELECT string_agg(DISTINCT host, ' ') FROM cyber_sentinel_ai.egress_log WHERE denied IS NOT NULL AND at > (SELECT max(x) FROM (VALUES ('$(docker inspect -f '{{.State.StartedAt}}' n8n-server)'::timestamptz)) v(x))")
ok E10 "$([ -z "$r" ] && echo 1)" "refused since n8n started, apart from this test: ${r:-none}"
[ "$failed" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
