#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — the allow-list of n8n's way out, edited in the UI (#220)
# ============================================================
#   ansible/tools/test_egress_rules.sh dev
#
# Adds example.com and one name of the home network to the list and removes
# them again. Exit code = number of failed checks.
#   R1  n8n's role and the proxy's role can read the list, not change it; the
#       panel's role cannot mark an entry as built in or change its path
#   R2  an address added on the page works from n8n without a deploy, only with
#       the chosen method and path
#   R3  switched off it is refused again, switched on it works, deleted it is refused
#   R4  the page refuses an address, a home name, a wrong path, no method, and
#       deleting a built-in entry
#   R5  an allowed name that points into the home network is refused
#   R6  the proxy loses the database: the last list stays in use
#   R7  the change log names who did it
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== egress rules on dev — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
sql() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq -v ON_ERROR_STOP=1 -c "$1" </dev/null 2>&1; }
val() { grep -E "^$1=" ~/.env | cut -d= -f2- | tr -d "'\""; }
req() { docker exec n8n-server node -e '
const http=require("http"),tls=require("tls"),fs=require("fs");const [m,u]=process.argv.slice(1);const t=new URL(u);
const out=(x)=>{console.log(x);process.exit()};setTimeout(()=>out("timeout"),25000);
const p=new URL(process.env.HTTPS_PROXY);const c=http.request({host:p.hostname,port:p.port,method:"CONNECT",path:t.hostname+":443"});
c.on("error",(e)=>out(e.code));c.on("connect",(r,s)=>{if(r.statusCode!==200)return out(r.statusCode);
const q=require("https").request({method:m,path:t.pathname,headers:{host:t.hostname},createConnection:()=>tls.connect({socket:s,servername:t.hostname,ca:fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS)})},(a)=>out(a.statusCode));
q.on("error",(e)=>out(e.code));q.end()});c.end()' "$1" "$2" </dev/null; }
# post <action> <field=value>... [-- <action> ...]: forms on the page, one line with the messages for each
post() { docker exec -i ai-config-ui python - "$@" <<'PY' 2>/dev/null | grep '^> ' | cut -c3-
import html, re, sys
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = "test-user"; s["csrf"] = "t"
m.USERS.setdefault("test-user", next(iter(m.USERS.values())))
args = sys.argv[1:] + ["--"]
while args:
    i = args.index("--")
    data = {"_csrf": "t", "action": args[0]}
    for a in args[1:i]:
        k, v = a.split("=", 1)
        data.setdefault(k, []).append(v)
    args = args[i + 1:]
    t = c.post("/internet-access", data=data, follow_redirects=True).get_data(as_text=True)
    print("> " + (" ".join(html.unescape(x).strip() for x in re.findall(r'class="flash[^>]*>(.*?)<', t, re.S)) or "no message"))
PY
}
home=$(docker exec nginx-proxy sh -c 'grep -rhoE "server_name +n8n\.[a-z0-9.-]+" /etc/nginx | head -1' </dev/null | awk '{print $2}')
t0=$(date -u '+%Y-%m-%d %H:%M:%S+00')
cleanup() {
  sql "ALTER ROLE egress_writer LOGIN; DELETE FROM cyber_sentinel_ai.egress_rules WHERE host IN ('example.com', '$home') AND NOT built_in" >/dev/null
  sql "DELETE FROM cyber_sentinel_ai.egress_log WHERE at >= '$t0' AND host IN ('example.com', '$home')" >/dev/null
}
trap cleanup EXIT
n=$(val POSTGRES_USER); u=$(docker exec ai-config-ui printenv AI_UI_DB_USER </dev/null); T=cyber_sentinel_ai.egress_rules

r=$(sql "SELECT concat_ws(',', has_table_privilege('$n','$T','SELECT'), has_table_privilege('$n','$T','INSERT,UPDATE,DELETE,TRUNCATE'), has_any_column_privilege('$n','$T','INSERT,UPDATE'), has_table_privilege('egress_writer','$T','SELECT'), has_any_column_privilege('egress_writer','$T','INSERT,UPDATE'), has_column_privilege('$u','$T','built_in','INSERT,UPDATE'), has_column_privilege('$u','$T','paths','UPDATE'))")
ok R1 "$([ "$r" = "t,f,f,t,f,f,f" ] && echo 1)" "rights: ${r:0:90}"
a=$(req GET https://example.com/); m=$(post add host=example.com methods=GET paths=/ purpose=test); sleep 7
b=$(req GET https://example.com/); c=$(req POST https://example.com/)
post delete host=example.com -- add host=https://example.com/x methods=GET paths=/only/ purpose=test >/dev/null; sleep 7; d=$(req GET https://example.com/)
ok R2 "$([ "$a" = 403 ] && [ "$b" = 200 ] && [ "$c" = 403 ] && [ "$d" = 403 ] && echo 1)" "before $a, added $b, POST $c, other path $d; $m"
post delete host=example.com -- add host=example.com methods=GET paths=/ purpose=test -- off host=example.com >/dev/null; sleep 7
a=$(req GET https://example.com/); post on host=example.com >/dev/null; sleep 7; b=$(req GET https://example.com/)
ok R3a "$([ "$a" = 403 ] && [ "$b" = 200 ] && echo 1)" "off $a, on $b"
x=$(post delete host=crt.sh -- add host=192.0.2.1 methods=GET paths=/ purpose=test -- add host=nas.local methods=GET paths=/ purpose=test \
  -- add host=a.example.net methods=GET paths=x purpose=test -- add host=a.example.net methods=GET paths=/../x purpose=test -- add host=a.example.net paths=/ purpose=test)
good=$(grep -c 'may reach' <<<"$x")
k=$(sql "SELECT count(*) FROM $T WHERE host IN ('crt.sh')"); s=$(sql "SELECT count(*) FROM $T WHERE host IN ('192.0.2.1','nas.local','a.example.net')")
ok R4 "$([ "$good$k$s" = 010 ] && echo 1)" "$(cut -c1-50 <<<"$x" | paste -sd"|" -)"
post add "host=$home" methods=GET paths=/ purpose=test >/dev/null; sleep 7; a=$(req GET "https://$home/"); sleep 2
r=$(sql "SELECT string_agg(DISTINCT denied, ',') FROM cyber_sentinel_ai.egress_log WHERE at >= '$t0' AND host = '$home'")
ok R5 "$([ -n "$home" ] && [ "$a" = 403 ] && [ "$r" = "private address" ] && echo 1)" "name of the home network: $a, reason: ${r:-none}"
sql "ALTER ROLE egress_writer NOLOGIN; SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'egress_writer'" >/dev/null; sleep 7
a=$(req GET https://example.com/); b=$(req GET https://example.org/); sql "ALTER ROLE egress_writer LOGIN" >/dev/null; sleep 8
c=$(docker logs --since 40s egress 2>&1 | grep -c 'allow-list not readable')
ok R6 "$([ "$a" = 200 ] && [ "$b" = 403 ] && [ "$c" -ge 1 ] && echo 1)" "without the database: allowed $a, other $b"
post delete host=example.com >/dev/null; sleep 7; a=$(req GET https://example.com/)
ok R3b "$([ "$a" = 403 ] && echo 1)" "deleted $a"
r=$(sql "SELECT string_agg(DISTINCT operation, ',' ORDER BY operation) FROM cyber_sentinel_ai.config_change_log WHERE table_name = '$T' AND actor = 'test-user' AND changed_at > now() - interval '5 minutes'")
ok R7 "$([ "$r" = "DELETE,INSERT,UPDATE" ] && echo 1)" "change log: ${r:0:60}"
sql "DELETE FROM cyber_sentinel_ai.egress_log WHERE at >= '$t0' AND host = 'example.org' AND denied IS NOT NULL" >/dev/null
[ "$failed" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
