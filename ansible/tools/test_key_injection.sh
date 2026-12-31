#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — n8n has no API keys, egress adds them (#147)
# ============================================================
#   ansible/tools/test_key_injection.sh dev            no Gemini request
#   ansible/tools/test_key_injection.sh dev --gemini   plus one Gemini request
#
# Prints no key. Exit code = number of failed checks.
#   J1  Vault gives n8n's token no API key, not even in an old version
#   J2  no key in n8n's credentials or environment
#   J3  the placeholder works with every provider
#   J4  a wrong key is refused by the provider: J3 worked because of egress
#   J5  no key in egress_log or in the log of the container
#   J6  (--gemini) the Gemini key is added too
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev [--gemini]" >&2; exit 99 ;;
esac
echo "== key injection on dev — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$DEV_APP" bash -s -- "${2:-none}" <<'REMOTE'
set -uo pipefail
gemini="$1"; failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
val() { grep -E "^$1=" ~/.env | cut -d= -f2- | sed "s/^'//;s/'\$//"; }
keys=$(mktemp); chmod 600 "$keys"; trap 'rm -f "$keys"' EXIT
for k in VIRUSTOTAL ABUSECH URLSCAN GEMINI GITHUB; do val "EGRESS_KEY_$k"; done | grep . > "$keys"
# On a version without injection .env has only these two.
[ -s "$keys" ] || { val AI_UI_VT_API_KEY; val AI_UI_ABUSE_API_KEY; } | grep . > "$keys"
found() { grep -oFf "$keys" | sort -u | wc -l | tr -d ' '; }
n=$(docker exec -e N8N_RUNNERS_BROKER_PORT=5691 n8n-server sh -c '
  n8n export:credentials --all --decrypted --output=/run/n8n/c.json >/dev/null 2>&1; node -e "
  const c=JSON.parse(require(\"fs\").readFileSync(\"/run/n8n/c.json\",\"utf8\")).find(x=>x.type===\"hashiCorpVaultApi\").data;
  (async()=>{for(const p of [\"virustotal\",\"abuse/api-key\",\"urlscanio/api-key\",\"github/blocklists\",\"gemini/home-network-guardian\"]){let v=0;do{
    const r=await fetch(c.url+\"/v1/secret/data/cyber-sentinel/api-keys/\"+p+\"?version=\"+v,{headers:{\"X-Vault-Token\":c.token}});const t=await r.text();console.log(r.status,t);
    if(v===0)v=JSON.parse(t).data?.metadata?.version??1;v--}while(v>0)}})()"
  rm -f /run/n8n/c.json' </dev/null 2>/dev/null > "$keys.v"; grep -c '^200' "$keys.v"; found < "$keys.v"; rm -f "$keys.v")
ok J1 "$([ "$(sed -n 1p <<<"$n")" -gt 0 ] && [ "$(sed -n 2p <<<"$n")" = 0 ] && echo 1)" "Vault answers read: $(sed -n 1p <<<"$n"), different keys in them: $(sed -n 2p <<<"$n")"
n=$({ docker exec -e N8N_RUNNERS_BROKER_PORT=5691 n8n-server sh -c 'n8n export:credentials --all --decrypted --output=/run/n8n/c.json >/dev/null 2>&1; cat /run/n8n/c.json; rm -f /run/n8n/c.json; env' </dev/null; docker inspect n8n-server; } 2>/dev/null | found)
ok J2 "$([ "$n" = 0 ] && echo 1)" "keys in n8n's credentials and environment: $n"
req() { docker exec n8n-server node -e '
const http=require("http"),tls=require("tls"),fs=require("fs");const [m,u,h,v,b]=process.argv.slice(1);const t=new URL(u);
const out=(x)=>{console.log(x);process.exit()};setTimeout(()=>out("timeout"),25000);
const p=new URL(process.env.HTTPS_PROXY);const c=http.request({host:p.hostname,port:p.port,method:"CONNECT",path:t.hostname+":443"});
c.on("error",(e)=>out(e.code));c.on("connect",(r,s)=>{if(r.statusCode!==200)return out(r.statusCode);
const q=require("https").request({method:m,path:t.pathname+t.search,headers:{host:t.hostname,"user-agent":"cyber-sentinel-test","content-type":"application/json","content-length":Buffer.byteLength(b||""),[h]:v},createConnection:()=>tls.connect({socket:s,servername:t.hostname,ca:fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS)})},(a)=>out(a.statusCode));
q.on("error",(e)=>out(e.code));q.end(b)});c.end()' "$@" </dev/null; }
all() {   # $1 = the key n8n sends
  printf 'VirusTotal %s, ' "$(req GET "https://www.virustotal.com/api/v3/users/$1/overall_quotas" x-apikey "$1")"
  printf 'abuse.ch %s, ' "$(req POST https://threatfox-api.abuse.ch/api/v1/ Auth-Key "$1" '{"query":"search_ioc","search_term":"example.com"}')"
  printf 'urlscan.io %s, ' "$(req GET 'https://urlscan.io/api/v1/search/?size=1&q=domain:example.com' API-Key "$1")"
  printf 'GitHub %s' "$(req GET https://api.github.com/repos/lukaszFD/sentinel-blocklists/branches/main Authorization "Bearer $1")"; }
a=$(all injected-by-egress)
ok J3 "$([ "$a" = "VirusTotal 200, abuse.ch 200, urlscan.io 200, GitHub 200" ] && echo 1)" "placeholder: $a"
b=$(all not-a-key-0000)
ok J4 "$(grep -qE 'VirusTotal 40[13], abuse.ch 40[13], .*GitHub 401' <<<"$b" && echo 1)" "wrong key: $b"
if [ "$gemini" = --gemini ]; then
  g=$(req POST https://generativelanguage.googleapis.com/v1beta/models/gemini-embedding-001:embedContent x-goog-api-key injected-by-egress '{"content":{"parts":[{"text":"test"}]}}')
  ok J6 "$([ "$g" = 200 ] && echo 1)" "Gemini with the placeholder: $g"
fi
sleep 2
n=$({ docker logs egress; docker exec postgres_db psql -U postgres -d cyber_intelligence -XAtc "SELECT l::text FROM cyber_sentinel_ai.egress_log l" </dev/null; } 2>&1 | found)
ok J5 "$([ "$n" = 0 ] && echo 1)" "keys in egress_log and the container log: $n"
v=$(docker exec n8n-server sh -c 'cat /home/node/.n8n/database.sqlite*' </dev/null | grep -aoFf "$keys" | sort -u | wc -l | tr -d ' ')
echo "note: keys left in n8n's database (old runs, gone with new keys): $v"
[ "$failed" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
