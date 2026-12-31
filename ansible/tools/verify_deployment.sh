#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — is this deployment healthy? (#85)
# ============================================================
# Read-only. Prints a Markdown report with the evidence for each check and
# writes it to .tmp/verification/ (git-ignored: the repository is public).
# Skill: .claude/skills/verify-deployment. Run by the user for prod.
#
#   ansible/tools/verify_deployment.sh dev|prod [--log <ansible output>]
#
# Each check is PASS, FAIL, or NOT RUN with the reason. Overall: FAIL if one
# failed, PARTIAL if one was not run, else PASS. Exit code 0 / 1 / 2.
#
#   ansible     last recap has no failed or unreachable host (needs --log)
#   containers  all running, healthy, not restarted since their start
#   images      every container runs the image pinned in images.yml
#   logs        no ERROR/FATAL/panic line in the last 15 minutes
#   resources   disk and memory below 85 %
#   database    schemas there, partition for today, nightly jobs without errors
#   dns         Pi-hole resolves example.org; queries reach the database
#   web         the four pages answer over HTTPS; certificates > 14 days
#   vault       initialised, unsealed
#   n8n         ready; failed executions of the last hour
#   ai          last verdict and its age (information on dev)
# ============================================================
set -uo pipefail
env="${1:-}"; log=""; [ "${2:-}" = --log ] && log="${3:-}"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
case "$env" in
  dev)  suffix=zima; app_inv=zima_app; dns_inv=zima_dns ;;
  prod) suffix=prod; app_inv=rpi5_app; dns_inv=rpi5_dns ;;
  *) echo "usage: $0 dev|prod [--log <file>]" >&2; exit 99 ;;
esac
addr() { sed -nE 's/^ansible_host:[[:space:]]*"?([^"[:space:]]+)"?.*/\1/p' "$repo/ansible/host_vars/$1/local.yml" 2>/dev/null; }
app=$(addr "$app_inv"); dns=$(addr "$dns_inv")
[ -n "$app" ] && [ -n "$dns" ] || { echo "No ansible_host for $app_inv / $dns_inv in host_vars/<host>/local.yml." >&2; exit 99; }
pins=$(sed -n '/^cs_images:/,/^[a-z]/p' "$repo/ansible/group_vars/all/images.yml" | sed -nE 's/.*"([^"]+@sha256:[0-9a-f]+)".*/\1/p' | tr '\n' ' ')
answer=$(dig +short +time=3 +tries=2 example.org @"$dns" 2>/dev/null)   # asked from this machine
dnsok=$([[ "$answer" =~ ^[0-9.]+ ]] && echo ' ')
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT

# Each line: check|PASS or FAIL or NOT RUN|evidence
common='
row() { printf "%s|%s|%s\n" "$1" "$2" "$(printf "%s" "$3" | tr "\n|" " /" | cut -c1-230)"; }
yes() { if [ "$2" = 1 ]; then row "$1" PASS "$3"; else row "$1" FAIL "$3"; fi; }
names=$(docker ps -a --format "{{.Names}}" | sort)
bad=$(for c in $names; do docker inspect -f "{{.Name}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}} restarts={{.RestartCount}}" $c; done | sed "s|^/||" | grep -vE " running (healthy|-) restarts=0$")
yes "containers $W" "$([ -n "$names" ] && [ -z "$bad" ] && echo 1)" "$(echo "$names" | wc -l | tr -d " ") containers; ${bad:-all running, healthy, no restarts}"
own=$(for c in $names; do i=$(docker inspect -f "{{.Config.Image}}" $c); case " $PINS " in *" $i "*) ;; *) case "$i" in *cyber-sentinel*) ;; *) echo "$c=$i";; esac;; esac; done)
yes "images $W" "$([ -z "$own" ] && echo 1)" "${own:-every registry image is the pinned one}"
err=$(for c in $names; do n=$(docker logs --since 15m $c 2>&1 | grep -cE "\b(ERROR|FATAL|PANIC|panic:)\b"); [ "$n" -gt 0 ] && echo "$c: $n"; done)
yes "logs $W" "$([ -z "$err" ] && echo 1)" "${err:-no error line in 15 minutes}"
disk=$(df --output=pcent / | tail -1 | tr -dc 0-9); mem=$(free | awk "/^Mem/{printf \"%d\", 100-100*\$7/\$2}")
yes "resources $W" "$([ "$disk" -lt 85 ] && [ "$mem" -lt 85 ] && echo 1)" "disk $disk %, memory $mem %"
'
run() { ssh -o BatchMode=yes -o ConnectTimeout=10 "hunter@$1" "W=$2 SUFFIX=$suffix DNSOK='$dnsok' PINS='$pins' DNS=$dns bash -s" > "$t/$2" 2> "$t/$2.err" || echo "$2 vm|NOT RUN|$(tail -1 "$t/$2.err" | tr '|' '/' | cut -c1-150)" >> "$t/$2"; }

{ echo "$common"; cat <<'REMOTE'
exit 0
REMOTE
} | run "$dns" dns &
{ echo "$common"; cat <<'REMOTE'
q() { docker exec postgres_db psql -U postgres -d cyber_intelligence -XqAtc "$1" 2>&1 </dev/null; }
r=$(q "SELECT count(*) FROM information_schema.schemata WHERE schema_name IN ('cyber_sentinel','cyber_sentinel_ai','cyber_sentinel_dw')")
p=$(q "SELECT count(*) FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE c.relkind = 'r' AND c.relname = 'dns_queries_p' || to_char(now(), 'YYYYMM')")
j=$(q "SELECT count(*) FROM (SELECT DISTINCT ON (jobid) status FROM cron.job_run_details ORDER BY jobid, start_time DESC) x WHERE status = 'failed'")
yes database "$([ "$r" = 3 ] && [ "$p" -ge 1 ] 2>/dev/null && [ "$j" = 0 ] && echo 1)" "schemas $r/3, partitions of this month $p, jobs whose last run failed: $j"
n=$(q "SELECT count(*) FROM cyber_sentinel.dns_queries WHERE \"timestamp\" > now() - interval '24 hours'")
[ -n "$DNSOK" ] && [ "$n" -gt 0 ] 2>/dev/null && ok=1 || ok=
yes dns "$ok" "example.org $([ -n "$DNSOK" ] || echo 'not ')answered; queries stored in 24 h: $n"
w=""; bad=0
for s in pihole:/admin/ n8n:/healthz vault:/ui/ ai-config:/; do h=${s%%:*}; c=$(curl -sk --max-time 10 --resolve "$h.$SUFFIX:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$h.$SUFFIX${s#*:}")
  d=$(echo | openssl s_client -connect 127.0.0.1:443 -servername "$h.$SUFFIX" 2>/dev/null | openssl x509 -noout -checkend 1209600 >/dev/null 2>&1 && echo ok || echo expiring)
  case "$c" in 2??|3??) ;; *) bad=1;; esac; [ $d = ok ] || bad=1; w="$w $h $c cert $d;"; done
yes web "$([ $bad = 0 ] && echo 1)" "$w"
v=$(curl -s --max-time 10 http://127.0.0.1:8200/v1/sys/health | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["initialized"],d["sealed"],d["version"])' 2>/dev/null)
yes vault "$([[ "$v" == "True False"* ]] && echo 1)" "initialised, sealed, version: ${v:-no answer}"
n=$(docker exec -i n8n-server node - 2>&1 <<'JS'
const lib = require('child_process').execSync("find /usr/local/lib/node_modules/n8n -type d -name sqlite3 -path '*node_modules/sqlite3' | head -1").toString().trim();
const d = new (require(lib).Database)('/home/node/.n8n/database.sqlite', 1);
d.all("SELECT (SELECT count(*) FROM workflow_entity WHERE active = 1) AS a, (SELECT count(*) FROM execution_entity WHERE status IN ('error','crashed') AND startedAt > datetime('now','-1 hour')) AS e", (x, r) => console.log(x ? x.message : r[0].a + ' ' + r[0].e));
JS
)
yes n8n "$([[ "$n" =~ ^[0-9]+\ 0$ ]] && echo 1)" "published workflows and failed executions of the last hour: $n"
l=$(q "SELECT to_char(max(analyzed_at), 'YYYY-MM-DD HH24:MI') || ', in 24 h: ' || count(*) FILTER (WHERE analyzed_at > now() - interval '24 hours') FROM cyber_sentinel.ai_analysis_results")
if [ "$SUFFIX" = prod ]; then yes ai "$([[ "$l" == *', in 24 h: '* && "$l" != *': 0' ]] && echo 1)" "last verdict $l"
else row ai "NOT RUN" "workflows are unpublished on dev; last verdict $l"; fi
exit 0
REMOTE
} | run "$app" app &
wait
if [ -n "$log" ] && [ -r "$log" ]; then
  bad=$(grep -E 'unreachable=[1-9]|failed=[1-9]' "$log" | head -2 | tr -s ' ' | tr '\n' ' '); n=$(grep -c 'unreachable=' "$log")
  if [ "$n" -gt 0 ] && [ -z "$bad" ]; then echo "ansible|PASS|$n host recaps, none failed or unreachable"; else echo "ansible|FAIL|${bad:-no recap in the log}"; fi
else echo "ansible|NOT RUN|no output of the deploy given (--log)"; fi > "$t/ansible"

all=$(cat "$t/ansible" "$t/dns" "$t/app")
status=PASS; code=0
[[ "$all" == *'|NOT RUN|'* ]] && { status=PARTIAL; code=2; }
[[ "$all" == *'|FAIL|'* ]] && { status=FAIL; code=1; }
out="$repo/.tmp/verification"; mkdir -p "$out"; f="$out/$(date '+%Y-%m-%d_%H%M')-$env.md"
{
  echo "---"; echo "environment: $env"; echo "date: $(date '+%Y-%m-%d %H:%M %Z')"
  echo "commit: $(git -C "$repo" rev-parse --short HEAD)$([ -n "$(git -C "$repo" status --porcelain)" ] && echo ' + uncommitted changes')"
  echo "branch: $(git -C "$repo" rev-parse --abbrev-ref HEAD)"; echo "status: $status"; echo "reviewed_by:"; echo "---"; echo
  echo "| Check | Result | Evidence |"; echo "|---|---|---|"
  # The report may be pasted into a public pull request: no addresses, MACs or tokens.
  echo "$all" | awk -F'|' '{printf "| %s | %s | %s |\n", $1, $2, $3}' \
    | sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<ip>/g; s/([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}/<mac>/g; s/hvs\.[A-Za-z0-9_-]+/<token>/g'
} | tee "$f"
echo; echo "$status — ${f#"$repo"/}"; exit $code
