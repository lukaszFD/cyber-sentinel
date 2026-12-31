#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #168 (Prometheus, node_exporter,
# Portainer and the browser sandbox containers leave the stack)
# ============================================================
#   ansible/tools/test_retired_services.sh dev
#
# Read-only, except one DNS lookup of example.org through the host's
# Pi-hole and, while the old containers still exist (baseline), a file with
# the sandbox row counts for R6: /var/tmp/cs_retired_r6 on the host.
# Root checks go through Ansible (become), like test_tls_pki.sh.
#
# Checks (exit code = number of failed checks)
#   R1  none of the seven containers exists, running or stopped
#   R2  sandbox networks, the prometheus_data volume and the images of the
#       retired services are gone
#   R3  no sandbox-reset / SMART metrics cron or script, no retired
#       directories; the certificate metrics (cs_tls.prom) are still there
#   R4  no vhost, certificate or renewal entry for the retired names;
#       nginx -t passes; Pi-hole, n8n, Vault and AI Config answer over HTTPS
#   R5  every remaining container runs (healthy where it has a healthcheck)
#       and a DNS query made now reaches cyber_sentinel.dns_queries
#   R6  sandbox data kept: no table of cyber_sentinel_sandbox has fewer rows
#       than at the baseline; the ingest role can no longer log in
#
# Baseline (before #168): R1-R4 and R6 (login) FAIL, R5 PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP; suffix=$DEV_SUFFIX; inv=$DEV_APP_INV ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
ansible_dir="$(cd "$(dirname "$0")/.." && pwd)"
ansible_bin="$HOME/ansible_mac_venv/bin/ansible"
[ -x "$ansible_bin" ] || ansible_bin=ansible

echo "== #168 retired services test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S'), $(git -C "$ansible_dir" rev-parse --short HEAD)"

read -r -d '' ROOT_CMD <<'EOS'
echo ROOT_BEGIN
crontab -l 2>/dev/null | grep -E "sandbox-reset|collect_hardware_metrics" | sed "s/^/left cron: /"
for p in /usr/local/bin/sandbox-reset /opt/cyber-sentinel/monitoring/collect_hardware_metrics.sh /opt/cyber-sentinel/monitoring/textfile_collector/hardware.prom /home/hunter/portainer_data /home/hunter/config/prometheus /home/hunter/config/sandbox /home/hunter/sandbox_log_processor; do
  test -e "$p" && echo "left path: $p"
done
test -s /opt/cyber-sentinel/monitoring/textfile_collector/cs_tls.prom || echo "missing cs_tls.prom"
grep -qE "\"(portainer|sandbox|sandbox_dns)\"" /etc/cyber-sentinel/pki-renew.json && echo "left renewal: retired names in pki-renew.json"
echo ROOT_END
EOS
root_out=$(cd "$ansible_dir" && ANSIBLE_NOCOLOR=1 "$ansible_bin" -i hosts.ini "$inv" -b -m ansible.builtin.shell -a "$ROOT_CMD" 2>&1)
if echo "$root_out" | grep -q ROOT_END; then
  left=$(echo "$root_out" | sed -n '/ROOT_BEGIN/,/ROOT_END/p' | sed '1d;$d')
else
  left="root checks did not run"
fi
left_b64=$(printf '%s' "$left" | base64 | tr -d '\n')

# The DNS VM is a host of its own: container states are read there.
dns_st=$(ssh -o BatchMode=yes "$DEV_DNS" 'for c in unbound pihole dns_log_processor; do echo "$c=$(docker inspect -f "{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}" $c 2>/dev/null || echo missing)"; done' | tr '\n' ',')
ssh -o BatchMode=yes "$host" SUFFIX="$suffix" LEFT="$left_b64" DNS="$DEV_DNS_ADDR" DNS_ST="$dns_st" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
c() { curl -sk --max-time 10 --resolve "$1.$SUFFIX:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$1.$SUFFIX$2"; }
q() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq 2>/dev/null; }
left=$(printf '%s' "$LEFT" | base64 -d)

retired="prometheus node_exporter portainer sandbox-browser sandbox-mitmproxy sandbox-pihole sandbox_log_processor"
found=""
for n in $retired; do docker inspect "$n" >/dev/null 2>&1 && found="$found $n"; done
ok R1 "$([ -z "$found" ] && echo 1)" "retired containers left:${found:- none}"

nets=$(docker network ls --format '{{.Name}}' | grep -E '^cyber-sentinel_sandbox_' | tr '\n' ' ')
vols=$(docker volume ls -q | grep -E '^cyber-sentinel_prometheus_data$' | tr '\n' ' ')
imgs=$(docker image ls --format '{{.Repository}}' | grep -E '^(prom/prometheus|quay.io/prometheus/node-exporter|portainer/portainer-ce|lscr.io/linuxserver/ungoogled-chromium|mitmproxy/mitmproxy|cyber-sentinel-sandbox_log_processor)$' | sort -u | tr '\n' ' ')
ok R2 "$([ -z "$nets$vols$imgs" ] && echo 1)" "left networks: ${nets:-none}; volumes: ${vols:-none}; images: ${imgs:-none}"

r3=$(echo "$left" | grep -v '^left renewal' | grep . | tr '\n' ';')
ok R3 "$([ -z "$r3" ] && echo 1)" "${r3:-no retired cron, script or directory; cs_tls.prom kept}"

files=$(ls ~/config/nginx/conf.d ~/config/nginx/certs | grep -E '^(portainer|sandbox|sandbox_dns)\.' | tr '\n' ' ')
ren=$(echo "$left" | grep '^left renewal')
nt=$(docker exec nginx-proxy nginx -t >/dev/null 2>&1 && echo ok || echo failed)
codes="pihole=$(c pihole /admin/) n8n=$(c n8n /healthz) vault=$(c vault /ui/) ai-config=$(c ai-config /login)"
bad=$(echo "$codes" | grep -Eo '[a-z0-9-]+=(000|4[0-9][0-9]|5[0-9][0-9])')
ok R4 "$([ -z "$files$ren$bad" ] && [ "$nt" = ok ] && echo 1)" "left files: ${files:-none}; ${ren:-renewal list clean}; nginx -t $nt; $codes"

bad=""; n=0
for ctr in unbound pihole dns_log_processor n8n-server postgres_db ai-config-ui pihole-gateway vault-gateway nginx-proxy; do
  st=$(echo "$DNS_ST" | tr ',' '\n' | sed -n "s/^$ctr=//p")
  [ -n "$st" ] || st=$(docker inspect -f '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}' "$ctr" 2>/dev/null || echo missing)
  case "$st" in running/healthy|running/-) n=$((n+1));; *) bad="$bad $ctr($st)";; esac
done
t0=$(echo "SELECT to_char(localtimestamp - interval '5 seconds', 'YYYY-MM-DD HH24:MI:SS');" | q)
dig +short +time=3 +tries=1 @"$DNS" example.org >/dev/null 2>&1
rows=0
for _ in $(seq 1 15); do
  rows=$(echo "SELECT count(*) FROM cyber_sentinel.dns_queries WHERE domain = 'example.org' AND created_at >= '$t0';" | q)
  [ "${rows:-0}" -gt 0 ] 2>/dev/null && break
  sleep 2
done
ok R5 "$([ -z "$bad" ] && [ "${rows:-0}" -gt 0 ] 2>/dev/null && echo 1)" "$n/9 containers up; problems:${bad:- none}; example.org rows since $t0: ${rows:-?}"

counts=$(for t in url_events dns_queries observables observable_checks; do echo "SELECT '$t=' || count(*) FROM cyber_sentinel_sandbox.$t;" | q; done | tr '\n' ' ')
f=/var/tmp/cs_retired_r6
[ -n "$found" ] && [ ! -e "$f" ] && echo "$counts" > "$f"
base=$(cat "$f" 2>/dev/null)
less=""
for kv in $base; do
  now=$(echo "$counts" | tr ' ' '\n' | sed -n "s/^${kv%%=*}=//p")
  [ "${now:--1}" -ge "${kv#*=}" ] || less="$less ${kv%%=*}(${kv#*=}->${now:-?})"
done
login=$(echo "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'sandbox_ingest';" | q)
ok R6 "$([ -n "$counts" ] && [ -z "$less" ] && [ "$login" != t ] && echo 1)" "rows now: ${counts}; baseline: ${base:-none on this host}; fewer:${less:- none}; ingest role login: ${login:-no role}"

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
