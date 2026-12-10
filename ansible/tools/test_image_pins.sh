#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for a bump of the pinned registry
# images (ansible/group_vars/all/images.yml, cs_images.*)
# ============================================================
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_image_pins.sh dev
#   ansible/tools/test_image_pins.sh uat
#
# Read-only, except one DNS lookup of example.org through the host's
# Pi-hole.
#
# Checks (exit code = number of failed checks)
#   P1  every running container uses exactly the image pinned in
#       images.yml of the checked-out tree (tag + digest)
#   F1  every stack container is running; those with a healthcheck are
#       healthy; none restarted since the start (RestartCount = 0)
#   F2  DNS: Pi-hole -> Unbound resolves example.org
#   F3  Nginx (TLS) answers for every proxied service: Pi-hole admin,
#       n8n (/healthz 200, /rest/login 401), Portainer, Vault, AI Config,
#       sandbox, sandbox DNS
#   F4  Vault is unsealed and active (/v1/sys/health = 200 through Nginx)
#   F5  Prometheus: every scrape target is up
#   F6  n8n: Failure Guard is published (active) after the upgrade
#
# Baseline (old pins): P1 FAIL (running images differ from the new pins).
# F checks must pass before AND after (no regression).
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) host=dev; suffix=local ;;
  uat) host=uat; suffix=uat ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

repo="$(cd "$(dirname "$0")/../.." && pwd)"
pins=$(sed -n '/^cs_images:/,/^[a-z]/p' "$repo/ansible/group_vars/all/images.yml" \
       | sed -nE 's/^  ([a-z0-9_]+): +"([^"]+@sha256:[0-9a-f]+)".*/\1=\2/p' | tr '\n' ' ')

echo "== Image pin test on $env ($host) — $(date '+%Y-%m-%d %H:%M:%S'), $(git -C "$repo" rev-parse --abbrev-ref HEAD) @ $(git -C "$repo" rev-parse --short HEAD)"

ssh -o BatchMode=yes "$host" SUFFIX="$suffix" PINS="\"$pins\"" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
c() { curl -sk --max-time 10 --resolve "$1.$SUFFIX:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$1.$SUFFIX$2"; }

# key in images.yml -> container(s)
declare -A map=( [unbound]="unbound" [pihole]="pihole sandbox-pihole" [n8n]="n8n-server"
                 [vault]="hashicorp_vault" [prometheus]="prometheus" [node_exporter]="node_exporter"
                 [portainer]="portainer" [sandbox_browser]="sandbox-browser"
                 [mitmproxy]="sandbox-mitmproxy" [nginx]="nginx-proxy" )
bad=""; n=0
for kv in $PINS; do
  key=${kv%%=*}; ref=${kv#*=}
  for ctr in ${map[$key]:-}; do
    n=$((n+1))
    run=$(docker inspect -f '{{.Config.Image}}' "$ctr" 2>/dev/null || echo missing)
    [ "$run" = "$ref" ] || bad="$bad $ctr(${run##*:}->${ref%@*})"
  done
done
ok P1 "$([ -z "$bad" ] && [ "$n" -ge 11 ] && echo 1)" "$n containers on the pinned image; differing:${bad:- none}"

bad=""
for ctr in $(docker ps -a --filter label=com.docker.compose.project=cyber-sentinel --format '{{.Names}}') nginx-proxy; do
  st=$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}} {{.RestartCount}}' "$ctr" 2>/dev/null || echo "missing - -")
  set -- $st
  { [ "$1" = running ] && { [ "$2" = healthy ] || [ "$2" = - ]; } && [ "$3" = 0 ]; } || bad="$bad $ctr($st)"
done
ok F1 "$([ -z "$bad" ] && echo 1)" "containers running/healthy, no restarts; problems:${bad:- none}"

a=$(dig +short +time=3 +tries=2 @127.0.0.1 example.org A 2>/dev/null | grep -Ec '^[0-9.]+$')
ok F2 "$([ "${a:-0}" -gt 0 ] && echo 1)" "example.org via Pi-hole -> Unbound: ${a:-0} A record(s)"

r="pihole/admin/=$(c pihole /admin/) n8n/healthz=$(c n8n /healthz) n8n/rest/login=$(c n8n /rest/login) portainer=$(c portainer /) vault=$(c vault /ui/) ai-config/login=$(c ai-config /login) sandbox=$(c sandbox /) sandbox-dns/admin/=$(c sandbox-dns /admin/)"
ok F3 "$(echo "$r" | grep -Eq '=(000|404|5[0-9][0-9])( |$)' || { echo "$r" | grep -q 'n8n/healthz=200' && echo "$r" | grep -q 'n8n/rest/login=401' && echo 1; })" "$r"

v=$(c vault /v1/sys/health)
ok F4 "$([ "$v" = 200 ] && echo 1)" "Vault /v1/sys/health = $v (200 = unsealed, active)"

t=$(docker exec prometheus wget -qO- http://127.0.0.1:9090/api/v1/targets 2>/dev/null \
    | python3 -c 'import json,sys; a=json.load(sys.stdin)["data"]["activeTargets"]; up=sum(x["health"]=="up" for x in a); print(f"{up}/{len(a)}", " ".join(x["labels"].get("job","?") for x in a if x["health"]!="up"))' 2>/dev/null || echo "?/? query failed")
set -- $t
ok F5 "$(echo "$1" | awk -F/ '$1==$2 && $2>0 {print 1}')" "Prometheus targets up: $t"

fg=$(docker exec n8n-server n8n list:workflow --active=true 2>/dev/null | grep -c 'FailureGuard0001' || true)
ok F6 "$([ "${fg:-0}" -ge 1 ] && echo 1)" "n8n Failure Guard active: $([ "${fg:-0}" -ge 1 ] && echo yes || echo no)"

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
