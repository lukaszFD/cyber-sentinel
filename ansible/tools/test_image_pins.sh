#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for a bump of the pinned registry
# images (ansible/group_vars/all/images.yml, cs_images.*)
# ============================================================
# Run from the control machine against dev (never prod):
#
#   ansible/tools/test_image_pins.sh dev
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
#       n8n (/healthz 200, /rest/login 401), Vault, AI Config
#   F4  Vault is unsealed and active (/v1/sys/health = 200 through Nginx)
#   (F5 checked Prometheus, removed in v2.7.0, #168)
#   F6  n8n: Failure Guard is imported (dev keeps its workflows unpublished)
#
# Baseline (old pins): P1 FAIL (running images differ from the new pins).
# F checks must pass before AND after (no regression).
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP; suffix=$DEV_SUFFIX ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

repo="$(cd "$(dirname "$0")/../.." && pwd)"
pins=$(sed -n '/^cs_images:/,/^[a-z]/p' "$repo/ansible/group_vars/all/images.yml" \
       | sed -nE 's/^  ([a-z0-9_]+): +"([^"]+@sha256:[0-9a-f]+)".*/\1=\2/p' | tr '\n' ' ')

echo "== Image pin test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S'), $(git -C "$repo" rev-parse --abbrev-ref HEAD) @ $(git -C "$repo" rev-parse --short HEAD)"

# The DNS VM is a host of its own: its containers are read there.
dns_ctr=$(ssh -o BatchMode=yes "$DEV_DNS" 'for c in unbound pihole dns_log_processor; do docker inspect -f "{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}|{{.RestartCount}}" $c 2>/dev/null || echo "/$c|missing|missing|-|-"; done' | sed 's|^/||' | base64 | tr -d '\n')
ssh -o BatchMode=yes "$host" SUFFIX="$suffix" DNS="$DEV_DNS_ADDR" DNS_CTR="$dns_ctr" PINS="\"$pins\"" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
c() { curl -sk --max-time 10 --resolve "$1.$SUFFIX:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$1.$SUFFIX$2"; }

dns_ctr=$(printf '%s' "$DNS_CTR" | base64 -d)

# key in images.yml -> container(s)
ctrs() {
  case "$1" in
    unbound|pihole) echo "$1" ;;
    n8n)   echo n8n-server ;;
    nginx) echo "nginx-proxy pihole-gateway vault-gateway" ;;
  esac
}
bad=""; n=0
for kv in $PINS; do
  key=${kv%%=*}; ref=${kv#*=}
  for ctr in $(ctrs "$key"); do
    n=$((n+1))
    run=$(echo "$dns_ctr" | awk -F'|' -v c="$ctr" '$1 == c {print $2}')
    [ -n "$run" ] || run=$(docker inspect -f '{{.Config.Image}}' "$ctr" 2>/dev/null || echo missing)
    [ "$run" = "$ref" ] || bad="$bad $ctr(${run##*:}->${ref%@*})"
  done
done
ok P1 "$([ -z "$bad" ] && [ "$n" -ge 6 ] && echo 1)" "$n containers on the pinned image; differing:${bad:- none}"

bad=""
for ctr in $(docker ps -a --filter label=com.docker.compose.project=cyber-sentinel --format '{{.Names}}') nginx-proxy; do
  st=$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}} {{.RestartCount}}' "$ctr" 2>/dev/null || echo "missing - -")
  set -- $st
  { [ "$1" = running ] && { [ "$2" = healthy ] || [ "$2" = - ]; } && [ "$3" = 0 ]; } || bad="$bad $ctr($st)"
done
while IFS='|' read -r ctr _ st hl rc; do
  { [ "$st" = running ] && { [ "$hl" = healthy ] || [ "$hl" = - ]; } && [ "$rc" = 0 ]; } || bad="$bad $ctr($st $hl $rc)"
done <<<"$dns_ctr"
ok F1 "$([ -z "$bad" ] && echo 1)" "containers running/healthy, no restarts; problems:${bad:- none}"

a=$(dig +short +time=3 +tries=2 @"$DNS" example.org A 2>/dev/null | grep -Ec '^[0-9.]+$')
ok F2 "$([ "${a:-0}" -gt 0 ] && echo 1)" "example.org via Pi-hole -> Unbound: ${a:-0} A record(s)"

r="pihole/admin/=$(c pihole /admin/) n8n/healthz=$(c n8n /healthz) n8n/rest/login=$(c n8n /rest/login) vault=$(c vault /ui/) ai-config/login=$(c ai-config /login)"
ok F3 "$(echo "$r" | grep -Eq '=(000|404|5[0-9][0-9])( |$)' || { echo "$r" | grep -q 'n8n/healthz=200' && echo "$r" | grep -q 'n8n/rest/login=401' && echo 1; })" "$r"

v=$(c vault /v1/sys/health)
ok F4 "$([ "$v" = 200 ] && echo 1)" "Vault /v1/sys/health = $v (200 = unsealed, active)"

fg=$(docker exec n8n-server n8n list:workflow 2>/dev/null | grep -c 'FailureGuard0001' || true)
ok F6 "$([ "${fg:-0}" -ge 1 ] && echo 1)" "n8n Failure Guard imported: $([ "${fg:-0}" -ge 1 ] && echo yes || echo no)"

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
