#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #225 (kernel settings of the VMs)
# ============================================================
#   ansible/tools/test_kernel_settings.sh dev
#
# Changes nothing. The Incus host, Vault and Tailscale VM: checks K1-K3 of
# infrastructure/tests/test_infrastructure.yml.
#
# Checks (exit code = number of failed checks)
#   S1  application VM: every setting as in config/sysctl-hardening.conf
#   S2  DNS VM: the same
#   S3  modules nobody uses cannot be loaded on both VMs
#   S4  Docker still forwards: a container reaches another network, Pi-hole
#       answers, the web UIs answer
#
# Baseline (before #225): S1-S3 FAIL. After, and after a restart: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== #225 kernel settings on dev — $(date '+%Y-%m-%d %H:%M:%S')"
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed + 1)); fi; }
list="$(dirname "$0")/../../config/sysctl-hardening.conf"
compare='while IFS="= " read -r k v; do case "$k" in [a-z]*) c=$(sudo -n sysctl -n "$k"); [ "$c" = "$v" ] || echo "$k=$c" ;; esac; done'
i=1
for h in "$DEV_APP" "$DEV_DNS"; do
  d=$(ssh -o BatchMode=yes "$h" "$compare" < "$list") && r=1 || r=0
  ok "S$i" "$([ "$r" = 1 ] && [ -z "$d" ] && echo 1)" "different: $(tr '\n' ' ' <<<"${d:-none}")"; i=$((i + 1))
done
m=$(for h in "$DEV_APP" "$DEV_DNS"; do ssh -o BatchMode=yes "$h" 'for m in dccp sctp rds tipc usb-storage; do sudo -n modprobe -n -v $m 2>&1 | grep -q /bin/false || echo $m; done' </dev/null; done | sort | uniq -c | tr -s ' \n' ' ')
ok S3 "$([ -z "$m" ] && echo 1)" "can be loaded (number of VMs, module): ${m:-none}"
n=$(ssh -o BatchMode=yes "$DEV_APP" "docker exec egress python -c 'import socket; socket.create_connection((\"api.github.com\", 443), 5); print(\"yes\")'" </dev/null 2>&1 | tail -1)
q=$(dig +time=3 +tries=2 example.org @"$DEV_DNS_ADDR" | grep -c 'status: NOERROR')
w=$(for u in n8n pihole vault ai-config; do curl -sk -o /dev/null -m 10 -w '%{http_code} ' --resolve "$u.$DEV_SUFFIX:443:${DEV_APP#*@}" "https://$u.$DEV_SUFFIX/"; done)
ok S4 "$([ "$n" = yes ] && [ "$q" = 1 ] && ! grep -qE '000|50[0-9]' <<<"$w" && echo 1)" "container to the internet: $n, DNS: $q, web UIs: $w"
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
