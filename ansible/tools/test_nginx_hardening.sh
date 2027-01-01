#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — security headers and sign-in limit in Nginx (#205)
# ============================================================
#   ansible/tools/test_nginx_hardening.sh dev
#
# Read-only apart from 14 sign-in attempts without a user at the AI Config
# UI, which are stopped before a password is checked. Sign-ins from this Mac
# are limited for about two minutes afterwards.
# Exit code = number of failed checks.
#   H1  every web UI sends each header exactly once
#   H2  Nginx does not tell its version
#   H3  100 quick page requests are not limited
#   H4  too many sign-in attempts get HTTP 429, on the paths of all four UIs
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
ip=${DEV_APP#*@}; failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
req() { local h="$1.$DEV_SUFFIX"; shift; local p="$1"; shift; curl -sk --max-time 15 --resolve "$h:443:$ip" "$@" "https://$h$p"; }
echo "== Nginx hardening on dev — $(date '+%Y-%m-%d %H:%M:%S')"

bad=""; version=""
for s in pihole:/admin/login n8n:/ vault:/ui/ ai-config:/login; do
  head=$(req "${s%%:*}" "${s#*:}" -o /dev/null -D - | tr -d '\r')
  for h in strict-transport-security x-frame-options x-content-type-options referrer-policy; do
    n=$(grep -ci "^$h: ." <<<"$head"); [ "$n" = 1 ] || bad="$bad ${s%%:*}/$h=$n"
  done
  version="$version$(grep -i '^server: nginx/' <<<"$head")"
done
ok H1 "$([ -z "$bad" ] && echo 1)" "four headers on four web UIs${bad:+; wrong:$bad}"
ok H2 "$([ -z "$version" ] && echo 1)" "version shown: ${version:-no}"
codes=$(seq 100 | xargs -P 10 -I{} curl -sk --max-time 15 --resolve "n8n.$DEV_SUFFIX:443:$ip" -o /dev/null -w '%{http_code}\n' "https://n8n.$DEV_SUFFIX/healthz?{}" | sort | uniq -c | xargs)
ok H3 "$([ "$codes" = "100 200" ] && echo 1)" "page requests: $codes"
first=$(req ai-config /login -X POST -o /dev/null -w '%{http_code}')
for _ in $(seq 13); do last=$(req ai-config /login -X POST -o /dev/null -w '%{http_code}'); done
rest=$(for s in pihole:/api/auth n8n:/rest/login vault:/v1/auth/userpass/login/nobody; do req "${s%%:*}" "${s#*:}" -X POST -o /dev/null -w '%{http_code} '; done)
ok H4 "$([ "$first" != 429 ] && [ "$last" = 429 ] && [ "$rest" = "429 429 429 " ] && echo 1)" "AI Config UI: first $first, 14th $last; then Pi-hole, n8n, Vault: $rest"
[ "$failed" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $failed failed check(s)"
exit "$failed"
