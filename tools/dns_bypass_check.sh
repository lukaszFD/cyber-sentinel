#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — can this computer get around Pi-hole? (#239)
# ============================================================
#   tools/dns_bypass_check.sh [address of Pi-hole]
#
# Run it on a laptop in the home network, without a VPN. It changes nothing
# and asks only for example.com. What each line means: docs/home-dns.md
#
#   D1  the computer asks Pi-hole when nobody tells it otherwise
#   D2  Pi-hole turns off the automatic encrypted DNS of Firefox
#   D3  Pi-hole turns off iCloud Private Relay
#   D4  Pi-hole does not give the addresses of encrypted DNS services
#   D5  well-known DNS servers outside do not answer (port 53)
#   D6  they do not accept encrypted DNS (DNS over TLS, port 853)
#   D7  they do not answer DNS over HTTPS when asked by address
# Exit code: number of failed checks. Needs dig and curl.
# ============================================================
set -uo pipefail
PIHOLE=${1:-}
SERVERS="1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112"
command -v dig >/dev/null && command -v curl >/dev/null || { echo "needs dig and curl" >&2; exit 99; }
failed=0
ok() { if [ -z "$2" ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3: $2"; failed=$((failed + 1)); fi; }
ask() { dig +time=2 +tries=1 ${PIHOLE:+@"$PIHOLE"} "$@" 2>/dev/null; }
status() { ask "$1" A | sed -n 's/.*status: \([A-Z]*\).*/\1/p'; }
# A name that only Pi-hole knows.
r=$(dig +short +time=2 +tries=1 pi.hole A 2>/dev/null | grep -E '^[0-9.]+$' | head -1)
ok D1 "$([ -n "$r" ] || echo "the DNS server of this computer does not know pi.hole")" "this computer asks Pi-hole"
r=$(status use-application-dns.net); ok D2 "$([ "$r" = NXDOMAIN ] || echo "${r:-no answer}")" "Firefox keeps to the DNS of the network"
r=$(status mask.icloud.com); ok D3 "$([ "$r" = NXDOMAIN ] || echo "${r:-no answer}")" "iCloud Private Relay is off"
bad=""; for n in cloudflare-dns.com dns.google dns.quad9.net dns.adguard-dns.com; do
  a=$(ask "$n" A +short | grep -E '^[0-9.]+$' | grep -v '^0\.0\.0\.0$' | head -1); [ -z "$a" ] || bad+="$n "
done; ok D4 "$bad" "no addresses of encrypted DNS services"
bad=""; for s in $SERVERS; do a=$(dig +short +time=1 +tries=1 @"$s" example.com A 2>/dev/null); [[ "$a" =~ (^|$'\n')[0-9]+\. ]] && bad+="$s "; done
ok D5 "$bad" "servers outside do not answer"
bad=""; for s in $SERVERS; do t=$(curl -sk --connect-timeout 1 --max-time 2 -o /dev/null -w '%{time_connect}' "https://$s:853/"); [[ "$t" =~ ^0([.,]0+)?$ ]] || bad+="$s "; done
ok D6 "$bad" "no DNS over TLS"
bad=""; for s in 1.1.1.1 8.8.8.8 9.9.9.9; do
  c=$(curl -s --connect-timeout 1 --max-time 3 -o /dev/null -w '%{http_code}' -H 'accept: application/dns-message' "https://$s/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"); [ "$c" = 200 ] && bad+="$s "
done; ok D7 "$bad" "no DNS over HTTPS by address"
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
