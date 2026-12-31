#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #183 (Unbound validates DNSSEC)
# ============================================================
# Asks the DNS VM of dev the way a client on the LAN does.
#
#   ansible/tools/test_dnssec.sh dev
#
# Checks (exit code = number of failed checks)
#   D1  a correctly signed domain: NOERROR, and Unbound sets the ad flag
#       (asked directly: Pi-hole does not pass the flag on)
#   D2  a domain with a broken signature: SERVFAIL
#   D3  the same domain with checking switched off (+cd): NOERROR, so D2
#       fails because of the signature and not because of the network
#   D4  an unsigned domain still resolves
#   D5  the key of the root zone is on a volume
#   D6  with a clock 5 years behind, the name of the time server resolves
#       and a signed domain does not (throwaway container)
#
# Baseline (before the fix): D1, D2, D5 and D6 FAIL.
# ============================================================
set -uo pipefail
[ "${1:-}" = dev ] || { echo "usage: $0 dev" >&2; exit 99; }
. "$(dirname "$0")/_dev_env.sh"
failed=0
check() { if [ "$2" = "$3" ]; then echo "$1 PASS  $4: $3"; else echo "$1 FAIL  $4: $3 (expected $2)"; failed=$((failed+1)); fi; }
ask() { dig +time=8 +tries=2 "@$DEV_DNS_ADDR" "$@" A; }
status() { sed -nE 's/.*status: ([A-Z]+).*/\1/p' | head -1; }

signed=$(ssh -o BatchMode=yes "$DEV_DNS" 'docker exec pihole dig +time=8 +tries=2 +dnssec @10.10.10.2 ietf.org A')
ad=$(grep -qE 'flags:[^;]* ad[ ;]' <<<"$signed" && echo ad || echo "no ad")
check D1 "NOERROR ad" "$(status <<<"$signed") $ad" "signed domain"
check D2 SERVFAIL "$(ask dnssec-failed.org | status)" "broken signature"
check D3 NOERROR "$(ask +cd dnssec-failed.org | status)" "broken signature, checking off"
check D4 NOERROR "$(ask google.com | status)" "unsigned domain"
check D5 volume "$(ssh -o BatchMode=yes "$DEV_DNS" "docker inspect -f '{{range .Mounts}}{{if eq .Destination \"/var/unbound\"}}{{if eq .Name \"cyber-sentinel_unbound_data\"}}{{.Type}}{{end}}{{end}}{{end}}' unbound")" "root key"
clock=$(ssh -o BatchMode=yes "$DEV_DNS" bash -s <<'REMOTE'
d=$(mktemp -d); trap 'docker rm -f cs_dnssec_test >/dev/null 2>&1; rm -rf "$d"' EXIT
conf=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/etc/unbound/unbound.conf"}}{{.Source}}{{end}}{{end}}' unbound)
sed 's/^server:/server:\n    val-override-date: "20260101000000"/; s/20260101/'"$(date -d '5 years ago' +%Y%m%d)"'/' "$conf" > "$d/unbound.conf"
chmod 755 "$d"; chmod 644 "$d/unbound.conf"
docker run -d --name cs_dnssec_test -v "$d/unbound.conf:/etc/unbound/unbound.conf:ro" "$(docker inspect -f '{{.Image}}' unbound)" >/dev/null
sleep 3
for n in pool.ntp.org ietf.org; do docker exec cs_dnssec_test drill -Q "$n" A @127.0.0.1 >/dev/null 2>&1; docker exec cs_dnssec_test drill "$n" A @127.0.0.1 | sed -nE 's/.*rcode: ([A-Z]+).*/\1/p'; done | xargs
REMOTE
)
check D6 "NOERROR SERVFAIL" "$clock" "old clock: pool.ntp.org, ietf.org"

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
