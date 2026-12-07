#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #95 (Nginx TLS from Vault PKI)
# ============================================================
# Run from the control machine against dev or UAT (SSH alias from
# ~/.ssh/config). Prints PASS/FAIL per check and a summary line;
# exit code = number of failed checks.
#
#   ansible/tools/test_tls_pki.sh dev  local 192.168.0.5 dev_vm
#   ansible/tools/test_tls_pki.sh uat  uat   192.168.0.7 uat_vm
#
# Checks
#   T1  every Nginx service presents a certificate issued by
#       "Cyber Sentinel <ENV> Intermediate CA", for <hostname>.<suffix>,
#       that verifies against the root in ~/.cyber-sentinel/ca/<host>-root-ca.pem
#       (openssl verify: OK, incl. hostname) and has > 30 days left
#   T2  every service answers through Nginx with HTTP 2xx/3xx/401
#   T3  cs-pki-renew on the host: exit 0, "nothing to renew"
#   T4  AppRole credentials are refused when they reach Vault through
#       Nginx (vault.<suffix>, source 10.10.10.100) — HTTP 400/403
#   T5  metrics: cs_tls.prom has one expiry line per service and
#       cs_tls_renew_last_run_success 1
#   T6  legacy name hashicorp_vault.<suffix> still answered by Nginx
# On the old version (baseline) T1, T3, T4, T5 fail by design.
# ============================================================
set -u
SSH_HOST=${1:?ssh alias (dev|uat)}; : "$SSH_HOST"; SFX=${2:?suffix}; IP=${3:?host ip}; INV=${4:?inventory host}
ROOT="$HOME/.cyber-sentinel/ca/${INV}-root-ca.pem"
ENV_UP=$(echo "$SFX" | tr '[:lower:]' '[:upper:]')
INT_CN="Cyber Sentinel ${ENV_UP} Intermediate CA"
OPENSSL=$(command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)
SERVICES="pihole n8n portainer vault ai-config sandbox sandbox-dns"
FAILS=0; PASSES=0
pass() { PASSES=$((PASSES+1)); printf '  PASS  %s\n' "$*"; }
fail() { FAILS=$((FAILS+1));  printf '  FAIL  %s\n' "$*"; }

echo "== ${INV} (${IP}, *.${SFX}) — $(date '+%F %T')"
[ -f "$ROOT" ] && echo "   root CA: $ROOT ($($OPENSSL x509 -in "$ROOT" -noout -subject -nameopt RFC2253))" \
               || echo "   root CA: $ROOT missing"

echo "-- T1 certificate per service"
# The chain is fetched with the system openssl (/usr/bin: on macOS only
# system binaries reach the LAN from Terminal) and checked offline with
# OpenSSL 3 (-ext, -verify_hostname).
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
for s in $SERVICES; do
  fqdn="$s.$SFX"
  echo | /usr/bin/openssl s_client -connect "$IP:443" -servername "$fqdn" -showcerts 2>/dev/null \
    | awk -v d="$TMP" '/BEGIN CERT/{n++; f=d"/c"n".pem"} f{print > f} /END CERT/{f=""}'
  if [ ! -s "$TMP/c1.pem" ]; then fail "T1 $fqdn: no certificate"; continue; fi
  leaf="$TMP/c1.pem"; cat "$TMP"/c[2-9].pem > "$TMP/chain.pem" 2>/dev/null || : > "$TMP/chain.pem"
  issuer=$($OPENSSL x509 -in "$leaf" -noout -issuer -nameopt RFC2253 | sed 's/.*CN=\([^,]*\).*/\1/')
  sans=$($OPENSSL x509 -in "$leaf" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' ')
  end=$($OPENSSL x509 -in "$leaf" -noout -enddate | cut -d= -f2)
  ok30=$($OPENSSL x509 -in "$leaf" -noout -checkend $((30*86400)) >/dev/null && echo yes || echo no)
  verify=n/a
  [ -f "$ROOT" ] && verify=$($OPENSSL verify -CAfile "$ROOT" -untrusted "$TMP/chain.pem" \
        -verify_hostname "$fqdn" -purpose sslserver "$leaf" 2>&1 | tail -1 | sed "s|$leaf: ||")
  rm -f "$TMP"/*.pem
  msg="$fqdn issuer='$issuer' san=$sans notAfter='$end' verify='$verify'"
  if [ "$issuer" = "$INT_CN" ] && [ "$sans" = "DNS:$fqdn" ] && [ "$verify" = "OK" ] && [ "$ok30" = yes ]; then
    pass "T1 $msg"; else fail "T1 $msg"; fi
done

echo "-- T2 HTTP through Nginx"
for s in $SERVICES; do
  fqdn="$s.$SFX"; path=/
  case "$s" in pihole|sandbox-dns) path=/admin/;; esac   # Pi-hole answers 403 on /
  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 --resolve "$fqdn:443:$IP" "https://$fqdn$path")
  case "$code" in 2??|3??|401) pass "T2 $fqdn$path HTTP $code";; *) fail "T2 $fqdn$path HTTP $code";; esac
done

echo "-- T3..T5 on the host"
# Through Ansible (become = the same sudo password as the playbooks).
read -r -d '' REMOTE <<EOS
echo T3_OUT_BEGIN; /usr/local/sbin/cs-pki-renew 2>&1; echo "T3_RC=\$?"; echo T3_OUT_END
if test -f /etc/cyber-sentinel/pki-renew.json; then
  code=\$(python3 -c 'import json; c=json.load(open("/etc/cyber-sentinel/pki-renew.json")); print(json.dumps({"role_id":c["role_id"],"secret_id":c["secret_id"]}))' | curl -sk -o /dev/null -w '%{http_code}' --resolve vault.$SFX:443:127.0.0.1 -X POST --data-binary @- https://vault.$SFX/v1/auth/approle/login)
  echo "T4_CODE=\$code"
else echo T4_CODE=noconf; fi
echo T5_BEGIN; cat /opt/cyber-sentinel/monitoring/textfile_collector/cs_tls.prom 2>/dev/null; echo T5_END
EOS
ANSIBLE_DIR=$(cd "$(dirname "$0")/.." && pwd)
remote=$(cd "$ANSIBLE_DIR" && ANSIBLE_FORCE_COLOR=0 ANSIBLE_NOCOLOR=1 "$HOME/ansible_mac_venv/bin/ansible" -i hosts.ini "$INV" -b -m ansible.builtin.shell \
         -a "$REMOTE" 2>&1)
echo "$remote" | grep -E 'UNREACHABLE|FAILED|ERROR' | sed 's/^/        ! /'
t3out=$(echo "$remote" | sed -n '/T3_OUT_BEGIN/,/T3_OUT_END/p' | sed '1d;$d')
echo "$t3out" | sed 's/^/        | /'
t3rc=$(echo "$remote" | sed -n 's/^T3_RC=//p')
if [ "$t3rc" = 0 ] && echo "$t3out" | grep -q "nothing to renew"; then pass "T3 cs-pki-renew exit 0, nothing to renew"
else fail "T3 cs-pki-renew rc=$t3rc"; fi
t4=$(echo "$remote" | sed -n 's/^T4_CODE=//p')
case "$t4" in 400|403) pass "T4 AppRole login via Nginx refused (HTTP $t4)";; *) fail "T4 AppRole login via Nginx: $t4";; esac
prom=$(echo "$remote" | sed -n '/T5_BEGIN/,/T5_END/p')
n=$(echo "$prom" | grep -c '^cs_tls_cert_expiry_timestamp{')
if [ "$n" = 7 ] && echo "$prom" | grep -q '^cs_tls_renew_last_run_success 1$'; then pass "T5 metrics: $n expiry lines, last run success"
else fail "T5 metrics: $n expiry lines, $(echo "$prom" | grep '^cs_tls_renew_last_run_success' || echo 'no run metric')"; fi

echo "-- T6 legacy name"
code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 --resolve "hashicorp_vault.$SFX:443:$IP" "https://hashicorp_vault.$SFX/")
case "$code" in 2??|3??) pass "T6 hashicorp_vault.$SFX HTTP $code";; *) fail "T6 hashicorp_vault.$SFX HTTP $code";; esac

echo "== RESULT ${INV}: ${PASSES} passed, ${FAILS} failed"
exit "$FAILS"
