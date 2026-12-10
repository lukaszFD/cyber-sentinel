#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #137 (06.2 and a stale token)
# ============================================================
# Before the fix a standalone 06.2 imported vault_n8n_vault_token from
# vault.yml into n8n's "HashiCorp Vault account" credential without
# checking it — a revoked value broke every Vault read in n8n.
#
#   ansible/tools/test_n8n_vault_cred.sh dev
#   ansible/tools/test_n8n_vault_cred.sh uat
#
# Uses the inventory, vault.yml files and the 06.2 playbook of
# $CS_ANSIBLE_DIR when set (a checkout of main for the baseline), else
# this checkout's ansible/. Token files live in a 0700 temp dir and are
# deleted at the end; n8n's original token is put back in every case.
#
# Checks (exit code = number of failed checks)
#   C1  06.2 with a REVOKED vault_n8n_vault_token leaves n8n's token alone
#   C2  ... and finishes without error (rc 0)
#   C3  ... and says the vault.yml token is stale
#   C4  no token value (hvs.) in any 06.2 output
#   C5  06.2 with a VALID new token still imports it into n8n
#   C6  n8n is back on its original token at the end
# ============================================================
set -uo pipefail

case "${1:-}" in
  dev) lim=vm-prox-dev ;;
  uat) lim=vm-prox-uat ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

repo="$(cd "$(dirname "$0")/../.." && pwd)"
inv_dir="${CS_ANSIBLE_DIR:-$repo/ansible}"
ap=~/ansible_mac_venv/bin/ansible-playbook
fx=$(mktemp -d); chmod 700 "$fx"
log1=$(mktemp); log2=$(mktemp); log3=$(mktemp)
trap 'rm -rf "$fx" "$log1" "$log2" "$log3"' EXIT
cred() { "$ap" -i "$inv_dir/hosts.ini" "$repo/ansible/tools/n8n_vault_tokens.yml" --limit "$lim" 2>&1 | sed -n 's/.*N8N_VT cred=\([^ ]*\).*/\1/p' | tail -1; }
run62() { "$ap" -i "$inv_dir/hosts.ini" "$inv_dir/06_2_n8n_bootstrap.yml" --limit "$lim" -e "@$fx/$1.yml" > "$2" 2>&1; }

echo "== #137 06.2 stale-token test on $1 ($lim) — $(date '+%Y-%m-%d %H:%M:%S'), 06.2 from $(git -C "$inv_dir" rev-parse --abbrev-ref HEAD) @ $(git -C "$inv_dir" rev-parse --short HEAD)"
fxline=$("$ap" -i "$inv_dir/hosts.ini" "$repo/ansible/tools/test_n8n_vault_cred_fixture.yml" --limit "$lim" \
          -e phase=prepare -e "fixture_dir=$fx" 2>&1 | sed -n 's/.*\(FIXTURE [^"]*\).*/\1/p' | tail -1)
orig=$(echo "$fxline" | sed -n 's/.*cred=\([^ ]*\).*/\1/p'); valid=$(echo "$fxline" | sed -n 's/.*valid=\([^ ]*\).*/\1/p')
echo "   fixture: n8n's token $orig, valid test token $valid"
[ -n "$orig" ] && [ -n "$valid" ] && [ -s "$fx/orig.yml" ] || { echo "fixture failed"; exit 99; }

run62 dead "$log1"; rc1=$?; c1=$(cred)
echo "   06.2 with a revoked token: rc=$rc1, n8n's token now ${c1:--}"
[ "$c1" = "$orig" ] || { run62 orig "$log3"; echo "   restored n8n's token: $(cred)"; }

run62 valid "$log2"; rc2=$?; c2=$(cred)
echo "   06.2 with a valid new token: rc=$rc2, n8n's token now ${c2:--}"
run62 orig "$log3"; c3=$(cred)
echo "   06.2 with the original token: n8n's token now ${c3:--}"
"$ap" -i "$inv_dir/hosts.ini" "$repo/ansible/tools/test_n8n_vault_cred_fixture.yml" --limit "$lim" \
  -e phase=cleanup -e "revoke_accessor=$valid" >/dev/null 2>&1

failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
ok C1 "$([ "$c1" = "$orig" ] && echo 1)" "revoked vault.yml token: n8n's token before $orig, after ${c1:--}"
ok C2 "$([ "$rc1" -eq 0 ] && echo 1)" "06.2 rc with the revoked token: $rc1"
s=$(grep -ci 'stale' "$log1" || true)
ok C3 "$([ "$s" -ge 1 ] && echo 1)" "lines saying the vault.yml token is stale: $s"
h=$(cat "$log1" "$log2" "$log3" | grep -c 'hvs\.' || true)
ok C4 "$([ "$h" -eq 0 ] && echo 1)" "lines with a token value (hvs.) in the 06.2 outputs: $h"
ok C5 "$([ "$rc2" -eq 0 ] && [ "$c2" = "$valid" ] && echo 1)" "valid new token imported: rc=$rc2, n8n's token ${c2:--} (want $valid)"
ok C6 "$([ "$c3" = "$orig" ] && echo 1)" "n8n back on its original token: ${c3:--} (want $orig)"
echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
