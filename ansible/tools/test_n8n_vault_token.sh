#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #133 (n8n Vault token in 06.1)
# ============================================================
# Reproduces prod's case on dev or UAT: 06.1 re-run WITHOUT
# vault_n8n_token_accessor (-e vault_n8n_token_accessor=). Before the
# fix 06.1 minted a new n8n token on every such run and printed it in
# full; n8n kept using the old one.
#
#   ansible/tools/test_n8n_vault_token.sh dev
#   ansible/tools/test_n8n_vault_token.sh uat
#
# Uses the inventory (and vault.yml files) AND the 06.1 playbook of
# $CS_ANSIBLE_DIR when set (e.g. a checkout of main for the baseline),
# else this checkout's ansible/. The 06.1 output goes to a temp file that
# is deleted at the end (before the fix it holds a token value).
#
# Checks (exit code = number of failed checks)
#   T1  06.1 output contains no Vault token value (no "hvs.")
#   T2  no new n8n-readonly token: count after = count before
#   T3  n8n still uses the same valid token (credential accessor unchanged)
#   T4  06.1 renewed exactly that token (accessor in the renewal message)
# Cleanup: tokens minted by the run (baseline) are revoked again.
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
log=$(mktemp); trap 'rm -f "$log"' EXIT
state() { "$ap" -i "$inv_dir/hosts.ini" "$repo/ansible/tools/n8n_vault_tokens.yml" --limit "$lim" "$@" 2>&1 | grep -o 'N8N_VT [^"]*' | tail -1; }
get() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }

echo "== #133 n8n Vault token test on $1 ($lim) — $(date '+%Y-%m-%d %H:%M:%S'), 06.1 from $(git -C "$inv_dir" rev-parse --abbrev-ref HEAD) @ $(git -C "$inv_dir" rev-parse --short HEAD)"
before=$(state); echo "   before: ${before:-state not readable}"
[ -n "$before" ] || exit 99

"$ap" -i "$inv_dir/hosts.ini" "$inv_dir/06_1_initialize_provision_vault.yml" --limit "$lim" \
  -e vault_n8n_token_accessor= > "$log" 2>&1
rc=$?
echo "   06.1 rc=$rc, $(grep -A1 'PLAY RECAP' "$log" | tail -1 | tr -s ' ')"

after=$(state); echo "   after:  ${after:-state not readable}"

failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
n=$(grep -c 'hvs\.' "$log" || true)
ok T1 "$([ "$n" -eq 0 ] && echo 1)" "lines with a token value (hvs.) in the 06.1 output: $n"
cb=$(get "$before" count); ca=$(get "$after" count)
ok T2 "$([ -n "$cb" ] && [ "$cb" = "$ca" ] && echo 1)" "n8n-readonly tokens before $cb, after $ca"
ab=$(get "$before" cred); aa=$(get "$after" cred)
ok T3 "$([ "$ab" != - ] && [ "$ab" = "$aa" ] && echo 1)" "n8n credential token accessor before $ab, after $aa"
r=$(grep -c "renewed via accessor $ab" "$log" || true)
ok T4 "$([ "$rc" -eq 0 ] && [ "$r" -ge 1 ] && echo 1)" "06.1 rc=$rc, renewal message for n8n's accessor: $r"

if [ -n "$ca" ] && [ -n "$cb" ] && [ "$ca" -gt "$cb" ]; then
  echo "-- cleanup: revoking the token(s) minted by this run"
  echo "   $(state -e n8n_vault_revoke_orphans=true)"
fi
echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
