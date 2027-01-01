#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #67 (checks before a deploy)
# ============================================================
#   ansible/tools/test_preflight.sh dev
#
# Runs 00_0_preflight.yml followed by a harmless play that prints REACHED, as
# 00_main.yml would go on. Nothing is changed on the host.
#
# Checks (exit code = number of failed checks), run at the same time
#   P1  00_main.yml starts with 00_0_preflight.yml
#   P2  the pinned images and the unit tests pass; the deploy goes on
#   P3  an image with a fixed CRITICAL finding (Vault 1.21.4) stops it
#   P4  a broken unit test stops it
#   P5  -e preflight_skip=true goes on with a warning
#
# Baseline (before the change): all FAIL, there is no 00_0_preflight.yml.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh"; lim=$DEV_APP_INV ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
dir="$(cd "$(dirname "$0")/.." && pwd)"
t=$(mktemp -d); wrapper="$dir/.preflight-test-$$.yml"
trap 'rm -rf "$t" "$wrapper"' EXIT
export ANSIBLE_VAULT_PASSWORD_FILE="${ANSIBLE_VAULT_PASSWORD_FILE:-$HOME/.ansible_vault_pass}"
cat > "$wrapper" <<'YML'
- import_playbook: 00_0_preflight.yml
- hosts: all_servers
  gather_facts: false
  tasks: [{ ansible.builtin.debug: { msg: REACHED } }]
YML
sed -E 's#hashicorp/vault:[^"]*#hashicorp/vault:1.21.4@sha256:4e33b126a59c0c333b76fb4e894722462659a6bec7c48c9ee8cea56fccfd2569#' \
  "$dir/group_vars/all/images.yml" > "$t/images.yml"
echo 'def test_broken(): assert False' > "$t/test_broken.py"
run() { local name=$1; shift; (cd "$dir" && ~/ansible_mac_venv/bin/ansible-playbook -i hosts.ini "$wrapper" --limit "$lim" -e "preflight_out=$t/$name" "$@" > "$t/$name.log" 2>&1; echo $? > "$t/$name.rc"); }
echo "== Preflight test on $1 ($lim) — $(date '+%Y-%m-%d %H:%M:%S')"
run clean & run image -e "preflight_images_file=$t/images.yml" & run unit -e "preflight_tests=$t/test_broken.py" & run skip -e preflight_skip=true &
wait
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
rc() { cat "$t/$1.rc"; }
has() { grep -q "$2" "$t/$1.log" && echo 1 || echo 0; }
first=$(grep -m1 '^- import_playbook' "$dir/00_main.yml" | awk '{print $3}')
ok P1 "$([ "$first" = 00_0_preflight.yml ] && echo 1)" "first playbook: $first"
ok P2 "$([ "$(rc clean)$(has clean REACHED)$(has clean 'PREFLIGHT OK')" = 011 ] && echo 1)" "clean run: rc $(rc clean), $(grep -oE '[0-9]+ passed' "$t/clean.log" | head -1), $(grep -cE '\((amd|arm)64\)' "$t/clean.log") images"
ok P3 "$([ "$(rc image)" != 0 ] && [ "$(has image REACHED)$(has image 'STOP: [0-9]* finding')" = 01 ] && echo 1)" "old Vault image: rc $(rc image), $(grep -oE 'STOP: [0-9]+ finding' "$t/image.log" | head -1)"
ok P4 "$([ "$(rc unit)" != 0 ] && [ "$(has unit REACHED)$(has unit 'STOP: unit tests failed')" = 01 ] && echo 1)" "broken test: rc $(rc unit)"
ok P5 "$([ "$(rc skip)$(has skip REACHED)$(has skip WITHOUT)" = 011 ] && echo 1)" "skipped: rc $(rc skip), warning $(has skip WITHOUT)"
echo "rc=$failed"; exit $failed
