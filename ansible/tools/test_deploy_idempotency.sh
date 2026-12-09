#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #106 (idempotent 04.1 + 04.2)
# ============================================================
# A deploy with no changes must change nothing: no task `changed`,
# no container recreated (Postgres restarting on every deploy was
# the visible symptom), and the Vault data directory never handed
# back to deployment_user.
#
# Run from the control machine (ansible/ is the working dir of the
# playbooks) against dev or UAT — never prod:
#
#   ansible/tools/test_deploy_idempotency.sh dev
#   ansible/tools/test_deploy_idempotency.sh uat
#
# Steps
#   1. run 04.1 + 04.2 once (settles state left by older deploys),
#   2. record container ID + StartedAt of the watched containers,
#   3. run 04.1 + 04.2 a second time,
#   4. compare.
#
# Checks (exit code = number of failed checks)
#   P1  04.1 second run: PLAY RECAP changed=0
#   P2  04.2 second run: PLAY RECAP changed=0
#   P3  watched containers have the same ID and StartedAt after run 2
#   P4  config/vault/data is 100:1000 0700
#   P5  Vault answers and is unsealed (sys/seal-status)
#
# Baseline (before the fix): P1 FAIL (changed=2), P2 FAIL (changed=2),
# P3 FAIL (postgres_db, ai-config-ui, dns_log_processor,
# sandbox_log_processor recreated). After the fix: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) host=dev; limit=dev_vm ;;
  uat) host=uat; limit=uat_vm ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

ansible_dir="$(cd "$(dirname "$0")/.." && pwd)"
playbook_bin="${ANSIBLE_PLAYBOOK:-$HOME/ansible_mac_venv/bin/ansible-playbook}"
watched="postgres_db ai-config-ui dns_log_processor sandbox_log_processor n8n-server hashicorp_vault pihole"
failed=0

echo "== #106 deploy idempotency test on $env ($limit) — $(date '+%Y-%m-%d %H:%M:%S'), branch $(git -C "$ansible_dir" rev-parse --abbrev-ref HEAD) @ $(git -C "$ansible_dir" rev-parse --short HEAD)"

# Runs one playbook with full output; prints its PLAY RECAP `changed` count
# on the last line of stdout as "CHANGED=<n>".
run_pb() {
  local pb="$1" log
  log="$(mktemp)"
  (cd "$ansible_dir" && "$playbook_bin" -i hosts.ini "$pb" --limit "$limit") 2>&1 | tee "$log" >&2
  local rc=${PIPESTATUS[0]}
  local changed
  changed=$(grep -E "^[^ ]+ +: ok=" "$log" | sed -E 's/.*changed=([0-9]+).*/\1/' | tail -1)
  rm -f "$log"
  [ "$rc" -eq 0 ] || { echo "CHANGED=rc$rc"; return; }
  echo "CHANGED=${changed:-?}"
}

snapshot() {
  ssh -o BatchMode=yes "$host" "for c in $watched; do docker inspect -f '{{.Name}} {{slice .Id 0 12}} {{.State.StartedAt}}' \$c 2>/dev/null || echo \"/\$c missing\"; done"
}

echo "-- run 1 (settle)"
r=$(run_pb 04_1_prepare_stack.yml | tail -1);    echo "   04.1 run 1: $r"
r=$(run_pb 04_2_deploy_containers.yml | tail -1); echo "   04.2 run 1: $r"

before=$(snapshot)
echo "-- containers before run 2:"; echo "$before" | sed 's/^/   /'

echo "-- run 2 (must change nothing)"
c41=$(run_pb 04_1_prepare_stack.yml | tail -1)
c42=$(run_pb 04_2_deploy_containers.yml | tail -1)

after=$(snapshot)

if [ "$c41" = "CHANGED=0" ]; then echo "P1 PASS  04.1 run 2 PLAY RECAP changed=0"
else echo "P1 FAIL  04.1 run 2 PLAY RECAP ${c41#CHANGED=} changed"; failed=$((failed+1)); fi

if [ "$c42" = "CHANGED=0" ]; then echo "P2 PASS  04.2 run 2 PLAY RECAP changed=0"
else echo "P2 FAIL  04.2 run 2 PLAY RECAP ${c42#CHANGED=} changed"; failed=$((failed+1)); fi

recreated=$(diff <(echo "$before") <(echo "$after") | grep '^>' | awk '{print $2}' | tr -d / | xargs)
if [ -z "$recreated" ]; then echo "P3 PASS  0 of $(echo $watched | wc -w | xargs) watched containers recreated/restarted in run 2"
else
  echo "P3 FAIL  recreated/restarted in run 2: $recreated"
  diff <(echo "$before") <(echo "$after") | grep '^[<>]' | sed 's/^/   /'
  failed=$((failed+1))
fi

perm=$(ssh -o BatchMode=yes "$host" 'stat -c "%u:%g %a" ~/config/vault/data')
if [ "$perm" = "100:1000 700" ]; then echo "P4 PASS  config/vault/data = $perm"
else echo "P4 FAIL  config/vault/data = $perm (want 100:1000 700)"; failed=$((failed+1)); fi

seal=$(ssh -o BatchMode=yes "$host" 'curl -s --max-time 5 http://127.0.0.1:8200/v1/sys/seal-status' | python3 -c 'import json,sys; d=json.load(sys.stdin); print("sealed=%s initialized=%s" % (d["sealed"], d["initialized"]))' 2>/dev/null || echo "no answer")
if [ "$seal" = "sealed=False initialized=True" ]; then echo "P5 PASS  Vault $seal"
else echo "P5 FAIL  Vault $seal"; failed=$((failed+1)); fi

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
