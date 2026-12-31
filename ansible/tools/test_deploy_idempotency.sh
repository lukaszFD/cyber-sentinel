#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #106 + #135 (idempotent 04.1, 04.2, 04.6, 05)
# ============================================================
# A deploy with no changes must change nothing: no task `changed`,
# no container recreated (Postgres restarting on every deploy was
# the visible symptom).
#
# Run from the control machine (ansible/ is the working dir of the
# playbooks) against dev — never prod:
#
#   ansible/tools/test_deploy_idempotency.sh dev
#
# Steps
#   1. run the playbooks once (settles state left by older deploys),
#   2. record container ID + StartedAt of the watched containers,
#   3. run them a second time,
#   4. compare.
#
# Checks (exit code = number of failed checks)
#   P1  04.1 second run: PLAY RECAP changed=0
#   P2  04.2 second run: PLAY RECAP changed=0
#   P3  watched containers have the same ID and StartedAt after run 2
#   (P4 checked the data directory of a Vault container; in the split
#       layout Vault is a VM of its own)
#   P6  05 second run: PLAY RECAP changed=0 (nginx-proxy is in P3)
#   P7  04.6 second run: Fail2Ban not restarted, no adlist added, the
#       Pi-hole lists not reloaded (other tasks of 04.6 always report
#       changed: they import the workflows)
#   P5  Vault answers and is unsealed (sys/seal-status)
#
# Baseline (before the fix): P1 FAIL (changed=2), P2 FAIL (changed=2),
# P3 FAIL (postgres_db, ai-config-ui, dns_log_processor and the former
# sandbox_log_processor recreated). After the fix: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP; limit=$DEV_LIMIT ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

ansible_dir="$(cd "$(dirname "$0")/.." && pwd)"
playbook_bin="${ANSIBLE_PLAYBOOK:-$HOME/ansible_mac_venv/bin/ansible-playbook}"
watched_app="postgres_db ai-config-ui n8n-server pihole-gateway vault-gateway nginx-proxy"
watched_dns="pihole unbound dns_log_processor"
watched="$watched_app $watched_dns"
failed=0

echo "== #106 deploy idempotency test on $env ($limit) — $(date '+%Y-%m-%d %H:%M:%S'), branch $(git -C "$ansible_dir" rev-parse --abbrev-ref HEAD) @ $(git -C "$ansible_dir" rev-parse --short HEAD)"

# Runs one playbook with full output; prints the sum of `changed` over
# all hosts of its PLAY RECAP on the last line of stdout as "CHANGED=<n>".
# 05 alone has to be limited to the application host: Nginx runs only there.
run_pb() {
  local pb="$1" limit="${2:-$limit}" log
  log="$(mktemp)"
  (cd "$ansible_dir" && "$playbook_bin" -i hosts.ini "$pb" --limit "$limit") 2>&1 | tee "$log" >&2
  local rc=${PIPESTATUS[0]}
  local changed
  changed=$(grep -E "^[^ ]+ +: ok=" "$log" | sed -E 's/.*changed=([0-9]+).*/\1/' | awk '{s+=$1; n++} END {if (n) print s}')
  rm -f "$log"
  [ "$rc" -eq 0 ] || { echo "CHANGED=rc$rc"; return; }
  echo "CHANGED=${changed:-?}"
}

snapshot() {
  local t list
  for t in "$DEV_APP" "$DEV_DNS"; do
  [ "$t" = "$DEV_APP" ] && list=$watched_app || list=$watched_dns
  ssh -o BatchMode=yes "$t" "for c in $list; do docker inspect -f '{{.Name}} {{slice .Id 0 12}} {{.State.StartedAt}}' \$c 2>/dev/null || echo \"/\$c missing\"; done"
  done
}

echo "-- run 1 (settle)"
r=$(run_pb 04_1_prepare_stack.yml | tail -1);    echo "   04.1 run 1: $r"
r=$(run_pb 04_2_deploy_containers.yml | tail -1); echo "   04.2 run 1: $r"
r=$(run_pb 05_deploy_proxy.yml "$DEV_APP_INV" | tail -1);       echo "   05 run 1: $r"
r=$(run_pb 04_6_post_config.yml | tail -1);      echo "   04.6 run 1: $r"

before=$(snapshot)
echo "-- containers before run 2:"; echo "$before" | sed 's/^/   /'

echo "-- run 2 (must change nothing)"
c41=$(run_pb 04_1_prepare_stack.yml | tail -1)
c42=$(run_pb 04_2_deploy_containers.yml | tail -1)
c05=$(run_pb 05_deploy_proxy.yml "$DEV_APP_INV" | tail -1)
log46=$(mktemp); run_pb 04_6_post_config.yml 2>"$log46" >/dev/null; cat "$log46" >&2
# names of the watched 04.6 tasks that changed something
c46=$(awk '/^TASK/ {t=$0} /^changed:/ {print t}' "$log46" | grep -oE '04\.6\.(1\.2|2\.4|2\.5)' | sort -u | xargs)
grep -qE '^zima_dns .*failed=0' "$log46" || c46="run failed"
rm -f "$log46"

after=$(snapshot)

if [ "$c41" = "CHANGED=0" ]; then echo "P1 PASS  04.1 run 2 PLAY RECAP changed=0"
else echo "P1 FAIL  04.1 run 2 PLAY RECAP ${c41#CHANGED=} changed"; failed=$((failed+1)); fi

if [ "$c42" = "CHANGED=0" ]; then echo "P2 PASS  04.2 run 2 PLAY RECAP changed=0"
else echo "P2 FAIL  04.2 run 2 PLAY RECAP ${c42#CHANGED=} changed"; failed=$((failed+1)); fi

if [ "$c05" = "CHANGED=0" ]; then echo "P6 PASS  05 run 2 PLAY RECAP changed=0"
else echo "P6 FAIL  05 run 2 PLAY RECAP ${c05#CHANGED=} changed"; failed=$((failed+1)); fi

if [ -z "$c46" ]; then echo "P7 PASS  04.6 run 2: Fail2Ban, adlists and gravity untouched"
else echo "P7 FAIL  04.6 run 2 changed: $c46"; failed=$((failed+1)); fi

recreated=$(diff <(echo "$before") <(echo "$after") | grep '^>' | awk '{print $2}' | tr -d / | xargs)
if [ -z "$recreated" ]; then echo "P3 PASS  0 of $(echo $watched | wc -w | xargs) watched containers recreated/restarted in run 2"
else
  echo "P3 FAIL  recreated/restarted in run 2: $recreated"
  diff <(echo "$before") <(echo "$after") | grep '^[<>]' | sed 's/^/   /'
  failed=$((failed+1))
fi

seal=$(ssh -o BatchMode=yes "$host" 'curl -s --max-time 5 http://127.0.0.1:8200/v1/sys/seal-status' | python3 -c 'import json,sys; d=json.load(sys.stdin); print("sealed=%s initialized=%s" % (d["sealed"], d["initialized"]))' 2>/dev/null || echo "no answer")
if [ "$seal" = "sealed=False initialized=True" ]; then echo "P5 PASS  Vault $seal"
else echo "P5 FAIL  Vault $seal"; failed=$((failed+1)); fi

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
