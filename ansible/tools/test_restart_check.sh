#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #227 (machines that wait for a restart)
# ============================================================
#   ansible/tools/test_restart_check.sh dev
#
# Sets the mark of a pending restart on the DNS VM and removes it again;
# restarts nothing and sends no e-mail.
#
# Checks (exit code = number of failed checks)
#   R1  app, dns, host, tailscale and vault answer
#   R2  a mark on the DNS VM gets its time in host_status
#   R3  the time stays the same at the next check
#   R4  eight days later the health alert names the DNS VM (rolled back)
#   R5  without the mark the time is gone
#   R6  this computer, which is not the application VM, gets no answer
#
# Baseline (before #227): R1-R5 FAIL. After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== #227 restart check on dev — $(date '+%Y-%m-%d %H:%M:%S')"
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed + 1)); fi; }
app() { ssh -o BatchMode=yes "$DEV_APP" "$1" </dev/null 2>&1; }
sql() { ssh -o BatchMode=yes "$DEV_APP" 'docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq' <<<"$1" 2>&1; }
since() { app 'sudo -n cs-restart-check' >/dev/null; sql "SELECT COALESCE(restart_since::text, 'none') FROM cyber_sentinel_ai.host_status WHERE name = 'restart:dns'"; }

a=$(app 'sudo -n cs-restart-check show'); n=$(grep -cE '^(app|dns|host|tailscale|vault) (ok|restart)( |$)' <<<"$a")
ok R1 "$([ "$n" = 5 ] && echo 1)" "$(tr '\n' ',' <<<"$a")"
if ssh -o BatchMode=yes "$DEV_DNS" '[ -e /run/reboot-required ]' </dev/null; then
  echo "STOP: the DNS VM really waits for a restart; restart it first" >&2; exit 99
fi
trap 'ssh -o BatchMode=yes "$DEV_DNS" "sudo -n rm -f /run/reboot-required" </dev/null' EXIT
ssh -o BatchMode=yes "$DEV_DNS" 'sudo -n touch /run/reboot-required' </dev/null
one=$(since); two=$(since)
ok R2 "$([[ "$one" == 20* ]] && echo 1)" "waits since ${one:0:60}"
ok R3 "$([[ "$one" == 20* && "$one" = "$two" ]] && echo 1)" "next check: ${two:0:60}"
r=$(sql "BEGIN; SELECT detail FROM cyber_sentinel_ai.health_alerts_due(now() + interval '8 days') WHERE check_name = 'restart:dns'; ROLLBACK;")
ok R4 "$([[ "$r" == "Waits for a restart since "* ]] && echo 1)" "${r:0:80}"
ssh -o BatchMode=yes "$DEV_DNS" 'sudo -n rm -f /run/reboot-required' </dev/null
three=$(since); ok R5 "$([ "$three" = none ] && echo 1)" "after the restart: ${three:0:60}"
open=""; for h in $(app "awk '{print \$2}' /etc/cyber-sentinel/restart-hosts") "${DEV_APP#*@}"; do nc -z -G 2 -w 2 "$h" 9199 2>/dev/null && open+="$h "; done
ok R6 "$([ -z "$open" ] && echo 1)" "machines that answer this computer: $(wc -w <<<"$open" | tr -d ' ')"
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
