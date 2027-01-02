#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #229 (health of the machines)
# ============================================================
#   ansible/tools/test_health_report.sh dev
#
#   M1  all five machines report disk and memory
#   M2  the host also reports temperature, SSD and the last VM backup
#   M3  the values are in host_status after the hourly check
#   M4  an answer that is not "word and numbers" is refused
#   M5  the Overview lists the five machines
# Read-only apart from the hourly check itself. The alert rules are in
# test_health_alerts.sh.
# ============================================================
set -uo pipefail
[ "${1:-}" = dev ] || { echo "usage: $0 dev" >&2; exit 99; }
. "$(dirname "$0")/_dev_env.sh"
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
app() { ssh -o BatchMode=yes "$DEV_APP" "$1" </dev/null 2>&1; }

a=$(app 'sudo -n cs-restart-check show')
n=$(grep -cE '^(app|dns|host|tailscale|vault) (ok|restart) disk=[0-9]+ mem=[0-9]+' <<<"$a")
ok M1 "$([ "$n" = 5 ] && echo 1)" "$n of 5 machines"
h=$(grep '^host ' <<<"$a")
ok M2 "$([[ "$h" =~ temp=[0-9]+\ ssd=[0-9]+\ wear=[0-9]+\ backup=[0-9]+ ]] && echo 1)" "${h:-no host}"
app 'sudo -n cs-restart-check' >/dev/null
n=$(ssh -o BatchMode=yes "$DEV_APP" 'docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq' 2>&1 \
  <<<"SELECT count(*) FROM cyber_sentinel_ai.host_status WHERE name LIKE 'restart:%' AND ok_at > now() - interval '2 minutes' AND (health->>'disk')::int BETWEEN 1 AND 100 AND (health->>'mem')::int BETWEEN 1 AND 100;")
ok M3 "$([ "$n" = 5 ] && echo 1)" "rows with fresh values: ${n:0:80}"
r=$(ssh -o BatchMode=yes "$DEV_APP" 'bash -s' 2>&1 <<'R'
eval "$(grep '^valid()' /usr/local/sbin/cs-restart-check)" || exit 1
for a in "ok disk=1 mem=2" "ok" "restart disk=5" "ok disk=1'); DROP TABLE x;--" "ok disk=a" "hello" "ok disk=\$(id)"; do valid "$a" && printf 1 || printf 0; done
R
)
ok M4 "$([ "$r" = 1110000 ] && echo 1)" "good, good, good, then four bad answers: ${r:0:60}"
r=$(ssh -o BatchMode=yes "$DEV_APP" 'docker exec -i ai-config-ui python -' 2>&1 <<'P' | tail -1
import re, app
app.app.config["TESTING"] = True
fn = app.app.view_functions["dashboard"]
with app.app.test_request_context("/"):
    from flask import session
    session["user"] = "test"
    html = getattr(fn, "__wrapped__", fn)()
print(",".join(re.findall(r'data-machine="(\w+)"', html)))
P
)
ok M5 "$([ "$r" = app,dns,host,tailscale,vault ] && echo 1)" "${r:0:120}"
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
