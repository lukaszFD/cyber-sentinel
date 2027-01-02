#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #240 (updates outside Debian's archive)
# ============================================================
#   ansible/tools/test_package_updates.sh dev
#
#   U1  the machines with Docker or Tailscale report "updates"
#   U2  current version: nothing waits
#   U3  an older docker-compose-plugin, first seen 20 days ago: one alert
#   U4  the current version again: no alert
# U3 installs the older plugin on the application VM and puts the newest one
# back. The plugin is a command; no container restarts. The alert is asked for
# in a transaction that is rolled back, no e-mail is sent.
# ============================================================
set -uo pipefail
[ "${1:-}" = dev ] || { echo "usage: $0 dev" >&2; exit 99; }
. "$(dirname "$0")/_dev_env.sh"
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
failed=0; P=docker-compose-plugin; F=/var/lib/cs-health/updates.json
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  ${3:0:200}"; failed=$((failed+1)); fi; }
apt_() { sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -qq -y --allow-downgrades install "$1" </dev/null >/dev/null 2>&1; }
days() { sudo -n /usr/local/sbin/cs-health </dev/null; sed -n 's/.*updates=\([0-9]*\).*/\1/p' /run/cs-health/status; }
alerts() { sudo -n cs-restart-check </dev/null >/dev/null 2>&1; docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq 2>&1 <<<"BEGIN; DELETE FROM cyber_sentinel_ai.health_alert_log WHERE check_name LIKE 'health:%:updates'; SELECT count(*) FROM cyber_sentinel_ai.health_alerts_due() WHERE check_name = 'health:app:updates'; ROLLBACK;"; }
a=$(sudo -n cs-restart-check show </dev/null); n=$(grep -cE '^(app|dns|tailscale) .*updates=[0-9]+' <<<"$a")
ok U1 "$([ "$n" = 3 ] && echo 1)" "$n of 3 machines"
new=$(apt-cache policy $P | sed -n 's/ *Candidate: //p'); now=$(dpkg-query -W -f '${Version}' $P)
old=$(apt-cache madison $P | awk '{print $3}' | sed -n 2p)
if [ "$now" != "$new" ]; then echo "STOP: $P really is behind; update first" >&2; exit 99; fi
d=$(days); ok U2 "$([ "$d" = 0 ] && [ "$(alerts)" = 0 ] && echo 1)" "waiting days: $d"
if [ "${d:-}" != "" ]; then
  trap 'apt_ "$P=$new"; sudo -n /usr/local/sbin/cs-health </dev/null' EXIT
  apt_ "$P=$old"; days >/dev/null
  sudo -n python3 -c "import json;p='$F';s=json.load(open(p));s['$P']['since']-=20*86400;json.dump(s,open(p,'w'))" </dev/null
  d=$(days); r=$(alerts); ok U3 "$([ "$d" = 20 ] && [ "$r" = 1 ] && echo 1)" "older version, days: $d, alerts: $r"
  apt_ "$P=$new"; d=$(days); r=$(alerts); ok U4 "$([ "$d" = 0 ] && [ "$r" = 0 ] && [ "$(dpkg-query -W -f '${Version}' $P)" = "$new" ] && echo 1)" "current again, days: $d, alerts: $r"
else ok U3 0 "no report"; ok U4 0 "no report"; fi
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
