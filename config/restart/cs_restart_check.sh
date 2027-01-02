#!/bin/bash
# ============================================================
# Cyber Sentinel — which machines wait for a restart, and how are they? (#227, #229)
# ============================================================
# Runs every hour on the application VM (playbook 04.8). Asks itself and the
# machines in /etc/cyber-sentinel/restart-hosts ("name address port" per
# line) and writes the answers to cyber_sentinel_ai.host_status. The API Usage
# Monitor mails about a machine that has waited longer than 7 days, about one
# that has not answered for 3 days, and about a value over its limit.
#
#   cs-restart-check        ask and write
#   cs-restart-check show   only ask
# ============================================================
set -uo pipefail
LIST=/etc/cyber-sentinel/restart-hosts

# "restart" or "ok" and name=number pairs; anything else counts as no answer.
valid() { [[ "$1" =~ ^(restart|ok)(\ [a-z]{2,8}=[0-9]{1,12}){0,10}\ ?$ ]]; }
ask() {  # address port
  local a
  a=$(timeout 5 bash -c 'head -c 200 < /dev/tcp/"$0"/"$1"' "$1" "$2" 2>/dev/null | head -1)
  valid "$a" && echo "$a"
}
answers() {
  local own=ok
  [ -e /run/reboot-required ] && own=restart
  own="$own $(cat /run/cs-health/status 2>/dev/null)"
  valid "$own" && echo "app $own"
  while read -r name address port; do
    [[ "$name" =~ ^[a-z0-9_-]{1,40}$ ]] && echo "$name $(ask "$address" "$port")"
  done < "$LIST"
}
json() {  # a=1 b=2 -> {"a":1,"b":2}
  local out="" p
  for p in $1; do out+="${out:+,}\"${p%%=*}\":$((10#${p#*=}))"; done
  echo "{$out}"
}

a=$(answers)
if [ "${1:-}" = show ]; then echo "$a"; exit 0; fi
# restart_since is the time of the first check that found it. A machine that
# does not answer keeps its row; a new one gets a row, so its silence is noticed.
while read -r name state values; do
  case "$state" in
    restart | ok)
      [ "$state" = restart ] && since="COALESCE(host_status.restart_since, now())" first="now()" || since=NULL first=NULL
      echo "INSERT INTO cyber_sentinel_ai.host_status (name, ok_at, restart_since, health) VALUES ('restart:$name', now(), $first, '$(json "$values")')
      ON CONFLICT (name) DO UPDATE SET ok_at = now(), reported_at = now(), restart_since = $since, health = EXCLUDED.health;" ;;
    *) echo "no answer from $name" >&2
      echo "INSERT INTO cyber_sentinel_ai.host_status (name, ok_at) VALUES ('restart:$name', now()) ON CONFLICT (name) DO NOTHING;" ;;
  esac
done <<<"$a" | docker exec -i postgres_db psql -U postgres -d cyber_intelligence -Xq -v ON_ERROR_STOP=1
