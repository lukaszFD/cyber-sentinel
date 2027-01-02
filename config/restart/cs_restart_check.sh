#!/bin/bash
# ============================================================
# Cyber Sentinel — which machines wait for a restart? (#227)
# ============================================================
# Runs every hour on the application VM (playbook 04.8). Asks itself and the
# machines in /etc/cyber-sentinel/restart-hosts ("name address port" per
# line) and writes the answers to cyber_sentinel_ai.host_status. The API Usage
# Monitor mails about a machine that has waited longer than 7 days, and about
# one that has not answered for 3 days.
#
#   cs-restart-check        ask and write
#   cs-restart-check show   only ask
# ============================================================
set -uo pipefail
LIST=/etc/cyber-sentinel/restart-hosts

ask() {  # address port -> restart | ok | nothing
  local a
  a=$(timeout 5 bash -c 'head -c 16 < /dev/tcp/"$0"/"$1"' "$1" "$2" 2>/dev/null)
  case "$a" in restart | ok) echo "$a" ;; esac
}
answers() {
  if [ -e /run/reboot-required ]; then echo "app restart"; else echo "app ok"; fi
  while read -r name address port; do
    [[ "$name" =~ ^[a-z0-9_-]{1,40}$ ]] && echo "$name $(ask "$address" "$port")"
  done < "$LIST"
}

a=$(answers)
if [ "${1:-}" = show ]; then echo "$a"; exit 0; fi
# restart_since is the time of the first check that found it. A machine that
# does not answer keeps its row; a new one gets a row, so its silence is noticed.
while read -r name state; do
  case "$state" in
    restart) echo "INSERT INTO cyber_sentinel_ai.host_status (name, ok_at, restart_since) VALUES ('restart:$name', now(), now())
      ON CONFLICT (name) DO UPDATE SET ok_at = now(), reported_at = now(), restart_since = COALESCE(host_status.restart_since, now());" ;;
    ok) echo "INSERT INTO cyber_sentinel_ai.host_status (name, ok_at) VALUES ('restart:$name', now())
      ON CONFLICT (name) DO UPDATE SET ok_at = now(), reported_at = now(), restart_since = NULL;" ;;
    *) echo "no answer from $name" >&2
      echo "INSERT INTO cyber_sentinel_ai.host_status (name, ok_at) VALUES ('restart:$name', now()) ON CONFLICT (name) DO NOTHING;" ;;
  esac
done <<<"$a" | docker exec -i postgres_db psql -U postgres -d cyber_intelligence -Xq -v ON_ERROR_STOP=1
