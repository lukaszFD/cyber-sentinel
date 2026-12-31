#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for excluded devices (v3.0.0)
# ============================================================
# Run from the control machine against dev (never prod):
#   ansible/tools/test_excluded_devices.sh dev
#
# Uses real DNS data: takes the device that alone asked for the most
# pending domains, excludes it on the Allow-list page (Flask test client in
# the running container) and removes it again at the end.
#
#   D1  /allowlist has the form; a network and a non-address are refused
#   D2  with the device excluded, no pending pair lists it as a source, its
#       own domains are gone and pairs of other devices stay
#   D3  disabled in the UI: the queue is as before
#   D4  the changes are in the change log with the UI user's name
#   D5  n8n's role reads the queue with an excluded device
#
# Baseline (before v3.0.0): D1-D5 FAIL.
# ============================================================
set -uo pipefail

case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== excluded devices test on $1 ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
q() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq <<<"$1" 2>/dev/null; }
app_q() { docker exec -i postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtq' <<<"$1" 2>/dev/null; }
ui() {  # $1 action, $2 address -> HTTP status and flash text
  docker exec -i -e A="$1" -e IP="$2" ai-config-ui python - 2>/dev/null <<'PY'
import html, os, re
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS)); s["csrf"] = "tdev"
if os.environ["A"] == "page":
    r = c.get("/allowlist"); t = r.get_data(as_text=True)
    print(r.status_code, 'value="add_client"' in t)
else:
    r = c.post("/allowlist", data={"_csrf": "tdev", "action": os.environ["A"], "ip": os.environ["IP"], "note": "test_excluded_devices"},
               follow_redirects=True)
    f = re.findall(r'class="flash[^"]*"[^>]*>(.*?)</div>', r.get_data(as_text=True), re.S)
    print(r.status_code, html.unescape(re.sub(r"<[^>]+>|\s+", " ", " ".join(f))).strip())
PY
}
V=cyber_sentinel_ai.v_pending_observables

ip=$(q "SELECT source_ips FROM $V WHERE source_ips NOT LIKE '%,%'
          AND source_ips NOT IN (SELECT ip FROM cyber_sentinel_ai.excluded_clients)
        GROUP BY 1 ORDER BY count(*) DESC LIMIT 1")
[ -n "$ip" ] || { echo "no device with pending domains of its own (or the table is missing)"; echo "FAIL: 5 failed check(s)"; exit 5; }
trap 'ui delete_client "$ip" >/dev/null' EXIT
counts="SELECT count(*) || ',' || count(*) FILTER (WHERE '$ip' = ANY (string_to_array(source_ips, ', '))) || ',' || count(*) FILTER (WHERE source_ips = '$ip') FROM $V"

p=$(ui page -); net=$(ui add_client 192.0.2.0/24); bad=$(ui add_client abc)
ok D1 "$([ "$p" = "200 True" ] && [[ "$net" == *"not a single IP"* && "$bad" == *"not a single IP"* ]] && echo 1)" "page $p; network: $net; text: $bad"

IFS=, read -r all0 with0 only0 <<<"$(q "$counts")"
added=$(ui add_client "$ip")
IFS=, read -r all1 with1 only1 <<<"$(q "$counts")"
ok D2 "$([ "$only0" -gt 0 ] && [ "$with1" = 0 ] && [ "$all1" = $((all0 - only0)) ] && echo 1)" \
   "pending pairs $all0 -> $all1; of the device alone $only0 -> $only1; with the device as a source $with0 -> $with1 (${added%% —*})"
n=$(app_q "SELECT count(*) FROM $V")
ok D5 "$([ "$n" = "$all1" ] && echo 1)" "n8n's role sees ${n:-an error} pending pairs (want $all1)"

ui toggle_client "$ip" >/dev/null
IFS=, read -r all2 _ only2 <<<"$(q "$counts")"
ok D3 "$([ "$only2" = "$only0" ] && [ "$all2" = "$all0" ] && echo 1)" "disabled: $all2 pending pairs, $only2 of the device alone (want $all0, $only0)"

l=$(q "SELECT string_agg(operation, ',' ORDER BY changed_at) FROM cyber_sentinel_ai.config_change_log
       WHERE table_name = 'cyber_sentinel_ai.excluded_clients' AND row_key = '$ip'
         AND actor <> db_user AND changed_at > LOCALTIMESTAMP - interval '2 minutes'")
ok D4 "$([[ "$l" == *INSERT,UPDATE ]] && echo 1)" "change log: ${l:-none}"

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
