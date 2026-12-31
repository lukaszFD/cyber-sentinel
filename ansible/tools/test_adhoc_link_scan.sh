#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #171 (ad-hoc link scan on the Sandbox
# page: external CTI only, no secrets leave, nothing runs on the server)
# ============================================================
#   ansible/tools/test_adhoc_link_scan.sh dev
#
# Needs the n8n workflow "Adhoc Link Scan" (AdhocLinkScan001) published on
# the host: L2, L3 and L5 wait for real runs (VirusTotal, abuse.ch and
# urlscan.io are called for test hosts under example.com, one URLhaus URL
# and https://example.com/ — one private urlscan.io scan per run).
# Changes adhoc_scan_daily_limit for L6 and restores it; removes every
# ad-hoc scan row it created. Do not run it in parallel with other tests
# that change settings.
#
# Checks (exit code = number of failed checks)
#   L1  /sandbox has the form; a link with user:pw@, a JWT-like path segment,
#       ?token= and #fragment is reduced to scheme://host/path-before-secret;
#       the preview shows only the reduced link; a submit with a tampered
#       hidden field is reduced again; no secret in the database
#   L2  the n8n run never saw a secret; VirusTotal was asked by URL id
#       (GET /urls/<sha256>) and never through the submit endpoint
#   L3  no urlscan.io scan without the second click; with it, one scan that
#       urlscan.io itself reports as private (task.visibility of the result)
#   L4  nothing in the stack resolved the scanned host (dns_queries)
#   L5  a URL listed by URLhaus -> verdict hit, nothing added to
#       blocklist_entries; the test host -> "no known hits"
#   L6  the daily limit refuses the next request
#   L7  provider text with HTML is shown escaped
#
# Baseline (before #171): L1-L7 FAIL.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

echo "== #171 ad-hoc link scan test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
RUN=$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')
SECRET="S3cr3tT0k3n${RUN}Zq"
export RUN SECRET
q() { docker exec -i postgres_db psql -U postgres -d cyber_intelligence -XAtq 2>/dev/null; }
T0=$(echo "SELECT to_char(now() - interval '5 seconds', 'YYYY-MM-DD HH24:MI:SS+00');" | q)
export T0

# ---- UI part (Flask test client against the real database) ----
ui_out=$(docker exec -i -e RUN="$RUN" -e SECRET="$SECRET" ai-config-ui python - 2>&1 <<'PY'
import os, re, html
import app as m
RUN, SECRET = os.environ["RUN"], os.environ["SECRET"]
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS)); s["csrf"] = "t171"
host = f"l1-{RUN}.example.com"
jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlMTIzNDU2"
full = f"https://user:pw{SECRET}@{host}/reset/{jwt}/next?token={SECRET}#frag{SECRET}"
want = f"https://{host}/reset/"
page = c.get("/sandbox").get_data(as_text=True)
form = "data-adhoc-form" in page
r = c.post("/sandbox", data={"_csrf": "t171", "action": "preview", "link": full}, follow_redirects=True)
prev = r.get_data(as_text=True)
shown = html.unescape(prev)
m1 = re.search(r'name="reduced" value="([^"]*)"', prev)
reduced = html.unescape(m1.group(1)) if m1 else None
leak_prev = SECRET in shown or jwt in shown or "user:pw" in shown
ok_prev = form and reduced == want and not leak_prev
# submit with a tampered hidden field: the server must reduce again
r = c.post("/sandbox", data={"_csrf": "t171", "action": "submit", "reduced": full, "urlscan": ""}, follow_redirects=True)
print("L1_FORM", int(form), "PREVIEW", reduced, "LEAK", int(leak_prev), "OK", int(ok_prev))
print("RESP_LEAK", int(SECRET in html.unescape(r.get_data(as_text=True))))
# L3b: explicit urlscan.io scan of a harmless page
r = c.post("/sandbox", data={"_csrf": "t171", "action": "submit", "reduced": "https://example.com/", "urlscan": "1"},
           follow_redirects=True)
print("L3_SUBMIT", r.status_code)
PY
)
echo "$ui_out" | sed 's/^/   ui: /'
host_l1="l1-${RUN}.example.com"

form=$(echo "$ui_out" | sed -n 's/^L1_FORM \([01]\).*/\1/p')
prev_ok=$(echo "$ui_out" | sed -n 's/.* OK \([01]\)$/\1/p')
resp_leak=$(echo "$ui_out" | sed -n 's/^RESP_LEAK \([01]\)$/\1/p')
row=$(echo "SELECT id || '|' || url FROM cyber_sentinel_sandbox.adhoc_scans WHERE host = '$host_l1' ORDER BY id DESC LIMIT 1;" | q)
dbleak=$(echo "SELECT (SELECT count(*) FROM cyber_sentinel_sandbox.adhoc_scans WHERE url LIKE '%$SECRET%' OR results::text LIKE '%$SECRET%')
             + (SELECT count(*) FROM cyber_sentinel_ai.api_call_log WHERE called_at >= '$T0' AND (message LIKE '%$SECRET%' OR fqdn LIKE '%$SECRET%'))
             + (SELECT count(*) FROM cyber_sentinel_ai.config_change_log WHERE changed_at >= '$T0' AND (old_data::text || new_data::text) LIKE '%$SECRET%');" | q)
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
ok L1 "$([ "$form" = 1 ] && [ "$prev_ok" = 1 ] && [ "$resp_leak" = 0 ] && [ "${row#*|}" = "https://$host_l1/reset/" ] && [ "${dbleak:-1}" = 0 ] && echo 1)" \
   "form=${form:-?} preview ok=${prev_ok:-?} stored='${row#*|}' secret in DB rows=${dbleak:-?} secret in response=${resp_leak:-?}"

# ---- wait for the n8n runs (up to 4 min) ----
id_l1=${row%%|*}
for _ in $(seq 1 48); do
  st=$(echo "SELECT string_agg(status, ',') FROM cyber_sentinel_sandbox.adhoc_scans WHERE requested_at >= '$T0';" | q)
  echo "$st" | grep -qE 'queued|running|waiting' || break
  sleep 5
done
st=$(echo "SELECT string_agg(id || ':' || status || ':' || COALESCE(verdict, '-'), ' ') FROM cyber_sentinel_sandbox.adhoc_scans WHERE requested_at >= '$T0';" | q)
echo "   rows: ${st:-none}"

n8ndb=$(docker exec n8n-server sh -c 'ls /home/node/.n8n/database.sqlite* 2>/dev/null' | tr '\n' ' ')
cnt() { docker exec -e P="$1" -e F="$n8ndb" n8n-server sh -c 'cat $F 2>/dev/null | grep -a -o -F -e "$P" | wc -l' 2>/dev/null | tr -d ' '; }
# Same, extended regex: request bodies are stored as JSON inside a string (\"key\":\"value\").
cntE() { docker exec -e P="$1" -e F="$n8ndb" n8n-server sh -c 'cat $F 2>/dev/null | grep -a -o -E -e "$P" | wc -l' 2>/dev/null | tr -d ' '; }
sha=$(echo "SELECT url_sha256 FROM cyber_sentinel_sandbox.adhoc_scans WHERE id = ${id_l1:-0};" | q)
s_secret=$(cnt "$SECRET"); s_id=$(cnt "virustotal.com/api/v3/urls/${sha:-none}"); s_submit=$(cnt 'virustotal.com/api/v3/urls"')
ok L2 "$([ -n "$sha" ] && [ "${s_secret:-1}" = 0 ] && [ "${s_id:-0}" -ge 1 ] && [ "${s_submit:-1}" = 0 ] && echo 1)" \
   "secret in n8n data=${s_secret:-?}; GET /urls/<sha256> seen=${s_id:-?}; submit endpoint seen=${s_submit:-?}"

scans=$(echo "SELECT count(*) FROM cyber_sentinel_ai.api_call_log WHERE caller = 'adhoc' AND provider = 'urlscan' AND endpoint = 'scan' AND called_at >= '$T0';" | q)
l3row=$(echo "SELECT urlscan_scan_wanted || ':' || COALESCE(urlscan_state, '-') FROM cyber_sentinel_sandbox.adhoc_scans WHERE requested_at >= '$T0' AND url = 'https://example.com/';" | q)
l1scan=$(echo "SELECT COALESCE(urlscan_state, '-') FROM cyber_sentinel_sandbox.adhoc_scans WHERE id = ${id_l1:-0};" | q)
# urlscan.io's own answer: the result of the scan says how visible it is
priv=$(echo "SELECT count(*) FROM cyber_sentinel_sandbox.adhoc_scans s, jsonb_array_elements(s.results) x
             WHERE s.requested_at >= '$T0' AND x->>'provider' = 'urlscan' AND x->>'endpoint' = 'scan'
               AND x->'details'->>'visibility' = 'private';" | q)
ok L3 "$([ "${scans:-0}" = 1 ] && [ "$l1scan" = "-" ] && echo "$l3row" | grep -qE '^(t|true):(submitted|done)$' && [ "${priv:-0}" -ge 1 ] && echo 1)" \
   "urlscan.io scans since start=${scans:-?} (want 1); L1 row urlscan=${l1scan:-?}; scan row=${l3row:-none}; urlscan.io reports visibility private=${priv:-?}"

dq=$(echo "SELECT count(*) FROM cyber_sentinel.dns_queries WHERE timestamp >= '$T0'::timestamptz AT TIME ZONE 'Europe/Warsaw' AND domain ILIKE '%${RUN}%';" | q)
ok L4 "$([ "${dq:-1}" = 0 ] && echo 1)" "DNS queries for the test host from the stack: ${dq:-?}"

# ---- L5: one URL listed by URLhaus (fetched with the UI's own abuse.ch key) ----
bad=$(docker exec -i ai-config-ui python - 2>/dev/null <<'PY'
import json, os, urllib.request
req = urllib.request.Request("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/50/",
                             headers={"Auth-Key": os.environ.get("AI_UI_ABUSE_API_KEY", "")})
data = json.load(urllib.request.urlopen(req, timeout=20))
for u in data.get("urls", []):
    url = u.get("url", "")
    if url.startswith(("http://", "https://")) and "?" not in url and "#" not in url and "@" not in url \
            and url.count("/") >= 3 and not any(len(p) >= 16 for p in url.split("/")[3:]):
        print(url); break
PY
)
bl_before=$(echo "SELECT count(*) FROM cyber_sentinel_ai.blocklist_entries;" | q)
v5="-"
if [ -n "$bad" ]; then
  docker exec -i -e URL5="$bad" ai-config-ui python - >/dev/null 2>&1 <<'PY'
import os, app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS)); s["csrf"] = "t171"
c.post("/sandbox", data={"_csrf": "t171", "action": "submit", "reduced": os.environ["URL5"], "urlscan": ""})
PY
  for _ in $(seq 1 36); do
    v5=$(echo "SELECT status || ':' || COALESCE(verdict, '-') FROM cyber_sentinel_sandbox.adhoc_scans WHERE requested_at >= '$T0' ORDER BY id DESC LIMIT 1;" | q)
    case "$v5" in done:*|error:*) break;; esac
    sleep 5
  done
fi
bl_after=$(echo "SELECT count(*) FROM cyber_sentinel_ai.blocklist_entries;" | q)
v1=$(echo "SELECT COALESCE(verdict, '-') FROM cyber_sentinel_sandbox.adhoc_scans WHERE id = ${id_l1:-0};" | q)
ok L5 "$([ "$v5" = "done:hit" ] && [ "$v1" = no_known_hits ] && [ "$bl_before" = "$bl_after" ] && echo 1)" \
   "URLhaus URL -> ${v5}; test host -> ${v1:-?}; blocklist entries ${bl_before:-?} -> ${bl_after:-?}"

# ---- L6, L7 (UI against the database) ----
uo=$(docker exec -i -e RUN="$RUN" ai-config-ui python - 2>&1 <<'PY'
import os, html, app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS)); s["csrf"] = "t171"
with m.app.test_request_context(), m.db() as conn:
    orig = conn.execute("SELECT value FROM ai_settings WHERE key = 'adhoc_scan_daily_limit'").fetchone()
    used = conn.execute("SELECT count(*) AS n FROM cyber_sentinel_sandbox.adhoc_scans "
                        "WHERE requested_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'").fetchone()["n"]
try:
    if orig is None:
        raise RuntimeError("no adhoc_scan_daily_limit setting")
    with m.app.test_request_context(), m.db() as conn:
        conn.execute("UPDATE ai_settings SET value = %s WHERE key = 'adhoc_scan_daily_limit'", (max(used, 1),))
    before = used
    r = c.post("/sandbox", data={"_csrf": "t171", "action": "submit",
                                 "reduced": f"https://l6-{os.environ['RUN']}.example.com/", "urlscan": ""},
               follow_redirects=True)
    with m.app.test_request_context(), m.db(readonly=True) as conn:
        after = conn.execute("SELECT count(*) AS n FROM cyber_sentinel_sandbox.adhoc_scans WHERE host LIKE %s",
                             (f"l6-{os.environ['RUN']}%",)).fetchone()["n"]
    print("L6", int(after == 0 and "limit" in r.get_data(as_text=True).lower()), f"rows for the refused host={after}")
finally:
    if orig is not None:
        with m.app.test_request_context(), m.db() as conn:
            conn.execute("UPDATE ai_settings SET value = %s WHERE key = 'adhoc_scan_daily_limit'", (orig["value"],))
PY
)
echo "$uo" | grep -v '^L6 ' | sed 's/^/   ui: /'
l6=$(echo "$uo" | sed -n 's/^L6 \([01]\) \(.*\)/\1/p'); l6m=$(echo "$uo" | sed -n 's/^L6 [01] \(.*\)/\1/p')
ok L6 "$([ "$l6" = 1 ] && echo 1)" "${l6m:-refusal not seen}"

x=$(echo "INSERT INTO cyber_sentinel_sandbox.adhoc_scans (requested_by, url, host, url_sha256, status, verdict, results, finished_at)
          VALUES ('test171', 'https://l7-$RUN.example.com/', 'l7-$RUN.example.com', repeat('0', 64), 'done', 'no_known_hits',
                  '[{\"provider\": \"urlscan\", \"outcome\": \"no_hit\", \"summary\": \"<script>alert(171)</script><b>x</b>\"}]', now())
          RETURNING id;" | q)
l7=$(docker exec -i ai-config-ui python - 2>/dev/null <<'PY'
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS)); s["csrf"] = "t171"
p = c.get("/sandbox").get_data(as_text=True)
print(int("&lt;script&gt;alert(171)" in p and "<script>alert(171)" not in p))
PY
)
ok L7 "$([ "$l7" = 1 ] && [ -n "$x" ] && echo 1)" "provider HTML escaped on the page: ${l7:-?} (synthetic row ${x:-not created})"

# ---- clean-up ----
gone=$(echo "DELETE FROM cyber_sentinel_sandbox.adhoc_scans WHERE requested_at >= '$T0' OR requested_by = 'test171' RETURNING 1;" | q | wc -l)
echo "   removed test rows: $gone"
echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
