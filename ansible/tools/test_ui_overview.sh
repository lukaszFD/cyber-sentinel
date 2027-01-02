#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #161 (Overview: status tiles,
# needs your attention, latest verdicts)
# ============================================================
# The start page of the AI Config UI answers "is the pipeline working, and
# is anything waiting for me?" with live values from the database.
#
#   ansible/tools/test_ui_overview.sh dev
#
# Runs Flask's test client inside the ai-config-ui container against the
# host's real database. O3 changes two settings (restored at the end, also
# on failure); O4 adds one synthetic failed row to cyber_sentinel_dw.etl_log
# (as postgres, day 1999-01-01) and removes it again. O7 and O8 add synthetic
# rows (named t233) and change the time of the last run of the main workflow;
# both are put back.
#
# Checks (exit code = number of failed checks)
#   O1  / answers 200 with four status tiles: workflow, vt, verdicts, dw
#   O2  tile values equal the database: VirusTotal used/limit, verdicts in
#       the last 7 days (+ AI failed), last nightly load day; the workflow
#       tile is "off" when the main workflow did not run for 15 minutes, else
#       "stale" exactly when the newest verdict is older than 24 h
#   O3  "Needs your attention" lists a settings conflict (link to Pipeline
#       settings) when one exists and not otherwise; blocklist candidates
#       are listed exactly when some wait for review
#   O4  a failed nightly load is shown in the dw tile and under attention
#   O5  "Latest verdicts": at most 5 rows, newest first (same first id as
#       the database), link to the Verdicts page
#
#   O6  no table of settings; a link to Pipeline settings instead (#233)
#   O7  attention lists an unblock proposal, a Retro hunt match that was not
#       blocked and a workflow stopped by the Failure Guard (#233)
#   O8  a main workflow that is silent for 20 minutes: tile "off" and listed
#       under attention; after claim_next_observable() neither (#233)
#
# Baseline (before #161): O1-O5 FAIL; before #233: O6-O8 FAIL. After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

echo "== #161 overview test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
psql_su() { docker exec postgres_db psql -U postgres -d cyber_intelligence -v ON_ERROR_STOP=1 -qAtc "$1"; }
beat=$(psql_su "SELECT last_run_at FROM cyber_sentinel_ai.workflow_heartbeat WHERE workflow = 'main'" 2>/dev/null)
set_beat() {  # a time, or empty = no row
  psql_su "DELETE FROM cyber_sentinel_ai.workflow_heartbeat WHERE workflow = 'main'" >/dev/null 2>&1
  [ -z "$1" ] || psql_su "INSERT INTO cyber_sentinel_ai.workflow_heartbeat VALUES ('main', '$1') ON CONFLICT (workflow) DO NOTHING" >/dev/null 2>&1
}
cleanup() {
  psql_su "DELETE FROM cyber_sentinel_dw.etl_log WHERE error = 't161 synthetic';
           DELETE FROM cyber_sentinel_ai.unblock_reviews WHERE fqdn = 't233.example';
           DELETE FROM cyber_sentinel_ai.retro_hits WHERE domain = 't233.example';
           DELETE FROM cyber_sentinel_ai.workflow_failure_alerts WHERE workflow_id = 't233';" >/dev/null
}
trap 'cleanup; set_beat "$beat"' EXIT
cleanup

run_py() { docker exec -i -e T161_PHASE="$1" ai-config-ui python - <<'PY'
import os, re
import app as m

phase = os.environ["T161_PHASE"]
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS))
    s["csrf"] = "t161"
failed = 0
def ok(cid, cond, msg):
    global failed
    print(f"{cid} {'PASS' if cond else 'FAIL'}  {msg}")
    if not cond:
        failed += 1
def q(sql, *a):
    with m.app.test_request_context(), m.db(readonly=True) as conn:
        return conn.execute(sql, a).fetchone()
def page():
    return c.get("/").get_data(as_text=True)
def tile(html, name):
    mm = re.search(r'<div class="tile[^"]*" data-tile="%s"[^>]*>(.*?)</div>\s*<!-- /tile -->' % name, html, re.S)
    return mm.group(0) if mm else ""
def attention(html):
    return re.findall(r'data-attention="([a-z_-]+)"', html)

if phase == "main":
    r = c.get("/")
    html = r.get_data(as_text=True)
    tiles = {t: bool(tile(html, t)) for t in ("workflow", "vt", "verdicts", "dw")}
    ok("O1", r.status_code == 200 and all(tiles.values()), f"HTTP {r.status_code}, tiles {tiles}")

    # O2
    vt = q("SELECT used_today, daily_limit FROM v_vt_budget")
    n7 = q("SELECT count(*) AS n, count(*) FILTER (WHERE ai_status = 'failed') AS f FROM v_verdicts_ui "
           "WHERE analyzed_at >= (now() AT TIME ZONE 'UTC') - interval '7 days'")
    last = q("SELECT max(day) AS d FROM cyber_sentinel_dw.etl_log WHERE job = 'load_day' AND status = 'ok'")
    age = q("SELECT (max(analyzed_at) < (now() AT TIME ZONE 'UTC') - interval '24 hours') AS stale, "
            "max(analyzed_at) IS NULL AS none FROM v_verdicts_ui")
    tv, tn, td, tw = tile(html, "vt"), tile(html, "verdicts"), tile(html, "dw"), tile(html, "workflow")
    try:
        silent = q("SELECT COALESCE(now() - max(last_run_at) > interval '15 minutes', true) AS s FROM workflow_heartbeat")["s"]
    except m.psycopg.Error:   # before #233
        silent = False
    want_state = "off" if silent else "stale" if (age["stale"] or age["none"]) else "ok"
    checks = {
        "vt": f'data-value="{vt["used_today"]}/{vt["daily_limit"]}"' in tv,
        "verdicts": f'data-value="{n7["n"]}"' in tn and f'data-failed="{n7["f"]}"' in tn,
        "dw": (f'data-day="{last["d"]}"' if last["d"] else 'data-day=""') in td,
        "workflow": f'data-state="{want_state}"' in tw,
    }
    ok("O2", all(checks.values()),
       f"{checks} (vt {vt['used_today']}/{vt['daily_limit']}, 7d {n7['n']}/{n7['f']} failed, dw {last['d']}, workflow {want_state})")

    # O3
    def snap():
        with m.app.test_request_context(), m.db(readonly=True) as conn:
            return {r["key"]: r["value"] for r in conn.execute(
                "SELECT key, value FROM ai_settings WHERE key IN "
                "('pihole_block_enabled','pihole_block_min_vt_malicious','vt_gate_min_malicious')")}
    def setv(vals):
        with m.app.test_request_context(), m.db() as conn:
            for k, v in vals.items():
                conn.execute("UPDATE ai_settings SET value = %s WHERE key = %s", (v, k))
    orig = snap()
    try:
        gate = max(int(orig["vt_gate_min_malicious"]), 2)
        setv({"pihole_block_enabled": 1, "vt_gate_min_malicious": gate, "pihole_block_min_vt_malicious": gate - 1})
        h1 = page()
        with_c = "settings" in attention(h1) and re.search(r'data-attention="settings".*?href="/settings"', h1, re.S) is not None
        setv({"pihole_block_min_vt_malicious": gate})
        without_c = "settings" not in attention(page())
    finally:
        setv(orig)
        left = {k: v for k, v in snap().items() if v != orig[k]}
        print(f"   restored: {'all original values' if not left else 'NOT restored: ' + str(left)}")
        if left:
            failed += 1
    cand = q("SELECT count(*) AS n FROM blocklist_entries WHERE status = 'candidate'")["n"]
    bl_ok = ("blocklists" in attention(html)) == (cand > 0)
    ok("O3", with_c and without_c and bl_ok,
       f"settings conflict listed {with_c}, absent without {without_c}; blocklist candidates {cand}, listed iff > 0 {bl_ok}")

    # O6
    rows6 = re.search(r'<h2>Pipeline settings</h2>', html)
    ok("O6", not rows6 and 'href="/settings">Pipeline settings</a>.' in html, f"settings table {rows6 is not None}, page {len(html)} bytes")

    # O5
    rows = re.findall(r'<tr data-latest-id="(\d+)"', html)
    newest = q("SELECT analysis_result_id AS id FROM v_verdicts_ui ORDER BY analyzed_at DESC, analysis_result_id DESC LIMIT 1")
    want_first = str(newest["id"]) if newest else None
    o5 = len(rows) <= 5 and (rows[:1] == [want_first] if want_first else rows == []) and re.search(r'href="/verdicts"[^>]*>All verdicts', html) is not None
    ok("O5", o5, f"{len(rows)} rows, first {rows[:1]} (database {want_first}), 'All verdicts' link {re.search(r'href=.?/verdicts.?[^>]*>All verdicts', html) is not None}")
elif phase == "waiting":   # synthetic rows of O7 are present, the main workflow is silent
    html = page()
    a = attention(html)
    ok("O7", {"unblock", "retro", "guard"} <= set(a) and "t233 workflow" in html, f"listed: {a}")
    ok("O8a", 'data-state="off"' in tile(html, "workflow") and "workflow" in a, f"silent for 20 minutes: {tile(html, 'workflow')[:110]!r}")
elif phase == "running":
    html = page()
    ok("O8b", re.search(r'data-state="(ok|stale)"', tile(html, "workflow")) is not None and "workflow" not in attention(html),
       "after a run: tile not off, nothing under attention")
else:  # phase "dwfail": a synthetic failed nightly load is present
    html = page()
    td = tile(html, "dw")
    ok("O4", 'data-state="error"' in td and "dw" in attention(html),
       f"dw tile error {'data-state=\"error\"' in td}, listed under attention {'dw' in attention(html)}".replace('\\"', '"'))
raise SystemExit(failed)
PY
}

run_py main; a=$?
psql_su "INSERT INTO cyber_sentinel_dw.etl_log (job, day, status, error, started_at) VALUES ('load_day', '1999-01-01', 'error', 't161 synthetic', now())" >/dev/null
run_py dwfail; b=$?
psql_su "INSERT INTO cyber_sentinel_ai.unblock_reviews (fqdn, blocked_at, status) VALUES ('t233.example', now(), 'proposed');
         INSERT INTO cyber_sentinel_ai.retro_hits (domain, ioc, first_query, last_query, queries, blocked, clients)
         VALUES ('t233.example', 't233.example', now(), now(), 2, 1, '{}');
         INSERT INTO cyber_sentinel_ai.workflow_failure_alerts (workflow_id, workflow_name, failures, deactivated)
         VALUES ('t233', 't233 workflow', 10, true);" >/dev/null
set_beat "$(psql_su "SELECT now() - interval '20 minutes'")"
run_py waiting; w=$?
# The function the workflow calls every minute; rolled back, except for the time.
psql_su "BEGIN; SELECT count(*) FROM cyber_sentinel_ai.claim_next_observable(); CREATE TEMP TABLE t AS TABLE cyber_sentinel_ai.workflow_heartbeat;
         SELECT last_run_at FROM t WHERE workflow = 'main'; ROLLBACK;" > /tmp/t233_beat 2>/dev/null
set_beat "$(tail -1 /tmp/t233_beat)"; rm -f /tmp/t233_beat
run_py running; n=$?
cleanup
left=$(psql_su "SELECT count(*) FROM cyber_sentinel_dw.etl_log WHERE error = 't161 synthetic'")
echo "   synthetic etl_log rows left: $left"
f=$((a + b + w + n + (left != 0)))
echo "$([ $f -eq 0 ] && echo PASS || echo FAIL): $f failed check(s)"
exit $f
REMOTE
