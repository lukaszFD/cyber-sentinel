#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for the panel: pipeline diagram (#82),
# verdict review (#79), presets (#140) and settings snapshots (#141)
# ============================================================
#   ansible/tools/test_ui_review_and_sets.sh dev
#
# Runs Flask's test client inside the ai-config-ui container against the
# host's real database. Settings are put back at the end, also on failure;
# the snapshot and the labels it writes are removed (as postgres).
#
# Checks (exit code = number of failed checks)
#   F1  / shows the six steps and each number equals the database
#   F2  a click on a step lists exactly as many verdicts as its number
#   V1  the review queue lists only AI verdicts without a label, Deep Recon
#       disagreements first
#   V2  a label is saved with a copy of the verdict; saving again corrects it
#   V3  the statistics per prompt version equal a calculation by hand
#   V4  a missing or wrong score saves nothing
#   V5  a label is stored without a foreign key (survives a verdict reset)
#   P1  three presets, each shows its differences to the current settings
#   P2  applying a preset changes exactly the listed settings, with one
#       change log row for each; the page then says "in use"
#   P3  a preset with warnings is refused until they are confirmed
#   N1  a snapshot holds every setting; restoring it brings all values back
#   N2  a snapshot whose values break a rule is refused, nothing changes
#   D1  the panel's role cannot change a snapshot or delete a label
#
# Baseline (before these issues): all FAIL. After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== panel test (#82 #79 #140 #141) on dev ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
psql_su() { docker exec postgres_db psql -U postgres -d cyber_intelligence -v ON_ERROR_STOP=1 -qAtc "$1" </dev/null; }
cleanup() {
  psql_su "DELETE FROM cyber_sentinel_dw.verdict_review WHERE notes LIKE 't79 synthetic%'" >/dev/null 2>&1
  psql_su "DELETE FROM cyber_sentinel_ai.settings_snapshots WHERE note LIKE 't141 synthetic%'" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup
docker exec -i ai-config-ui python - <<'PY'
import json, re
import psycopg
import app as m
c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS)); s["csrf"] = "t79"
failed = 0
def ok(cid, cond, msg):
    global failed
    print(f"{cid} {'PASS' if cond else 'FAIL'}  {msg}")
    failed += 0 if cond else 1
def rows(sql, *a):
    with m.app.test_request_context(), m.db(readonly=True) as conn:
        return conn.execute(sql, a).fetchall()
def run(sql, *a):
    with m.app.test_request_context(), m.db() as conn:
        conn.execute(sql, a)
def post(url, **f):
    f["_csrf"] = "t79"
    return c.post(url, data=f)
def get(url):
    r = c.get(url); return r.status_code, r.get_data(as_text=True)
def settings():
    return {r["key"]: (r["text_value"] if r["text_value"] is not None else r["value"])
            for r in rows("SELECT key, value, text_value FROM ai_settings")}
def guarded(ids, fn):
    try:
        fn()
    except Exception as exc:
        for i in ids:
            ok(i, False, f"{exc.__class__.__name__}: {str(exc).splitlines()[0][:120]}")

def flow(window):
    m.LAST_24H = f"at_tz >= now() - interval '{window}'"    # a second round over all history: dev may have a quiet day
    _, html = get("/")
    shown = {k: int(n) for k, n in re.findall(r'data-flow="(\w+)" data-value="(\d+)"', html)}
    a24 = "v.analyzed_at >= (now() AT TIME ZONE 'UTC') - interval '" + window + "'"
    off = "(v.ai_status <> 'skipped' OR v.ai_error LIKE 'AI switched off%%')"
    r = rows(f"""SELECT count(*) AS n1, count(*) FILTER (WHERE {off}) AS n2,
        count(*) FILTER (WHERE v.ai_status IN ('ok', 'failed')) AS n3,
        count(*) FILTER (WHERE v.ai_status = 'ok' AND v.final_score <> v.rule_score) AS n4,
        count(*) FILTER (WHERE {off} AND v.final_score >= (SELECT value FROM ai_settings WHERE key = 'email_min_score')) AS n5,
        count(*) FILTER (WHERE EXISTS (SELECT 1 FROM pihole_block_log b WHERE b.analysis_result_id = v.analysis_result_id
                                       AND b.status IN ('blocked', 'already_blocked'))) AS n6
        FROM v_verdicts_ui v WHERE {a24}""")[0]
    want = dict(zip(("in", "gate", "ai", "changed", "mail", "blocked"), r.values()))
    ok("F1", shown == want, f"last {window}: shown {shown}, database {want}")
    listed = {k: len(re.findall(r'data-verdict-id="', get(f"/verdicts?step={k}&limit=500")[1])) for k in want}
    ok("F2", listed == {k: min(v, 500) for k, v in want.items()}, f"listed {listed}")
for w in ("10 years", "24 hours"):
    guarded(("F1", "F2"), lambda: flow(w))

def review():
    st, html = get("/review")
    q = re.findall(r'data-queue-id="(\d+)" data-prio="(\d)"', html)
    ids = [int(i) for i, _ in q]; prio = [int(p) for _, p in q]
    src = {r["analysis_result_id"]: r for r in rows("SELECT * FROM v_verdicts_ui WHERE analysis_result_id = ANY(%s)", ids)}
    labelled = {r["analysis_result_id"] for r in rows("SELECT analysis_result_id FROM cyber_sentinel_dw.verdict_review")}
    p0 = all((src[i]["recon_supports_verdict"] == "contradicts" or
              (src[i]["recon_proposed_score"] or src[i]["final_score"]) != src[i]["final_score"]) == (p == 0) for i, p in zip(ids, prio))
    ok("V1", st == 200 and len(q) >= 2 and prio == sorted(prio) and p0
       and all(src[i]["ai_status"] == "ok" for i in ids) and not labelled & set(ids),
       f"{len(q)} in the queue, order {prio[:12]}")
    a, b = ids[0], ids[1]
    post(f"/verdicts/{a}/review", expected_score="1", explanation_ok="0", hallucination="1", notes="t79 synthetic a")
    post(f"/verdicts/{a}/review", expected_score="2", explanation_ok="1", notes="t79 synthetic a")
    post(f"/verdicts/{b}/review", expected_score="4", notes="t79 synthetic b")
    lab = {r["analysis_result_id"]: r for r in rows("SELECT * FROM cyber_sentinel_dw.verdict_review WHERE notes LIKE 't79 synthetic%%'")}
    la = lab.get(a, {})
    same = all(la.get(k) == src[a][k] for k in ("fqdn", "rule_score", "final_score", "prompt_version", "recon_proposed_score"))
    ok("V2", len(lab) == 2 and same and la["expected_score"] == 2 and la["explanation_ok"] is True and la["hallucination"] is False,
       f"{len(lab)} labels, copy equal {same}, corrected score {la.get('expected_score')}")
    allr = rows("SELECT * FROM cyber_sentinel_dw.verdict_review WHERE ai_status = 'ok'")
    good = True; seen = []
    _, html = get("/review")
    for ver in {r["prompt_version"] or "—" for r in allr}:
        g = [r for r in allr if (r["prompt_version"] or "—") == ver]
        da = [abs(r["final_score"] - r["expected_score"]) for r in g]; dr = [abs(r["rule_score"] - r["expected_score"]) for r in g]
        want = [str(len(g)), f"{100 * da.count(0) / len(g):.0f}%", f"{sum(da) / len(g):.2f}", f"{sum(dr) / len(g):.2f}",
                str(sum(x < y for x, y in zip(da, dr))), str(sum(x > y for x, y in zip(da, dr))), str(sum(r["hallucination"] for r in g))]
        got = re.findall(r"<td>(.*?)</td>", re.search(r'data-review-version="%s">(.*?)</tr>' % re.escape(ver), html, re.S).group(1))[:7]
        good &= got == want; seen.append((ver, got))
    ok("V3", good, f"{seen}")
    third = ids[2] if len(ids) > 2 else b
    n0 = len(rows("SELECT 1 FROM cyber_sentinel_dw.verdict_review"))
    for bad in ("", "0", "6", "x"):
        post(f"/verdicts/{third}/review", expected_score=bad, notes="t79 synthetic bad")
    ok("V4", len(rows("SELECT 1 FROM cyber_sentinel_dw.verdict_review")) == n0, f"{n0} labels before and after four wrong posts")
    fk = rows("SELECT count(*) AS n FROM pg_constraint WHERE contype = 'f' AND conrelid = 'cyber_sentinel_dw.verdict_review'::regclass")[0]["n"]
    ok("V5", fk == 0, f"foreign keys {fk}")
guarded(("V1", "V2", "V3", "V4", "V5"), review)

orig = settings()
def restore():
    for k, v in orig.items():
        run(f"UPDATE ai_settings SET {'text_value' if isinstance(v, str) else 'value'} = %s WHERE key = %s", v, k)

def sets():
    post("/settings/sets", action="save", note="t141 synthetic start")
    snap = rows("SELECT * FROM settings_snapshots WHERE note = 't141 synthetic start'")
    presets = rows("SELECT * FROM settings_presets ORDER BY sort")
    _, html = get("/settings/sets")
    def shown(name):
        sec = re.search(r'data-preset="%s">(.*?)</section>' % name, html, re.S).group(1)
        return set(re.findall(r'data-diff="(\w+)"', sec)), sec
    def differs(p):
        cur = settings()
        return {k for k, v in p["settings"].items() if m.Decimal(str(v)) != cur[k]}
    ok("P1", len(presets) == 3 and all(shown(p["name"])[0] == differs(p) for p in presets),
       f"{[(p['name'], len(differs(p))) for p in presets]}")
    applied, refused, warned = [], [], 0
    for p in presets:
        restore()
        diff = differs(p); _, html = get("/settings/sets"); _, sec = shown(p["name"])
        if "ack_warnings" in sec:
            warned += 1
            before = settings(); post("/settings/sets", action="preset", ref=p["name"])
            refused.append(settings() == before)
        last = rows("SELECT COALESCE(max(id), 0) AS n FROM config_change_log")[0]["n"]
        before = settings()
        post("/settings/sets", action="preset", ref=p["name"], ack_warnings="1")
        now = settings(); changed = {k for k in now if now[k] != before[k]}
        logged = {r["row_key"] for r in rows("SELECT row_key FROM config_change_log WHERE id > %s AND table_name = 'cyber_sentinel_ai.ai_settings'", last)}
        _, html = get("/settings/sets")
        applied.append(changed == diff == logged and "in use" in shown(p["name"])[1])
    ok("P2", all(applied), f"vt_saver, balanced, vigilant applied exactly: {applied}")
    if not warned:      # make one: an e-mail threshold above the block score of the preset
        restore()
        print("   no preset gives a warning with today's settings; P3 uses the rule itself")
        with m.app.test_request_context(), m.db(readonly=True) as conn:
            plan = m._plan_set(conn, {"email_min_score": 5, "pihole_block_enabled": 1, "pihole_block_min_score": 3})
        refused.append(bool(plan["new_warnings"]))
    ok("P3", all(refused), f"{warned} preset(s) with warnings, refused without a confirmation: {refused}")
    full = set(snap[0]["settings"]) == set(orig) if snap else False
    post("/settings/sets", action="restore", ref=str(snap[0]["id"]), ack_warnings="1")
    back = settings()
    ok("N1", full and back == orig, f"snapshot holds {len(snap[0]['settings'])} of {len(orig)} settings, all values back {back == orig}")
    bad = dict(snap[0]["settings"], vt_low_max=20, vt_medium_max=5)
    run("INSERT INTO settings_snapshots (created_by, note, settings) VALUES ('test', 't141 synthetic bad', %s)", json.dumps(bad))
    bid = rows("SELECT id FROM settings_snapshots WHERE note = 't141 synthetic bad'")[0]["id"]
    post("/settings/sets", action="restore", ref=str(bid), ack_warnings="1")
    ok("N2", settings() == orig, "LOW limit above MEDIUM: nothing changed")
try:
    guarded(("P1", "P2", "P3", "N1", "N2"), sets)
finally:
    restore()
    left = [k for k, v in settings().items() if v != orig[k]]
    print(f"   settings restored: {'all' if not left else 'NOT ' + str(left)}")
    failed += bool(left)
denied = 0
for sql in ("UPDATE settings_snapshots SET note = 'x' WHERE false", "DELETE FROM settings_snapshots WHERE false",
            "DELETE FROM cyber_sentinel_dw.verdict_review WHERE false", "UPDATE settings_presets SET title = 'x' WHERE false"):
    try:
        run(sql)
    except psycopg.errors.InsufficientPrivilege:
        denied += 1
    except psycopg.Error:
        pass
ok("D1", denied == 4, f"{denied} of 4 writes denied")
raise SystemExit(failed)
PY
f=$?
cleanup
echo "$([ $f -eq 0 ] && echo PASS || echo FAIL): $f failed check(s)"
exit $f
REMOTE
