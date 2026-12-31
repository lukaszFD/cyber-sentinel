#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #77 (settings dependencies)
# ============================================================
# The Settings page of the AI Config UI must stop combinations that break
# or silently bypass the n8n flow, warn about odd ones before saving, save
# related values in one go with a diff, and be simpler to read.
#
#   ansible/tools/test_settings_dependencies.sh dev
#
# Runs Flask's test client inside the ai-config-ui container against the
# host's real database (the same code path as a browser). Every value it
# changes is restored at the end (also on failure); the changes and the
# restore show up in config_change_log, like any UI edit.
#
# Checks (exit code = number of failed checks)
#   S1  POST /settings/check returns errors, warnings, diff and the path summary
#   S2  Pi-hole block threshold below the AI gate (blocking on) -> save
#       refused, database unchanged
#   S3  existing hard errors still refused: vt_reserve_per_hour x 24 >=
#       vt_daily_limit; vt_low_max >= vt_medium_max
#   S4  warning case (gate <= vt_low_max): refused without confirmation,
#       saved with it
#   S5  three related values (gate, Pi-hole threshold, e-mail score) in one
#       POST: /settings/check lists all three in the diff, one save stores them
#   S6  page: path summary, rows of dependent settings marked with their
#       master switch, Advanced sections
#   S7  an EXISTING conflict (block threshold below the gate, as in the
#       defaults 5 < 10) does not block saving an unrelated value; the page
#       shows it as "Existing conflict"; a save that changes the Pi-hole
#       threshold but keeps the conflict is refused
#
# Baseline (before #77): S1, S2, S4, S5, S6 FAIL; S3, S7 PASS. After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

echo "== #77 settings dependencies test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
docker exec -i ai-config-ui python - <<'PY'
import math
import app as m

c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS))
    s["csrf"] = "t77"

def snap():
    with m.app.test_request_context(), m.db(readonly=True) as conn:
        return {r["key"]: (r["value"], r["text_value"])
                for r in conn.execute("SELECT key, value, text_value FROM ai_settings")}

orig = snap()
num = lambda k: float(orig[k][0])
failed = 0

def ok(cid, cond, msg):
    global failed
    print(f"{cid} {'PASS' if cond else 'FAIL'}  {msg}")
    if not cond:
        failed += 1

def form(changes, ack=False):
    f = {"_csrf": "t77"}
    for k, (v, t) in orig.items():
        cur = t if t is not None else m.fmt_num(v)
        f["o__" + k] = cur
        f["v__" + k] = str(changes.get(k, cur))
    if ack:
        f["ack_warnings"] = "1"
    return f

def restore():
    now = snap()
    with m.app.test_request_context(), m.db() as conn:
        for k, (v, t) in orig.items():
            if now.get(k) != (v, t):
                if t is not None:
                    conn.execute("UPDATE ai_settings SET text_value = %s WHERE key = %s", (t, k))
                else:
                    conn.execute("UPDATE ai_settings SET value = %s WHERE key = %s", (v, k))

def changed_keys():
    now = snap()
    return sorted(k for k in orig if now.get(k) != orig[k])

def save(changes, ack=False):
    r = c.post("/settings", data=form(changes, ack), follow_redirects=True)
    return r.get_data(as_text=True)

try:
    gate = int(num("vt_gate_min_malicious"))
    low, med = int(num("vt_low_max")), int(num("vt_medium_max"))
    pmin = int(num("pihole_block_min_vt_malicious"))

    # S1
    r = c.post("/settings/check", data=form({"vt_gate_min_malicious": gate + 1}))
    j = r.get_json(silent=True) if r.status_code == 200 else None
    ok("S1", bool(j) and all(k in j for k in ("errors", "warnings", "diff", "summary")),
       f"/settings/check -> HTTP {r.status_code}, keys {sorted(j) if j else '-'}")

    # S2: block threshold below the gate, blocking on
    bad = {"pihole_block_enabled": 1, "vt_gate_min_malicious": max(gate, 2), "pihole_block_min_vt_malicious": max(gate, 2) - 1}
    page = save(bad)
    ch = changed_keys(); restore()
    ok("S2", not ch and "Pi-hole" in page, f"gate {bad['vt_gate_min_malicious']}, block from {bad['pihole_block_min_vt_malicious']}: changed {ch or 'nothing'}")

    # S3: existing hard errors
    daily = int(num("vt_daily_limit"))
    save({"vt_reserve_per_hour": math.ceil(daily / 24)})
    a = changed_keys(); restore()
    save({"vt_low_max": med, "vt_medium_max": med})
    b = changed_keys(); restore()
    ok("S3", not a and not b, f"reserve x24 >= daily: changed {a or 'nothing'}; low = medium: changed {b or 'nothing'}")

    # S4: warning (gate <= vt_low_max) needs confirmation
    warn = {"vt_gate_min_malicious": low, "pihole_block_min_vt_malicious": max(pmin, low)}
    page = save(warn)
    without = changed_keys(); restore()
    save(warn, ack=True)
    with_ack = changed_keys(); restore()
    ok("S4", not without and "vt_gate_min_malicious" in with_ack,
       f"gate {low} (= vt_low_max): without confirmation changed {without or 'nothing'}; with confirmation changed {with_ack}")

    # S5: three related values in one save, diff lists them
    g2 = min(med, gate + 1) if gate + 1 <= med else gate
    if g2 == gate:
        g2 = max(low + 1, gate - 1)
    three = {"vt_gate_min_malicious": g2, "pihole_block_min_vt_malicious": max(pmin, g2) + 1,
             "email_min_score": 4 if int(num("email_min_score")) != 4 else 3}
    r = c.post("/settings/check", data=form(three))
    j = r.get_json(silent=True) if r.status_code == 200 else {}
    diff_keys = sorted(d.get("key") for d in (j or {}).get("diff", []))
    save(three, ack=True)
    stored = changed_keys(); restore()
    ok("S5", diff_keys == sorted(three) and stored == sorted(three),
       f"diff {diff_keys}; one save stored {stored}")

    # S6: page structure
    g = c.get("/settings").get_data(as_text=True)
    parts = {"summary": 'id="path-summary"' in g, "depends": 'data-depends-on="ai_enabled"' in g,
             "advanced": 'class="advanced"' in g}
    ok("S6", all(parts.values()), f"page parts {parts}")

    # S7: existing conflict does not block unrelated saves
    with m.app.test_request_context(), m.db() as conn:
        conn.execute("UPDATE ai_settings SET value = 1 WHERE key = 'pihole_block_enabled'")
        conn.execute("UPDATE ai_settings SET value = %s WHERE key = 'pihole_block_min_vt_malicious'", (max(1, gate - 1),))
    state = snap()
    def form2(changes):
        f = {"_csrf": "t77"}
        for k, (v, t) in state.items():
            cur = t if t is not None else m.fmt_num(v)
            f["o__" + k] = cur
            f["v__" + k] = str(changes.get(k, cur))
        return f
    ttl = int(num("cache_ttl_days"))
    c.post("/settings", data=form2({"cache_ttl_days": ttl + 1 if ttl < 365 else ttl - 1}), follow_redirects=True)
    after = snap()
    unrelated_saved = after["cache_ttl_days"] != state["cache_ttl_days"]
    shown = "Existing conflict" in c.get("/settings").get_data(as_text=True)
    state = after
    c.post("/settings", data=form2({"pihole_block_min_vt_malicious": max(1, gate - 2)}), follow_redirects=True)
    kept_refused = snap()["pihole_block_min_vt_malicious"] == state["pihole_block_min_vt_malicious"]
    restore()
    ok("S7", unrelated_saved and shown and kept_refused,
       f"existing conflict: unrelated save {unrelated_saved}, shown {shown}, threshold change keeping it refused {kept_refused}")
finally:
    restore()
    left = changed_keys()
    print(f"   restored: {'all original values' if not left else 'NOT restored: ' + str(left)}")
    if left:
        failed += 1

print(f"{'PASS' if failed == 0 else 'FAIL'}: {failed} failed check(s)")
raise SystemExit(failed)
PY
REMOTE
