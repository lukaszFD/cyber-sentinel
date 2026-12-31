#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #162 (Pipeline settings as the path
# of a domain, step editor, VirusTotal scale, quick fixes)
# ============================================================
#   ansible/tools/test_ui_pipeline_settings.sh dev
#
# Runs Flask's test client inside the ai-config-ui container against the
# host's real database. P2/P4 change settings to create a conflict and apply
# the quick fixes; every original value is restored at the end (also on
# failure). The #77 rules are covered by test_settings_dependencies.sh.
#
# Checks (exit code = number of failed checks)
#   P1  /settings shows the 10 steps as cards in order (step number, key
#       value, one sentence, status), each linking to its editor
#   P2  card status follows the database: AI / blocking / Deep recon Off ->
#       "off"; a Pi-hole threshold below the AI gate -> steps 2 and 6
#       "conflict"; without it no card is "conflict"
#   P3  every step editor lists its linked steps as chips; the VirusTotal
#       scale carries LOW/MEDIUM levels, the AI gate and the Pi-hole
#       threshold from the database
#   P4  conflict banner with two quick fixes; without JavaScript each fix
#       is a plain form post through the same server checks: "Block from
#       <gate> instead" stores the Pi-hole threshold = gate, "Let the AI look
#       from <block>" stores the gate = threshold; no banner without conflict
#   P5  POST /settings/check also returns the step cards and the scale, so
#       the page updates them while you edit
#
# Baseline (before #162): P1-P5 FAIL. After: all PASS.
# Changes settings: do not run it at the same time as another test that does
# (test_ui_overview.sh, test_settings_dependencies.sh).
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

echo "== #162 pipeline settings test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
docker exec -i ai-config-ui python - <<'PY'
import re
import app as m

c = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS))
    s["csrf"] = "t162"
failed = 0
def ok(cid, cond, msg):
    global failed
    print(f"{cid} {'PASS' if cond else 'FAIL'}  {msg}")
    if not cond:
        failed += 1

def snap():
    with m.app.test_request_context(), m.db(readonly=True) as conn:
        return {r["key"]: (r["value"], r["text_value"])
                for r in conn.execute("SELECT key, value, text_value FROM ai_settings")}
orig = snap()
def setv(vals):
    with m.app.test_request_context(), m.db() as conn:
        for k, v in vals.items():
            conn.execute("UPDATE ai_settings SET value = %s WHERE key = %s", (v, k))
def restore():
    now = snap()
    with m.app.test_request_context(), m.db() as conn:
        for k, (v, t) in orig.items():
            if now.get(k) != (v, t):
                if t is not None:
                    conn.execute("UPDATE ai_settings SET text_value = %s WHERE key = %s", (t, k))
                else:
                    conn.execute("UPDATE ai_settings SET value = %s WHERE key = %s", (v, k))
def page():
    return c.get("/settings").get_data(as_text=True)
def cards(html):
    return re.findall(r'<a class="step-card[^"]*" href="#stage-(\d+)" data-step="(\d+)" data-status="([a-z]+)"', html)
def full_form(extra=None):
    f = {"_csrf": "t162"}
    for k, (v, t) in snap().items():
        cur = t if t is not None else m.fmt_num(v)
        f["o__" + k] = cur
        f["v__" + k] = cur
    f.update(extra or {})
    return f
val = lambda k: int(snap()[k][0])

try:
    html = page()
    cs = cards(html)
    nums = [int(n) for _, n, _ in cs]
    bodies = re.findall(r'<a class="step-card.*?</a>', html, re.S)
    filled = all(re.search(r'class="step-value">[^<]+<', b) and re.search(r'class="step-meaning">[^<]+<', b) for b in bodies)
    ok("P1", nums == list(range(1, 11)) and all(h == n for h, n, _ in cs) and filled and len(bodies) == 10,
       f"cards {nums}, value + sentence in each {filled}")

    # P2
    # gate - 1 must stay above the LOW level: a gate at or below it is a
    # warning that needs confirmation, so "Let the AI look from <block>"
    # would not save (prod thresholds: LOW <= 2, gate 3).
    gate = max(int(orig["vt_gate_min_malicious"][0]), int(orig["vt_low_max"][0]) + 2)
    setv({"ai_enabled": 0, "pihole_block_enabled": 0, "recon_enabled": 0})
    st_off = {n: s for _, n, s in cards(page())}
    setv({"ai_enabled": 1, "pihole_block_enabled": 1, "recon_enabled": 1,
          "vt_gate_min_malicious": gate, "pihole_block_min_vt_malicious": gate - 1})
    html_c = page()
    st_c = {n: s for _, n, s in cards(html_c)}
    setv({"pihole_block_min_vt_malicious": gate})
    html_n = page()
    st_n = {n: s for _, n, s in cards(html_n)}
    p2 = (st_off.get("4"), st_off.get("6"), st_off.get("7")) == ("off", "off", "off") \
        and st_c.get("2") == "conflict" and st_c.get("6") == "conflict" and "conflict" not in st_n.values()
    ok("P2", p2, f"off: 4/6/7 = {st_off.get('4')}/{st_off.get('6')}/{st_off.get('7')}; conflict: 2/6 = "
                 f"{st_c.get('2')}/{st_c.get('6')}; without conflict any 'conflict' {'conflict' in st_n.values()}")

    # P3 (state: gate, block = gate, blocking on)
    chips = {}
    for mm in re.finditer(r'<section class="card step-editor" id="stage-(\d+)"(.*?)(?=<section class="card step-editor"|<section class="card review"|</form>)', html_n, re.S):
        chips[mm.group(1)] = len(re.findall(r'class="chip" href="#stage-\d+"', mm.group(2)))
    sv = re.search(r'<svg class="vt-scale" data-low="(\d+)" data-medium="(\d+)" data-gate="(\d+)" data-pihole="(\d*)"', html_n)
    want = (str(val("vt_low_max")), str(val("vt_medium_max")), str(gate), str(gate))
    ok("P3", len(chips) >= 7 and all(v > 0 for v in chips.values()) and sv is not None and sv.groups() == want,
       f"editors with chips {dict(sorted(chips.items(), key=lambda x: int(x[0])))}; scale {sv.groups() if sv else None} want {want}")

    # P4 quick fixes as plain form posts
    banner_c = 'data-conflict-banner' in html_c
    fixes = re.findall(r'name="quickfix" value="([a-z_]+)"', html_c)
    setv({"pihole_block_min_vt_malicious": gate - 1})
    c.post("/settings", data=full_form({"quickfix": "block_from_gate"}), follow_redirects=True)
    a = (val("pihole_block_min_vt_malicious"), val("vt_gate_min_malicious"))
    setv({"vt_gate_min_malicious": gate, "pihole_block_min_vt_malicious": gate - 1})
    c.post("/settings", data=full_form({"quickfix": "ai_from_block"}), follow_redirects=True)
    b = (val("pihole_block_min_vt_malicious"), val("vt_gate_min_malicious"))
    no_banner = 'data-conflict-banner' not in html_n
    ok("P4", banner_c and sorted(fixes) == ["ai_from_block", "block_from_gate"] and a == (gate, gate)
       and b == (gate - 1, gate - 1) and no_banner,
       f"banner {banner_c}, fixes {fixes}; block_from_gate -> block/gate {a}; ai_from_block -> {b}; no banner without conflict {no_banner}")

    # P5
    restore()
    r = c.post("/settings/check", data=full_form({"v__pihole_block_enabled": "0"}))
    j = r.get_json(silent=True) or {}
    steps = j.get("steps") or []
    s6 = next((s for s in steps if s.get("n") == 6), {})
    ok("P5", len(steps) == 10 and s6.get("status") == "off" and {"low", "medium", "gate"} <= set(j.get("scale") or {}),
       f"steps {len(steps)}, step 6 with blocking Off -> {s6.get('status')}, scale keys {sorted(j.get('scale') or {})}")
finally:
    restore()
    left = sorted(k for k, v in snap().items() if v != orig[k])
    print(f"   restored: {'all original values' if not left else 'NOT restored: ' + str(left)}")
    if left:
        failed += 1

print(f"{'PASS' if failed == 0 else 'FAIL'}: {failed} failed check(s)")
raise SystemExit(failed)
PY
REMOTE
