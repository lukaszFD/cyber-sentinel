#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #160 (grouped navigation, one layout)
# ============================================================
# Every page of the AI Config UI shows a side menu in four named groups
# (Monitor, Configure, Lists, Tools) with the right item marked active, all
# existing URLs still work, Pipeline settings carries a badge when the
# settings have a dependency conflict (#77), and the layout stacks at phone
# width.
#
#   ansible/tools/test_ui_grouped_nav.sh dev
#
# Runs Flask's test client inside the ai-config-ui container against the
# host's real database. N3 changes two settings to create and remove a
# conflict; the original values are restored at the end (also on failure).
#
# Checks (exit code = number of failed checks)
#   N1  every page URL answers HTTP 200 and shows the side menu with the
#       groups Monitor, Configure, Lists, Tools in this order (16 items)
#   N2  exactly one menu item is active on every page, and it is the right
#       one (sub-pages included: prompt edit/diff/new, recon prompt,
#       blocklist patterns/prompt, verdict detail)
#   N3  the Pipeline settings badge shows the number of conflicts when the
#       Pi-hole threshold is below the AI gate, and is absent without one
#   N4  one page layout: menu + content column with a max width; a phone
#       media query stacks the menu above the content
#   N5  the old top bar is gone; login page has no menu
#
# Baseline (before #160): N1-N5 FAIL. After: all PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac

echo "== #160 grouped navigation test on $env ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" bash -s <<'REMOTE'
set -uo pipefail
docker exec -i ai-config-ui python - <<'PY'
import re
import app as m

c = m.app.test_client()
anon = m.app.test_client()
with c.session_transaction() as s:
    s["user"] = next(iter(m.USERS))
    s["csrf"] = "t160"

failed = 0
def ok(cid, cond, msg):
    global failed
    print(f"{cid} {'PASS' if cond else 'FAIL'}  {msg}")
    if not cond:
        failed += 1

GROUPS = ["Monitor", "Configure", "Lists", "Tools"]
with m.app.test_request_context(), m.db(readonly=True) as conn:
    pv = conn.execute("SELECT version FROM prompt_templates ORDER BY is_active DESC, version DESC LIMIT 1").fetchone()
    vid = conn.execute("SELECT analysis_result_id AS id FROM cyber_sentinel_ai.v_verdicts_ui ORDER BY analyzed_at DESC LIMIT 1").fetchone()

# URL -> label of the menu item that must be active
pages = {
    "/": "Overview", "/verdicts": "Verdicts", "/recon": "Deep recon", "/recon/prompt": "Deep recon",
    "/api-usage": "API usage", "/audit": "Change log", "/settings": "Pipeline settings",
    "/prompts": "Prompts", "/prompts/new": "Prompts", "/threat-levels": "Threat scale",
    "/allowlist": "Allow-list", "/trusted": "Trusted infra", "/blocklists": "Blocklists",
    "/blocklists/patterns": "Blocklists", "/blocklists/prompt": "Blocklists",
    "/simulator": "Simulator", "/sandbox": "Sandbox", "/internet-access": "Internet access",
}
if pv:
    pages[f"/prompts/{pv['version']}"] = "Prompts"
    pages[f"/prompts/{pv['version']}/diff"] = "Prompts"
if vid:
    pages[f"/verdicts/{vid['id']}"] = "Verdicts"

def nav_of(html):
    mm = re.search(r'<nav class="sidenav".*?</nav>', html, re.S)
    return mm.group(0) if mm else ""

def strip(s):
    return re.sub(r"<[^>]+>", " ", s)

# N1 + N2
bad1, bad2 = [], []
for url, want in pages.items():
    r = c.get(url)
    html = r.get_data(as_text=True)
    nav = nav_of(html)
    heads = re.findall(r'<div class="nav-group-title">([^<]+)</div>', nav)
    items = re.findall(r'<a class="nav-item[^"]*"', nav)
    if r.status_code != 200 or heads != GROUPS or len(items) != 19:
        bad1.append(f"{url}:{r.status_code}/{heads}/{len(items)}")
    act = re.findall(r'<a class="nav-item[^"]*"[^>]*aria-current="page"[^>]*>(.*?)</a>', nav, re.S)
    labels = [" ".join(strip(a).split()) for a in act]
    labels = [re.sub(r"\s*\d+$", "", l) for l in labels]  # drop a badge number
    if labels != [want]:
        bad2.append(f"{url}:{labels}")
ok("N1", not bad1, f"{len(pages)} pages, 200 + 4 groups + 19 items" + (f"; bad {bad1}" if bad1 else ""))
ok("N2", not bad2, f"one right active item on {len(pages)} pages" + (f"; bad {bad2}" if bad2 else ""))

# N3: conflict badge
def snap():
    with m.app.test_request_context(), m.db(readonly=True) as conn:
        return {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM ai_settings WHERE key IN "
            "('pihole_block_enabled','pihole_block_min_vt_malicious','vt_gate_min_malicious')")}
orig = snap()
def setv(vals):
    with m.app.test_request_context(), m.db() as conn:
        for k, v in vals.items():
            conn.execute("UPDATE ai_settings SET value = %s WHERE key = %s", (v, k))
def badge(url="/verdicts"):
    nav = nav_of(c.get(url).get_data(as_text=True))
    mm = re.search(r'<span class="nav-badge"[^>]*>(\d+)</span>', nav)
    return int(mm.group(1)) if mm else None
try:
    gate = max(int(orig["vt_gate_min_malicious"]), 2)
    setv({"pihole_block_enabled": 1, "vt_gate_min_malicious": gate, "pihole_block_min_vt_malicious": gate - 1})
    with_conflict = (badge("/verdicts"), badge("/settings"))
    setv({"pihole_block_min_vt_malicious": gate})
    without = badge("/verdicts")
    ok("N3", with_conflict == (1, 1) and without is None,
       f"badge with conflict (gate {gate}, block {gate - 1}) on verdicts/settings = {with_conflict}; without = {without}")
finally:
    setv(orig)
    left = {k: v for k, v in snap().items() if v != orig[k]}
    print(f"   restored: {'all original values' if not left else 'NOT restored: ' + str(left)}")
    if left:
        failed += 1

# N4: layout + phone media query in the stylesheet
html = c.get("/settings").get_data(as_text=True)
css = c.get("/static/style.css").get_data(as_text=True)
phone = re.search(r"@media \(max-width: *\d+px\) *\{(?:[^{}]*\{[^{}]*\})*?[^{}]*\.layout *\{[^}]*flex-direction: *column", css)
layout = ('<div class="layout">' in html and re.search(r'<main class="[^"]*content', html) is not None
          and re.search(r"\.content(\.page)? *\{[^}]*max-width", css) is not None)
ok("N4", layout and phone is not None, f"layout wrapper + content max-width {layout}, phone stacking rule {phone is not None}")

# N5: old top bar gone, login without menu
login = anon.get("/login").get_data(as_text=True)
topbar, login_menu = 'class="topbar"' in html, 'class="sidenav"' in login
ok("N5", not topbar and not login_menu and anon.get("/login").status_code == 200,
   f"top bar on settings {topbar}, menu on login {login_menu}")

print(f"{'PASS' if failed == 0 else 'FAIL'}: {failed} failed check(s)")
raise SystemExit(failed)
PY
REMOTE
