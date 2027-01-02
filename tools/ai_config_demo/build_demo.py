#!/usr/bin/env python3
"""Builds the AI Config UI demo of the docs: docs/demo/ai-config/.

The pages come from the real app (config/ai_config_ui): its templates, style
sheet, app.js and setting descriptions, with the default values from
config/postgres. Only the database is replaced, by the sample rows below.
demo.js does in the browser what the server does for POST /settings/check.

Run it after every change of config/ai_config_ui or of a default setting:

    python3 -m venv ~/ai_config_demo_venv
    ~/ai_config_demo_venv/bin/pip install -r config/ai_config_ui/requirements.txt
    ~/ai_config_demo_venv/bin/python tools/ai_config_demo/build_demo.py           # write
    ~/ai_config_demo_venv/bin/python tools/ai_config_demo/build_demo.py --check   # only compare

Sample data only: .example domains and documentation addresses, never a real one.
"""
import json
import os
import re
import sys
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "config" / "ai_config_ui"
OUT = ROOT / "docs" / "demo" / "ai-config"
NOW = datetime(2026, 1, 15, 18, 0)
# Example values that differ from the defaults: the AI and Pi-hole start at the same number.
EXAMPLE = {"vt_gate_min_malicious": Decimal(5)}

os.environ.update(AI_UI_DB_USER="demo", AI_UI_DB_PASSWORD="demo", AI_UI_SECRET_KEY="demo" * 8,
                  AI_UI_USERS=json.dumps({"demo": "demo-demo-demo"}), AI_UI_COOKIE_SECURE="false")
sys.dont_write_bytecode = True
sys.path.insert(0, str(UI))
import app as ui  # noqa: E402


def settings_rows():
    rows = {}
    for sql in sorted((ROOT / "config" / "postgres").glob("*.sql")):
        for key, num, text, category in re.findall(
                r"\(\s*'(\w+)',\s*(-?[\d.]+|NULL)\s*,\s*(?:'([^']*)',\s*)?'(pipeline|scoring)'", sql.read_text()):
            if key in ui.SETTING_HELP:
                rows[key] = {"key": key, "value": None if num == "NULL" else EXAMPLE.get(key, Decimal(num)),
                             "text_value": text or None, "category": category, "description": "",
                             "updated_at": NOW - timedelta(days=3)}
    missing = set(ui.SETTING_HELP) - set(rows)
    if missing:
        sys.exit(f"no default value found for: {', '.join(sorted(missing))}")
    return [rows[k] for k in sorted(rows)]


def verdict(n, hours, fqdn, rule, final, ai="ok", recon=None):
    return {"analysis_result_id": n, "at_tz": NOW - timedelta(hours=hours), "fqdn": fqdn, "rule_score": rule,
            "final_score": final, "score_delta": final - rule, "ai_status": ai, "recon_status": recon,
            "recon_proposed_score": None}


VERDICTS = [verdict(105, .3, "login-check.example", 4, 4, recon="done"), verdict(104, 2, "free-prizes.example", 3, 4),
            verdict(103, 5, "cdn-stats.example", 3, 2), verdict(102, 9, "update-now.example", 3, 3),
            verdict(101, 20, "bad-files.example", 4, 4, recon="done")]


class Rows(list):
    def fetchall(self):
        return list(self)

    def fetchone(self):
        return self[0] if self else None


class SampleDb:
    """Answers the queries of the two pages, recognised by a part of their text."""

    def execute(self, sql, params=()):
        for part, rows in self.answers():
            if part in sql:
                return Rows(dict(r) for r in rows)
        raise LookupError(f"build_demo.py has no sample rows for this query: {sql}")

    @staticmethod
    def answers():
        return [
            ("to_regclass", [{"ok": True}]),
            ("to_regproc", [{"ok": True}]),
            ("FROM health_problems()", []),
            ("FROM host_status", [
                {"name": n, "health": h, "restart_since": None, "age": timedelta(minutes=20),
                 "backup_age": timedelta(hours=9) if n == "host" else None}
                for n, h in (("app", {"disk": 21, "mem": 64, "updates": 0}), ("dns", {"disk": 18, "mem": 41, "updates": 3}),
                             ("host", {"disk": 15, "mem": 58, "temp": 47, "ssd": 100, "wear": 2}))]),
            ("WITH s AS", [{"in": 34, "gate": 9, "ai": 9, "changed": 2, "mail": 7, "blocked": 4}]),
            ("FROM ai_settings", settings_rows()),
            ("FROM v_vt_budget", [{"used_today": 212, "daily_limit": 500, "remaining_today": 288, "reserve": 35,
                                   "resets_local": datetime(2026, 1, 16, 1, 0)}]),
            ("SELECT created_at, fqdn, observable_ip", [
                {"created_at": v["at_tz"], "fqdn": v["fqdn"], "observable_ip": "192.0.2.10", "vt_malicious": n,
                 "status": "blocked", "message": None}
                for v, n in zip(VERDICTS, (12, 9, 0, 6, 14)) if n]),
            ("SELECT analysis_result_id, status FROM pihole_block_log",
             [{"analysis_result_id": n, "status": "blocked"} for n in (105, 104, 102, 101)]),
            ("max(analyzed_at) AS age", [{"age": timedelta(minutes=18), "n7": 41, "failed7": 0, "mail7": 9}]),
            ("FROM v_verdicts_ui ORDER BY", VERDICTS),
            ("max(day) AS d", [{"d": date(2026, 1, 14)}]),
            ("FROM cyber_sentinel_dw.etl_log", [{"status": "ok", "day": date(2026, 1, 14), "error": None,
                                                "finished_at": NOW}]),
            ("::date <", [{"b": False}]),
            ("FROM workflow_heartbeat", [{"run_age": timedelta(seconds=40)}]),
            ("FROM workflow_failure_alerts", []),
            ("FROM blocklist_entries", [{"n": 3}]),
            ("FROM unblock_reviews", [{"n": 2}]),
            ("FROM retro_hits", [{"n": 0}]),
            ("FROM engram_proposals", [{"n": 0}]),
            ("FROM deep_recon", [{"n": 1}]),
            ("FROM prompt_templates WHERE is_active", [{"version": "1.0", "notes": "Sample prompt",
                                                        "created_at": NOW - timedelta(days=30), "chars": 5200}]),
            ("count(*) AS n FROM prompt_templates", [{"n": 1}]),
            ("FROM domain_allowlist_sync_log", [{"started_at": NOW - timedelta(days=2), "status": "ok"}]),
            ("FROM domain_allowlist ", [{"source": "manual", "is_active": True, "n": 4},
                                        {"source": "tranco", "is_active": True, "n": 10000}]),
            ("FROM trusted_infrastructure", [{"active": 12, "total": 12}]),
            ("FROM config_change_log", [{"changed_at": NOW - timedelta(days=3), "actor": "demo",
                                         "table_name": "cyber_sentinel_ai.ai_settings", "operation": "UPDATE",
                                         "row_key": "vt_gate_min_malicious"}]),
        ]


@contextmanager
def sample_db(readonly=False):
    yield SampleDb()


PAGES = {"/settings": "index.html", "/": "overview.html"}
BAR = ('<div class="demo-bar"><strong>Demo</strong> Sample data. Change what you like: nothing is saved or sent. '
       '<a href="../../">Back to the docs</a></div>')


def static_page(html):
    def href(m):
        path, _, anchor = m[1].partition("#")
        if path in PAGES:
            return f'href="{PAGES[path]}{"#" + anchor if anchor else ""}"'
        return 'href="#" data-not-in-demo'
    html = html.replace("/static/", "")
    html = re.sub(r'href="(/[^"]*)"', href, html)
    html = re.sub(r'<form method="post" action="/logout".*?</form>', "", html, flags=re.S)
    html = re.sub(r'\s*<input type="hidden" name="_csrf"[^>]*>', "", html)
    data = json.dumps({"help": {k: {f: h[f] for f in ("label", "min", "max", "integer", "stage", "text", "pattern")
                                    if f in h} for k, h in ui.SETTING_HELP.items()},
                       "pihole_gate_keys": ui.PIHOLE_GATE_KEYS, "step_master": ui.STEP_MASTER,
                       "steps": list(ui.PIPELINE_STEPS)}, ensure_ascii=False).replace("<", "\\u003c")
    html = html.replace('  <script src="app.js" defer></script>',
                        '  <link rel="stylesheet" href="demo.css">\n'
                        '  <meta name="robots" content="noindex">\n'
                        f'  <script type="application/json" id="demo-data">{data}</script>\n'
                        '  <script src="demo.js" defer></script>\n  <script src="app.js" defer></script>')
    html = html.replace("<body>", "<body>\n" + BAR)
    left = re.findall(r'(?:href|src|action)="/[^"]*"', html)
    if left or "demo.js" not in html:
        sys.exit(f"the page still points to the server: {left}")
    return re.sub(r"[ \t]+\n", "\n", re.sub(r"\n\s*\n+", "\n", html)).rstrip() + "\n"


def build():
    ui.db = sample_db
    client = ui.app.test_client()
    with client.session_transaction() as s:
        s["user"] = "demo"
    files = {}
    for url, name in PAGES.items():
        resp = client.get(url)
        if resp.status_code != 200:
            sys.exit(f"{url}: HTTP {resp.status_code}")
        files[name] = static_page(resp.get_data(as_text=True))
    for f in ("style.css", "app.js"):
        files[f] = (UI / "static" / f).read_text()
    for f in ("demo.js", "demo.css"):
        files[f] = (Path(__file__).parent / f).read_text()
    return files


if __name__ == "__main__":
    ui.app.testing = True
    files = build()
    old = [n for n, text in files.items() if not (OUT / n).exists() or (OUT / n).read_text() != text]
    if "--check" in sys.argv:
        sys.exit(f"out of date, run build_demo.py: {', '.join(old)}" if old else print("demo is up to date"))
    OUT.mkdir(parents=True, exist_ok=True)
    for name in old:
        (OUT / name).write_text(files[name])
    print(f"{OUT.relative_to(ROOT)}: {len(old)} file(s) written")
