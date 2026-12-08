#!/usr/bin/env python3
"""Checks for the animated architecture diagram (#101). Run after `mkdocs build`.

  python3 tools/architecture/check_flow.py [site_dir]

- the SVG in docs/ is up to date with build_flow_svg.py and is valid XML
- every scenario step points at existing nodes / edges
- every link in the diagram resolves to a page and anchor of the built site
- the Architecture page loads architecture.js and architecture.css
- architecture.js parses (JavaScriptCore via osascript on macOS, else skipped)
Prints PASS/FAIL per check; exit code = number of failures.
"""
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", ".."))
SVG = os.path.join(ROOT, "docs", "assets", "cyber_sentinel_flow.svg")
JS = os.path.join(ROOT, "docs", "assets", "js", "architecture.js")
SITE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "site")
NS = {"s": "http://www.w3.org/2000/svg"}
fails = 0


def result(ok, msg):
    global fails
    if not ok:
        fails += 1
    print(f"  {'PASS' if ok else 'FAIL'}  {msg}")


class Ids(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.scripts, self.css = set(), [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag == "link" and a.get("rel") == "stylesheet":
            self.css.append(a.get("href", ""))


def page_ids(path):
    p = Ids()
    with open(path, encoding="utf-8") as f:
        p.feed(f.read())
    return p


# 1. generated file up to date
sys.path.insert(0, os.path.dirname(__file__))
import build_flow_svg as b  # noqa: E402

b.validate()
fresh = b.build()
with open(SVG, encoding="utf-8") as f:
    current = f.read()
result(fresh == current, "docs/assets/cyber_sentinel_flow.svg matches build_flow_svg.py (re-run the builder if not)")

# 2. XML and structure — of the SVG the built site serves
SITE_SVG = os.path.join(SITE, "assets", "cyber_sentinel_flow.svg")
if not os.path.exists(SITE_SVG):
    result(False, f"{SITE_SVG} missing (run: .venv/bin/mkdocs build --strict)")
    sys.exit(fails)
svg = ET.parse(SITE_SVG).getroot()
nodes = {g.get("data-node") for g in svg.iter("{http://www.w3.org/2000/svg}g") if g.get("data-node")}
edges = {g.get("id")[2:] for g in svg.iter("{http://www.w3.org/2000/svg}g") if (g.get("id") or "").startswith("e-")}
meta = svg.find(".//s:metadata[@id='cs-flow-data']", NS)
data = json.loads(meta.text) if meta is not None else {"scenarios": []}
result(meta is not None and len(data["scenarios"]) > 0, "SVG carries the scenarios (<metadata id=cs-flow-data>)")
result(len(nodes) == len(b.N) and len(edges) == len(b.E),
       f"SVG has {len(nodes)} nodes and {len(edges)} edges with stable IDs")
bad = [(sc["id"], x) for sc in data["scenarios"] for st in sc["steps"]
       for x in st["edges"] + st["nodes"] if x not in edges and x not in nodes]
result(not bad and data["scenarios"], f"{len(data['scenarios'])} scenarios, "
       f"{sum(len(sc['steps']) for sc in data['scenarios'])} steps reference existing elements {bad or ''}")
untitled = [g.get("data-node") for g in svg.iter("{http://www.w3.org/2000/svg}g")
            if g.get("data-node") and g.find("s:title", NS) is None]
result(not untitled, f"every node has a hover title {untitled or ''}")

# 3. links resolve in the built site
arch = os.path.join(SITE, "architecture", "index.html")
if not os.path.exists(arch):
    result(False, f"built site not found at {SITE} (run: .venv/bin/mkdocs build --strict)")
else:
    base = "https://site.invalid/architecture/"
    broken = []
    links = [a.get("href") for a in svg.iter("{http://www.w3.org/2000/svg}a")]
    for href in links:
        u = urlparse(urljoin(base, href))
        page = os.path.join(SITE, u.path.lstrip("/"), "index.html") if u.path.endswith("/") \
            else os.path.join(SITE, u.path.lstrip("/"))
        if not os.path.exists(page):
            broken.append(f"{href} (no page)")
            continue
        if u.fragment and u.fragment not in page_ids(page).ids:
            broken.append(f"{href} (no anchor)")
    result(links and not broken, f"{len(links)} diagram links resolve to existing pages and anchors {broken or ''}")

    p = page_ids(arch)
    result(any(s.endswith("assets/js/architecture.js") for s in p.scripts) and
           any(c.endswith("assets/css/architecture.css") for c in p.css),
           "Architecture page loads architecture.js and architecture.css")
    with open(arch, encoding="utf-8") as f:
        html = f.read()
    result("cyber_sentinel_flow.svg" in html, "Architecture page contains the static diagram (no-JS fallback)")

# 4. JS syntax
if sys.platform == "darwin":
    with open(JS, encoding="utf-8") as f:
        src = f.read()
    r = subprocess.run(["osascript", "-l", "JavaScript", "-e",
                        "function run(argv){ new Function(argv[0]); return 'ok' }", src],
                       capture_output=True, text=True)
    result(r.returncode == 0 and r.stdout.strip() == "ok",
           f"architecture.js parses (JavaScriptCore) {r.stderr.strip()[:200]}")
else:
    print("  SKIP  JS syntax check (macOS JavaScriptCore only)")

print(f"== RESULT check_flow: {fails} failed")
sys.exit(fails)
