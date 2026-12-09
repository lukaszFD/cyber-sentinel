#!/usr/bin/env python3
# ============================================================
# Cyber Sentinel — acceptance test for #103 (architecture diagram cache)
# ============================================================
# GitHub Pages serves docs/assets/cyber_sentinel_flow.svg with
# "cache-control: max-age=600". docs/assets/js/architecture.js fetched it
# with the default cache mode, so a browser that had the OLD SVG (no
# <metadata id="cs-flow-data">) in its HTTP cache got that copy back,
# found no scenarios and left the page with the static <img>.
#
# The test reproduces that locally, without GitHub Pages or a deploy:
#   1. serves a minimal page (architecture.js + .css from the working tree,
#      <img src="assets/cyber_sentinel_flow.svg">) from a temp dir; the SVG
#      gets "Cache-Control: max-age=600" plus Last-Modified / ETag (like
#      Pages), the page, JS and CSS get "no-store",
#   2. opens the page in headless Chromium with an HTTP cache, serving the
#      OLD SVG (git rev OLD_SVG_REV, before the animated diagram),
#   3. swaps in the NEW SVG (working tree) on the server,
#   4. navigates to the page again (normal navigation, no hard reload).
#
# Checks (exit code = number of failed checks)
#   C0  step 2 shows the static <img> (old SVG has no scenarios) — test valid
#   C1  step 4 shows the .cs-flow bar with one button per scenario in the new
#       SVG's metadata plus the 3 controls (Play, Step, Restart) — 10 for
#       7 scenarios — and no static <img> left
#
# Baseline (before the fix): C1 FAIL (static <img>). After the fix: C1 PASS.
#
# Needs Python with Playwright + Chromium, e.g.:
#   python3 -m venv /tmp/pwvenv && /tmp/pwvenv/bin/pip install playwright
#   /tmp/pwvenv/bin/playwright install chromium
#   /tmp/pwvenv/bin/python ansible/tools/test_architecture_svg_cache.py
# ============================================================
import email.utils
import functools
import hashlib
import http.server
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import time

from playwright.sync_api import sync_playwright

OLD_SVG_REV = "89dc66e"  # last commit with the static (pre-#101) SVG
CONTROL_BUTTONS = 3  # Play / pause, Step, Restart
REPO = pathlib.Path(__file__).resolve().parents[2]
SVG_PATH = "docs/assets/cyber_sentinel_flow.svg"

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>#103 test</title>
<link rel="stylesheet" href="assets/css/architecture.css"></head>
<body>
<img src="assets/cyber_sentinel_flow.svg" width="900" alt="flow">
<script src="assets/js/architecture.js"></script>
</body></html>
"""


class Handler(http.server.SimpleHTTPRequestHandler):
    """Static server: SVG cacheable for 600 s with validators, rest no-store."""

    def log_message(self, *args):
        pass

    def send_head(self):
        path = self.translate_path(self.path)
        if not path.endswith(".svg") or not os.path.isfile(path):
            return super().send_head()
        data = pathlib.Path(path).read_bytes()
        etag = '"%s"' % hashlib.sha256(data).hexdigest()[:16]
        mtime = email.utils.formatdate(os.path.getmtime(path), usegmt=True)
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "max-age=600")
            self.end_headers()
            return None
        self.send_response(200)
        self.send_header("Content-Type", "image/svg+xml")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "max-age=600")
        self.send_header("Last-Modified", mtime)
        self.send_header("ETag", etag)
        self.end_headers()
        return io.BytesIO(data)

    def end_headers(self):
        if not self.path.endswith(".svg"):
            self.send_header("Cache-Control", "no-store")
        super().end_headers()


def state(page):
    page.wait_for_load_state("networkidle")
    time.sleep(0.5)
    return page.evaluate("""() => ({
        flow: !!document.querySelector('.cs-flow'),
        buttons: document.querySelectorAll('.cs-flow-bar button').length,
        img: !!document.querySelector('img[src*="cyber_sentinel_flow.svg"]'),
    })""")


def main():
    old_svg = subprocess.run(["git", "-C", str(REPO), "show", f"{OLD_SVG_REV}:{SVG_PATH}"],
                             check=True, capture_output=True).stdout
    new_svg = (REPO / SVG_PATH).read_bytes()
    if b'id="cs-flow-data"' in old_svg or b'id="cs-flow-data"' not in new_svg:
        print("SETUP FAIL: old SVG must lack and new SVG must have cs-flow-data")
        return 99
    meta = re.search(rb'<metadata id="cs-flow-data">(.*?)</metadata>', new_svg, re.S).group(1)
    meta = meta.replace(b"<![CDATA[", b"").replace(b"]]>", b"")
    expected = len(json.loads(meta)["scenarios"]) + CONTROL_BUTTONS

    failed = 0
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as profile:
        site = pathlib.Path(root)
        for sub in ("assets/js", "assets/css"):
            (site / sub).mkdir(parents=True)
        (site / "assets/js/architecture.js").write_bytes((REPO / "docs/assets/js/architecture.js").read_bytes())
        (site / "assets/css/architecture.css").write_bytes((REPO / "docs/assets/css/architecture.css").read_bytes())
        (site / "index.html").write_text(PAGE)
        svg = site / "assets/cyber_sentinel_flow.svg"
        svg.write_bytes(old_svg)
        os.utime(svg, (time.time() - 3600, time.time() - 3600))

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=root))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}/index.html"

        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(profile, headless=True)
            page = ctx.new_page()

            page.goto(url)
            s = state(page)
            ok = s["img"] and not s["flow"]
            failed += not ok
            print(f"C0 {'PASS' if ok else 'FAIL'}  old SVG served -> static <img>={s['img']}, scenario bar={s['flow']}")

            svg.write_bytes(new_svg)  # publish the new SVG (new mtime + ETag)

            page.goto(url)
            s = state(page)
            ok = s["flow"] and s["buttons"] == expected and not s["img"]
            failed += not ok
            print(f"C1 {'PASS' if ok else 'FAIL'}  new SVG published, normal reload -> scenario bar={s['flow']}, "
                  f"buttons={s['buttons']}/{expected}, static <img>={s['img']}")
            ctx.close()
        srv.shutdown()

    print(f"{'PASS' if not failed else 'FAIL'}: {failed} failed check(s)")
    return failed


if __name__ == "__main__":
    sys.exit(main())
