#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — the images we build ourselves carry no old leftovers
# ============================================================
# Code scanning listed 52 findings in postgres_db (30 of them in gosu) and
# 5 in dns_log_processor (libraries bundled with pip).
#
#   ansible/tools/test_own_images.sh dev
#
# Read-only. Checks (exit code = number of failed checks)
#   G1  postgres_db: gosu is the small script, not the Go program
#   G2  postgres_db: the server runs as postgres; PostgreSQL 16, glibc 2.36 (#107)
#   G3  postgres_db: no waiting Debian security update for libc6, zlib1g, libpam0g
#   G4  ai-config-ui and dns_log_processor: no pip in the image
#   G5  no files of the old Vault unsealer on the app VM
#   G6  AI Config UI login: "next" never leaves the site
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== own images on dev — $(date '+%Y-%m-%d %H:%M:%S')"
{
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; fi; }
is() { [ "$1" = "$2" ] && echo 1; }
g=$(docker exec postgres_db sh -c 'head -c 9 "$(command -v gosu)"' </dev/null | tr -d '\0' | head -1)
ok G1 "$(is "$g" '#!/bin/sh')" "gosu starts with: $(printf %s "$g" | tr -cd '[:print:]')"
u=$(docker exec postgres_db stat -c %U /proc/1 </dev/null); v=$(docker exec postgres_db postgres -V </dev/null); l=$(docker exec postgres_db sh -c 'ldd --version | head -1' </dev/null)
case "$u $v $l" in "postgres postgres (PostgreSQL) 16."*" 2.36") r=1 ;; *) r=0 ;; esac
ok G2 "$r" "user $u, $v, glibc ${l##* }"
n=$(docker exec -u root postgres_db sh -c 'mkdir -p /tmp/l && apt-get -o Dir::State::lists=/tmp/l update >/dev/null 2>&1 && apt-get -o Dir::State::lists=/tmp/l -s upgrade | grep -cE "^Inst (libc6|zlib1g|libpam0g) "; rm -rf /tmp/l' </dev/null)
ok G3 "$(is "$n" 0)" "waiting updates: $n"
p=$(docker exec ai-config-ui sh -c 'python -m pip --version >/dev/null 2>&1 && echo pip || echo none' </dev/null)
ok G4 "$(is "$p" none)" "ai-config-ui: $p"
f=$(ls ~/Dockerfile.unsealer ~/unsealer.py 2>/dev/null | wc -l | tr -d ' ')
ok G5 "$(is "$f" 0)" "unsealer files: $f"
docker exec -i ai-config-ui python - <<'PY'
import os
os.environ.setdefault("AI_UI_SECRET_KEY", "x")
import app
app._check_password = lambda u, p: True
app.app.config["TESTING"] = True
bad = []
for nxt in ("https://evil.example/", "//evil.example/", "/\\evil.example/", "\\\\evil.example", "/\t/evil.example", "javascript:alert(1)", "/settings"):
    c = app.app.test_client()
    c.get("/login")
    with c.session_transaction() as s:
        token = s.get("csrf_token") or s.get("csrf") or s.get("_csrf") or ""
    r = c.post("/login", query_string={"next": nxt}, data={"username": "t", "password": "t", "csrf_token": token, "_csrf": token, "csrf": token})
    where = r.headers.get("Location", f"no redirect, {r.status_code}")
    if where != ("/settings" if nxt == "/settings" else "/"):
        bad.append(f"{nxt!r} -> {where}")
print("G6 " + ("FAIL  " + "; ".join(bad) if bad else "PASS  6 foreign addresses go to the start page, /settings works"))
PY
REMOTE
ssh -o BatchMode=yes "$DEV_DNS" 'docker exec dns_log_processor python -m pip --version >/dev/null 2>&1 && echo "G4 FAIL  dns_log_processor: pip" || echo "G4 PASS  dns_log_processor: none"' </dev/null
} | tee /tmp/cs_own_images.$$
n=$(grep -c ' FAIL ' /tmp/cs_own_images.$$); m=$(grep -c ' PASS ' /tmp/cs_own_images.$$); rm -f /tmp/cs_own_images.$$
[ $((n + m)) = 7 ] || { echo "only $((n + m)) of 7 checks ran"; n=$((n + 1)); }
[ "$n" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $n failed check(s)"
exit "$n"
