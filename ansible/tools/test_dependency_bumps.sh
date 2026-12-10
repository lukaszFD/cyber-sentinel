#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for the Dependabot bumps
# (PRs #124 #125 #127 #128 #129: Python 3.13 base of the self-built
# services, gunicorn 27.0.1, psycopg 3.3.9)
# ============================================================
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_dependency_bumps.sh dev
#   ansible/tools/test_dependency_bumps.sh uat
#
# Read-only, except one DNS lookup of example.org through the host's
# Pi-hole (to see dns_log_processor ingest a fresh query).
#
# Version checks (fail on the old version = baseline):
#   V1  ai-config-ui runs Python 3.13
#   V2  ai-config-ui has gunicorn 27.0.1 and psycopg 3.3.9
#   V3  dns_log_processor runs Python 3.13
#   V4  sandbox_log_processor runs Python 3.13
# Function checks (must pass before AND after = no regression):
#   F1  ai-config-ui healthy; GET /healthz?deep=1 (DB round trip with
#       psycopg) = 200 and GET /login = 200, both through Nginx
#   F2  ai-config-ui: no Traceback in its log since the container start
#   F3  dns_log_processor running, no Traceback since start, and a DNS
#       query made now shows up in cyber_sentinel.dns_queries within 60 s
#   F4  sandbox_log_processor running, no Traceback since start
#
# Exit code = number of failed checks.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) host=dev; suffix=local ;;
  uat) host=uat; suffix=uat ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

echo "== Dependency bumps test on $env ($host) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" SUFFIX="$suffix" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
pyv() { docker exec "$1" python -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || echo "not running"; }
pkgv() { docker exec ai-config-ui python -c "import importlib.metadata as m; print(m.version('$1'))" 2>/dev/null || echo "?"; }
tb() { docker logs --since "$(docker inspect -f '{{.State.StartedAt}}' "$1")" "$1" 2>&1 | grep -c 'Traceback' || true; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
fqdn="ai-config.$SUFFIX"
c() { curl -sk --max-time 10 --resolve "$fqdn:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$fqdn$1"; }

v=$(pyv ai-config-ui);           ok V1 "$([[ $v == 3.13.* ]] && echo 1)" "ai-config-ui Python $v (want 3.13.x)"
g=$(pkgv gunicorn); p=$(pkgv psycopg)
ok V2 "$([ "$g" = 27.0.1 ] && [ "$p" = 3.3.9 ] && echo 1)" "ai-config-ui gunicorn $g, psycopg $p (want 27.0.1, 3.3.9)"
v=$(pyv dns_log_processor);      ok V3 "$([[ $v == 3.13.* ]] && echo 1)" "dns_log_processor Python $v (want 3.13.x)"
v=$(pyv sandbox_log_processor);  ok V4 "$([[ $v == 3.13.* ]] && echo 1)" "sandbox_log_processor Python $v (want 3.13.x)"

h=$(docker inspect -f '{{.State.Health.Status}}' ai-config-ui 2>/dev/null); d=$(c '/healthz?deep=1'); l=$(c /login)
ok F1 "$([ "$h" = healthy ] && [ "$d" = 200 ] && [ "$l" = 200 ] && echo 1)" "ai-config-ui $h, /healthz?deep=1 = $d, /login = $l (through Nginx)"
n=$(tb ai-config-ui);            ok F2 "$([ "$n" -eq 0 ] && echo 1)" "ai-config-ui Traceback lines since start = $n"

q() { docker exec -i postgres_db sh -c 'psql -U "$POSTGRES_USER" -d cyber_intelligence -XAtq' 2>/dev/null; }
t0=$(echo "SELECT to_char(localtimestamp - interval '5 seconds', 'YYYY-MM-DD HH24:MI:SS');" | q)
dig +short +time=3 +tries=1 @127.0.0.1 example.org >/dev/null 2>&1 || nslookup example.org 127.0.0.1 >/dev/null 2>&1 || true
rows=0
for _ in $(seq 1 12); do
  rows=$(echo "SELECT count(*) FROM cyber_sentinel.dns_queries WHERE domain = 'example.org' AND created_at >= '$t0';" | q)
  [ "${rows:-0}" -gt 0 ] 2>/dev/null && break
  sleep 5
done
n=$(tb dns_log_processor)
ok F3 "$(running dns_log_processor && [ "$n" -eq 0 ] && [ "${rows:-0}" -gt 0 ] 2>/dev/null && echo 1)" "dns_log_processor running=$(running dns_log_processor && echo yes || echo no), Traceback since start = $n, example.org rows since $t0 = ${rows:-?}"
n=$(tb sandbox_log_processor)
ok F4 "$(running sandbox_log_processor && [ "$n" -eq 0 ] && echo 1)" "sandbox_log_processor running=$(running sandbox_log_processor && echo yes || echo no), Traceback since start = $n"

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
