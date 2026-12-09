#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #93 (N8N_PROXY_HOPS)
# ============================================================
# n8n runs behind Nginx, which sets X-Forwarded-For. Without
# N8N_PROXY_HOPS Express does not trust the proxy, so express-rate-limit
# logs "ValidationError ... ERR_ERL_UNEXPECTED_X_FORWARDED_FOR" and keys
# every client on the Nginx container IP.
#
# Run from the control machine against dev or UAT (never prod):
#
#   ansible/tools/test_n8n_proxy_hops.sh dev
#   ansible/tools/test_n8n_proxy_hops.sh uat
#
# Uses the ~/.ssh/config aliases `dev` / `uat` (Mac key cs-dev-mac).
# Steps on the host:
#   1. restarts n8n-server (express-rate-limit reports each validation
#      error once per limiter instance, so counting needs a fresh process)
#      and waits until GET https://n8n.<suffix>/rest/login through Nginx
#      answers 401 (REST routes up; /healthz is 200 earlier, while they 404),
#   2. sends requests through Nginx like a browser does at login:
#      GET /, GET /rest/login (current user), POST /rest/login with a
#      non-existent account (no real credentials are used; 3 attempts,
#      below n8n's login rate limit),
#   3. reads `docker logs n8n-server` since the restart.
#
# Checks (exit code = number of failed checks)
#   P0  n8n REST routes answer through Nginx after the restart (test valid)
#   P1  N8N_PROXY_HOPS=1 is set in the n8n-server container
#   P2  0 lines with ERR_ERL_UNEXPECTED_X_FORWARDED_FOR since the restart
#
# Baseline (before the fix): P1 FAIL, P2 FAIL (count > 0).
# After the fix: P1 PASS, P2 PASS.
# ============================================================
set -uo pipefail

env="${1:-}"
case "$env" in
  dev) host=dev; suffix=local ;;
  uat) host=uat; suffix=uat ;;
  *) echo "usage: $0 dev|uat" >&2; exit 99 ;;
esac

echo "== #93 N8N_PROXY_HOPS test on $env ($host, n8n.$suffix) — $(date '+%Y-%m-%d %H:%M:%S')"

ssh -o BatchMode=yes "$host" SUFFIX="$suffix" bash -s <<'REMOTE'
set -uo pipefail
fqdn="n8n.$SUFFIX"
c() { curl -sk --max-time 10 --resolve "$fqdn:443:127.0.0.1" -o /dev/null -w '%{http_code}' "$@"; }
failed=0

echo "-- restarting n8n-server"
docker restart n8n-server >/dev/null
since=$(docker inspect -f '{{.State.StartedAt}}' n8n-server)
# /healthz answers 200 before n8n registers its REST routes (they return 404
# until "Editor is now accessible"), so wait for /rest/login = 401.
code=000
for _ in $(seq 1 90); do
  code=$(c "https://$fqdn/rest/login")
  [ "$code" = 401 ] && break
  sleep 2
done
if [ "$code" = 401 ]; then echo "P0 PASS  GET /rest/login through Nginx = 401 — REST routes up (n8n started $since)"
else echo "P0 FAIL  GET /rest/login through Nginx = $code after 180 s — test not valid"; exit 99; fi

hops=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' n8n-server | grep '^N8N_PROXY_HOPS=' || true)
if [ "$hops" = "N8N_PROXY_HOPS=1" ]; then echo "P1 PASS  $hops"
else echo "P1 FAIL  N8N_PROXY_HOPS in container: '${hops:-not set}'"; failed=$((failed+1)); fi

echo "-- requests through Nginx: GET / = $(c "https://$fqdn/"), GET /rest/login = $(c "https://$fqdn/rest/login")"
for i in 1 2 3; do
  echo "-- POST /rest/login (non-existent account) #$i = $(c -X POST -H 'Content-Type: application/json' \
       --data '{"emailOrLdapLoginId":"proxy-hops-test@invalid.example","password":"not-a-real-password"}' \
       "https://$fqdn/rest/login")"
done
sleep 2

n=$(docker logs --since "$since" n8n-server 2>&1 | grep -c 'ERR_ERL_UNEXPECTED_X_FORWARDED_FOR' || true)
if [ "$n" -eq 0 ]; then echo "P2 PASS  ERR_ERL_UNEXPECTED_X_FORWARDED_FOR lines since restart = 0"
else
  echo "P2 FAIL  ERR_ERL_UNEXPECTED_X_FORWARDED_FOR lines since restart = $n"
  docker logs --since "$since" n8n-server 2>&1 | grep -m1 'ERR_ERL_UNEXPECTED_X_FORWARDED_FOR' | cut -c1-200
  failed=$((failed+1))
fi
echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
REMOTE
