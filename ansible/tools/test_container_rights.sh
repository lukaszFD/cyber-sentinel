#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #223 (least privilege for containers)
# ============================================================
#   ansible/tools/test_container_rights.sh dev
#
# Reads the settings of every container on both VMs; changes nothing.
#
# Checks (exit code = number of failed checks)
#   C1  no-new-privileges everywhere
#   C2  all capabilities dropped, and only the ones listed below added back
#   C3  a memory and a process limit everywhere
#   C4  read-only file system, except pihole and n8n-server
#   C5  none is privileged, uses the host's network or has the Docker socket
#   C6  dns_log_processor does not run as root
#   C7  every container runs, is healthy, was not restarted or killed for memory
#   C8  a name resolves through Pi-hole, a DNSSEC-signed one is validated
#
# Baseline (before #223): C1-C4, C6 FAIL. After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== #223 rights of the containers on dev — $(date '+%Y-%m-%d %H:%M:%S')"
# A container that has just started gets a minute for its first health check.
get='for i in $(seq 12); do docker ps | grep -q "health: starting" || break; sleep 5; done; docker inspect $(docker ps -aq)'
a=$(ssh -o BatchMode=yes "$DEV_APP" "$get" </dev/null); d=$(ssh -o BatchMode=yes "$DEV_DNS" "$get" </dev/null)
python3 - 3<<<"$a" 4<<<"$d" <<'PY'
import json, sys
own = {"CHOWN", "SETGID", "SETUID"}
start = own | {"DAC_OVERRIDE", "FOWNER"}
may = {"unbound": {"SETGID", "SETUID"}, "pihole": start | {"KILL", "SETFCAP"}, "postgres_db": start,
       "pihole-gateway": own, "vault-gateway": own, "nginx-proxy": own | {"DAC_OVERRIDE"}, "hashicorp_vault": {"IPC_LOCK"}}
cs = json.load(open(3)) + json.load(open(4))
bad = {f"C{i}": set() for i in range(1, 8)}
for c in cs:
    n, h, s = c["Name"].strip("/"), c["HostConfig"], c["State"]
    if not any(o.startswith("no-new-privileges") and not o.endswith("false") for o in h["SecurityOpt"] or []): bad["C1"].add(n)
    added = {x.removeprefix("CAP_") for x in h["CapAdd"] or []}
    if "ALL" not in (h["CapDrop"] or []) or added - may.get(n, set()): bad["C2"].add(n)
    if not h["Memory"] or (h["PidsLimit"] or 0) <= 0: bad["C3"].add(n)
    if not h["ReadonlyRootfs"] and n not in ("pihole", "n8n-server"): bad["C4"].add(n)
    if h["Privileged"] or h["NetworkMode"] == "host" or any("docker.sock" in m["Source"] for m in c["Mounts"]): bad["C5"].add(n)
    if n == "dns_log_processor" and c["Config"]["User"].split(":")[0] in ("", "0", "root"): bad["C6"].add(n)
    if s["Status"] != "running" or s["OOMKilled"] or c["RestartCount"] or s.get("Health", {}).get("Status", "healthy") != "healthy": bad["C7"].add(n)
what = dict(C1="without no-new-privileges", C2="with too many capabilities", C3="without limits", C4="writable",
            C5="privileged", C6="running as root", C7="not healthy")
for k, v in bad.items():
    print(k, "FAIL" if v else "PASS", f" of {len(cs)} containers {what[k]}: {', '.join(sorted(v)) or 'none'}")
sys.exit(sum(map(bool, bad.values())))
PY
failed=$?
r=$(dig +time=3 +tries=2 example.org @"$DEV_DNS_ADDR" | grep -c 'status: NOERROR')
f=$(dig +time=3 +tries=2 dnssec-failed.org @"$DEV_DNS_ADDR" | grep -c 'status: SERVFAIL')
if [ "$r" = 1 ] && [ "$f" = 1 ]; then echo "C8 PASS  example.org resolves, a wrong signature is refused"; else echo "C8 FAIL  resolves $r, wrong signature refused $f"; failed=$((failed + 1)); fi
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
