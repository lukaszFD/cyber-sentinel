#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #224 (size of container logs)
# ============================================================
#   ansible/tools/test_log_limits.sh dev
#
# Checks (exit code = number of failed checks)
#   L1  every container of the application VM has max-size and max-file
#   L2  the same on the DNS VM
#   L3  the limit works: a throwaway container with the options of a real one
#       writes 45 MB and keeps no more than 31 MB
#   L4  docker logs still shows something for every container
#
# Baseline (before #224): L1-L3 FAIL. After: all PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== #224 log limits on dev — $(date '+%Y-%m-%d %H:%M:%S')"
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed + 1)); fi; }
# One line per container: name, max-size, max-file, number of log lines (at most 5)
list='for c in $(docker ps -a --format "{{.Names}}"); do
  echo "$c $(docker inspect -f "{{with index .HostConfig.LogConfig.Config \"max-size\"}}{{.}}{{else}}-{{end}} {{with index .HostConfig.LogConfig.Config \"max-file\"}}{{.}}{{else}}-{{end}}" $c) $(docker logs --tail 5 $c 2>&1 </dev/null | wc -l)"
done'
app=$(ssh -o BatchMode=yes "$DEV_APP" "$list" </dev/null); dns=$(ssh -o BatchMode=yes "$DEV_DNS" "$list" </dev/null)
check() {
  local bad; bad=$(awk '$2 == "-" || $3 == "-" {print $1}' <<<"$2" | tr '\n' ' ')
  ok "$1" "$([ -n "$2" ] && [ -z "$bad" ] && echo 1)" "$(wc -l <<<"$2" | tr -d ' ') containers, without a limit: ${bad:-none}"
}
check L1 "$app"; check L2 "$dns"
size=$(ssh -o BatchMode=yes "$DEV_DNS" bash -s <<'REMOTE'
opts=$(docker inspect -f '{{range $k, $v := .HostConfig.LogConfig.Config}}--log-opt {{$k}}={{$v}} {{end}}' dns_log_processor)
image=$(docker inspect -f '{{.Config.Image}}' dns_log_processor)
trap 'docker rm -f t224 >/dev/null 2>&1' EXIT
# shellcheck disable=SC2086
docker run --name t224 --network none --log-driver json-file $opts "$image" python -c "
for i in range(45000): print('x' * 999)" >/dev/null 2>&1
dir=$(dirname "$(docker inspect -f '{{.LogPath}}' t224)")
sudo sh -c "du -cm $dir/*.log* | tail -1 | cut -f1"
REMOTE
)
ok L3 "$([ "${size:-999}" -gt 0 ] && [ "${size:-999}" -le 31 ] && echo 1)" "45 MB written, ${size:-?} MB kept"
empty=$(printf '%s\n%s\n' "$app" "$dns" | awk '$4 == 0 {print $1}' | tr '\n' ' ')
ok L4 "$([ -z "$empty" ] && echo 1)" "containers with an empty log: ${empty:-none}"
[ "$failed" = 0 ] && echo "PASS: 0 failed check(s)" || echo "FAIL: $failed failed check(s)"
exit "$failed"
