#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — the n8n encryption key is not in the n8n volume (#97)
# ============================================================
#   ansible/tools/test_n8n_key.sh dev
#
# Prints no secret. Checks (exit code = number of failed checks)
#   K1  no file of the volume holds the key (config, database, logs)
#   K2  n8n gets the key from its environment, and its settings file is a link
#       into memory (tmpfs)
#   K3  the stored credentials can be read with the key: all of them
#   K4  another key cannot read them (shows that K3 means something)
#   K5  after a restart n8n is healthy and K3 still holds
#   K7  playbook 04.2 stops, without touching n8n, when vault.yml holds another
#       key or none
#   K6  .env is readable for its owner only; the key is in no compose file and
#       no workflow
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh" ;;
  *) echo "usage: $0 dev" >&2; exit 99 ;;
esac
echo "== n8n key on dev — $(date '+%Y-%m-%d %H:%M:%S')"
ssh -o BatchMode=yes "$DEV_APP" bash -s <<'REMOTE'
set -uo pipefail
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
key='KEY=$(node -p "JSON.parse(require(\"fs\").readFileSync(\"/home/node/.n8n/config\",\"utf8\")).encryptionKey")'
ready() { for _ in $(seq 1 30); do [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5678/healthz/readiness)" = 200 ] && return; sleep 2; done; }
creds() {   # credentials that decrypt, with the real key or another one
  docker exec -e N8N_RUNNERS_BROKER_PORT=5691 n8n-server sh -c '
    n8n export:credentials --all --decrypted --output=/run/n8n/c.json >/dev/null 2>&1 || n8n export:credentials --all --decrypted --output=/dev/shm/c.json >/dev/null 2>&1
    f=/run/n8n/c.json; [ -s "$f" ] || f=/dev/shm/c.json
    node -p "const c=JSON.parse(require(\"fs\").readFileSync(\"$f\",\"utf8\")); c.filter(x=>x.data && typeof x.data===\"object\" && Object.keys(x.data).length).length+\"/\"+c.length" 2>/dev/null || echo 0/0
    rm -f /run/n8n/c.json /dev/shm/c.json' </dev/null
}
ready
n=$(docker exec n8n-server sh -c "$key"' 2>/dev/null; [ -n "$KEY" ] || { echo unknown; exit; }; find /home/node/.n8n -xdev -type f -not -path "*/node_modules/*" -exec grep -lF -- "$KEY" {} + 2>/dev/null | wc -l' </dev/null | tr -d ' ')
ok K1 "$([ "$n" = 0 ] && echo 1)" "files in the volume that hold the key: $n"
r=$(docker exec n8n-server sh -c '[ -n "${N8N_ENCRYPTION_KEY:-}" ] && printf "env "; [ -L /home/node/.n8n/config ] && printf "link "; grep -q " /run/n8n tmpfs " /proc/mounts && printf tmpfs' </dev/null)
ok K2 "$([ "$r" = "env link tmpfs" ] && echo 1)" "found: ${r:-nothing}"
a=$(creds); ok K3 "$([ "${a%/*}" = "${a#*/}" ] && [ "${a#*/}" -gt 0 ] && echo 1)" "credentials read: $a"
b=$(docker exec n8n-server sh -c '
  d=$(mktemp -d); mkdir "$d/.n8n"; cp /home/node/.n8n/database.sqlite* "$d/.n8n/"
  N8N_USER_FOLDER=$d N8N_ENCRYPTION_KEY=another-key-for-the-test N8N_RUNNERS_BROKER_PORT=5692 n8n export:credentials --all --decrypted --output="$d/c.json" >/dev/null 2>&1 && echo readable || echo refused
  rm -rf "$d"' </dev/null)
ok K4 "$([ "$b" = refused ] && echo 1)" "with another key: $b"
docker restart n8n-server >/dev/null
ready
h=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5678/healthz/readiness); c=$(creds)
ok K5 "$([ "$h" = 200 ] && [ "$c" = "$a" ] && [ "${c#*/}" -gt 0 ] && echo 1)" "after a restart: HTTP $h, credentials read: $c"
m=$(stat -c %a ~/.env); k=$(docker exec n8n-server sh -c "$key"' 2>/dev/null; echo "${KEY:-unknown}"' </dev/null)
w=$(cat ~/docker-compose*.yml ~/n8n_data/* 2>/dev/null | grep -cF -- "$k")
ok K6 "$([ "$m" = 600 ] && [ "$w" = 0 ] && [ "$k" != unknown ] && echo 1)" ".env mode $m; compose file and workflows with the key: $w"
[ "$failed" = 0 ] && echo "PASS: 0 failed" || echo "FAIL: $failed failed check(s)"
exit "$failed"
REMOTE
failed=$?
# K7 from this machine: the real playbook with a wrong and an empty value.
cd "$(dirname "$0")/.." || exit 99
pb=$(command -v ansible-playbook || echo ~/ansible_mac_venv/bin/ansible-playbook)
guard() { "$pb" -i hosts.ini 04_2_deploy_containers.yml --limit "$DEV_APP_INV" --tags n8n_key -e "vault_n8n_encryption_key=$1" 2>&1 | grep -c "$2"; }
t=$(mktemp -d); guard wrong-key-for-the-test 'was changed. n8n cannot read' > "$t/a" & guard "" 'is missing now' > "$t/b" & wait
a=$(cat "$t/a"); b=$(cat "$t/b"); rm -r "$t"
if [ "$a" -ge 1 ] && [ "$b" -ge 1 ]; then echo "K7 PASS  stops with another key and with none"; else echo "K7 FAIL  another key: $a, none: $b"; failed=$((failed+1)); fi
exit "$failed"
