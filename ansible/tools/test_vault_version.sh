#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for a Vault upgrade (#134)
# ============================================================
# Run from the control machine against dev (never prod), before and after the
# upgrade:
#
#   ansible/tools/test_vault_version.sh dev [--renew]
#
# Checks (exit code = number of failed checks)
#   V1  the running version is the one pinned in cs_images.vault AND in
#       vault_version (infrastructure); both pins are the same
#   V2  Vault is initialised, unsealed and active; file storage
#   V3  n8n reads two secrets with its own token: a workflow with the Vault
#       node (temporary, saves no data, prints only whether a value came back)
#   V4  n8n's token cannot write (policy n8n-readonly still holds)
#   V5  root and intermediate CA answer
#   V6  re-keying and new root tokens need a token (Vault 2.x default)
#   V7  only with --renew: every certificate is issued again (cs-pki-renew
#       --force) and Nginx serves the new one
# Also run: test_tls_pki.sh, test_n8n_vault_token.sh, test_n8n_vault_cred.sh.
#
# Baseline (Vault 1.21.4): V1 FAIL and V6 FAIL, the others PASS.
# ============================================================
set -uo pipefail
case "${1:-}" in
  dev) . "$(dirname "$0")/_dev_env.sh"; host=$DEV_APP ;;
  *) echo "usage: $0 dev [--renew]" >&2; exit 99 ;;
esac
repo="$(cd "$(dirname "$0")/../.." && pwd)"
img=$(sed -nE 's/^ +vault: +"hashicorp\/vault:([0-9.]+)@.*/\1/p' "$repo/ansible/group_vars/all/images.yml")
pkg=$(sed -nE 's/^vault_version: "([0-9.]+)-.*/\1/p' "$repo/infrastructure/ansible/host_vars/vault_vm/main.yml")
echo "== Vault test on $1 ($DEV_APP_INV) — $(date '+%Y-%m-%d %H:%M:%S'), pinned: image $img, package $pkg"
ssh -o BatchMode=yes "$host" bash -s -- "$img" "$pkg" <<'REMOTE'
set -uo pipefail
img=$1 pkg=$2 v=http://127.0.0.1:8200/v1 failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
get() { python3 -c "import json,sys;d=json.load(sys.stdin);print(*[d.get(k) for k in sys.argv[1:]])" "$@" 2>/dev/null; }

read -r ver init sealed storage <<<"$(curl -s $v/sys/seal-status | get version initialized sealed storage_type)"
ok V1 "$([ "$ver" = "$img" ] && [ "$ver" = "$pkg" ] && echo 1)" "running $ver"
code=$(curl -s -o /dev/null -w '%{http_code}' $v/sys/health)
ok V2 "$([ "$init $sealed $storage $code" = "True False file 200" ] && echo 1)" "initialised $init, sealed $sealed, storage $storage, health $code"

docker exec -i n8n-server sh -c 'cat > /tmp/cs_vault_test.json' <<'JSON'
{"id":"VaultTest0000001","name":"Vault test (temporary)","active":false,
 "settings":{"saveDataSuccessExecution":"none","saveDataErrorExecution":"none","saveManualExecutions":false,"executionOrder":"v1"},
 "nodes":[
  {"id":"a","name":"Start","type":"n8n-nodes-base.manualTrigger","typeVersion":1,"position":[0,0],"parameters":{}},
  {"id":"b","name":"One","type":"n8n-nodes-hashi-vault.hashiCorpVault","typeVersion":1,"position":[200,0],"onError":"continueRegularOutput","parameters":{"secretPath":"cyber-sentinel/api-keys/virustotal","additionalFields":{}},"credentials":{"hashiCorpVaultApi":{"id":"1QU8HZJWvrIPg75B","name":"HashiCorp Vault account"}}},
  {"id":"c","name":"Two","type":"n8n-nodes-hashi-vault.hashiCorpVault","typeVersion":1,"position":[400,0],"onError":"continueRegularOutput","parameters":{"secretPath":"cyber-sentinel/credentials/pihole-api","additionalFields":{}},"credentials":{"hashiCorpVaultApi":{"id":"1QU8HZJWvrIPg75B","name":"HashiCorp Vault account"}}},
  {"id":"d","name":"Result","type":"n8n-nodes-base.code","typeVersion":2,"position":[600,0],"parameters":{"jsCode":"const has = n => { const j = $(n).first().json; return !j.error && JSON.stringify(j).length > 20; };\nreturn [{ json: { result: 'VAULTREAD ' + has('One') + ' ' + has('Two') } }];"}}],
 "connections":{"Start":{"main":[[{"node":"One","type":"main","index":0}]]},"One":{"main":[[{"node":"Two","type":"main","index":0}]]},"Two":{"main":[[{"node":"Result","type":"main","index":0}]]}}}
JSON
docker exec n8n-server n8n import:workflow --input=/tmp/cs_vault_test.json >/dev/null 2>&1 </dev/null
r=$(docker exec -e N8N_RUNNERS_BROKER_PORT=5690 n8n-server n8n execute --id VaultTest0000001 --rawOutput 2>/dev/null </dev/null | grep -oE 'VAULTREAD (true|false) (true|false)' | head -1)
docker exec n8n-server rm -f /tmp/cs_vault_test.json </dev/null
docker exec -i n8n-server node - >/dev/null 2>&1 <<'JS'
const lib = require('child_process').execSync("find /usr/local/lib/node_modules/n8n -type d -name sqlite3 -path '*node_modules/sqlite3' | head -1").toString().trim();
const d = new (require(lib).Database)('/home/node/.n8n/database.sqlite');
d.serialize(() => { d.run('PRAGMA foreign_keys = ON'); d.run('PRAGMA busy_timeout = 10000');
  d.run("DELETE FROM workflow_entity WHERE id = 'VaultTest0000001'"); });
JS
ok V3 "$([ "$r" = "VAULTREAD true true" ] && echo 1)" "n8n read two secrets: ${r:-no answer}"

cred=1QU8HZJWvrIPg75B   # n8n's id of the Vault credential (gitleaks:allow)
code=$(docker exec n8n-server n8n export:credentials --id="$cred" --decrypted 2>/dev/null </dev/null | python3 -c "
import json, re, sys, urllib.request, urllib.error
t = re.search(r'hvs\.[A-Za-z0-9_-]+', sys.stdin.read())
if not t: print('no token'); raise SystemExit
q = urllib.request.Request('$v/secret/data/cyber-sentinel/vault-test', data=json.dumps({'data': {'a': 'b'}}).encode(), headers={'X-Vault-Token': t.group(0)}, method='POST')
try: print(urllib.request.urlopen(q, timeout=10).status)
except urllib.error.HTTPError as e: print(e.code)")
ok V4 "$([ "$code" = 403 ] && echo 1)" "n8n's token writes a secret: $code (403 expected)"

root=$(curl -s -o /dev/null -w '%{http_code}' $v/pki/ca/pem); int=$(curl -s -o /dev/null -w '%{http_code}' $v/pki_int/ca/pem)
ok V5 "$([ "$root$int" = 200200 ] && echo 1)" "root and intermediate CA answer: $root $int"
a=$(curl -s -o /dev/null -w '%{http_code}' $v/sys/rekey/init); b=$(curl -s -o /dev/null -w '%{http_code}' $v/sys/generate-root/attempt)
ok V6 "$([[ "$a$b" =~ ^40[0-9]40[0-9]$ ]] && echo 1)" "without a token: rekey $a, generate-root $b"
exit $failed
REMOTE
rc=$?
if [ "${2:-}" = --renew ]; then
  serial() { ssh -o BatchMode=yes "$host" "echo | openssl s_client -connect 127.0.0.1:443 -servername n8n.$DEV_SUFFIX 2>/dev/null | openssl x509 -noout -serial"; }
  a=$(serial)
  (cd "$repo/ansible" && ANSIBLE_VAULT_PASSWORD_FILE="${ANSIBLE_VAULT_PASSWORD_FILE:-$HOME/.ansible_vault_pass}" \
    ~/ansible_mac_venv/bin/ansible -i hosts.ini "$DEV_APP_INV" -b -m command -a '/usr/local/sbin/cs-pki-renew --force') >/dev/null 2>&1; r=$?
  sleep 2; b=$(serial)
  if [ $r = 0 ] && [ -n "$b" ] && [ "$a" != "$b" ]; then echo "V7 PASS  all certificates issued again, Nginx serves the new one"
  else echo "V7 FAIL  renewal rc=$r, serial before $a, after $b"; rc=$((rc+1)); fi
fi
echo "rc=$rc"; exit $rc
