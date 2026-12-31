#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — save n8n's encryption key in vault.yml (#97)
# ============================================================
# Reads the key n8n uses now and adds it to the host's ansible-vault file as
# vault_n8n_encryption_key. Prints neither the key nor any other secret, and
# writes nothing unencrypted. Afterwards run playbooks 01 and 04.2.
#
#   cd ansible && tools/n8n_key_to_vault.sh <host with n8n>    # rpi5_app, zima_app
#
# Needs ANSIBLE_VAULT_PASSWORD_FILE and SSH access to the host. For prod the
# user runs it. A second run only checks that both keys are the same.
# ============================================================
set -euo pipefail
host="${1:?usage: $0 <inventory host with n8n>}"
cd "$(dirname "$0")/.."
: "${ANSIBLE_VAULT_PASSWORD_FILE:?set it to the file with the ansible-vault password}"
av=$(command -v ansible-vault || echo ~/ansible_mac_venv/bin/ansible-vault)
file="host_vars/$host/vault.yml"
[ -f "$file" ] || { echo "$file does not exist" >&2; exit 1; }
addr=$(sed -nE 's/^ansible_host:[[:space:]]*"?([^"[:space:]]+)"?.*/\1/p' "host_vars/$host/local.yml")
user=$(sed -nE "s/^$host .*ansible_user=([^ ]+).*/\1/p" hosts.ini | head -1)
[ -n "$addr" ] || { echo "no ansible_host in host_vars/$host/local.yml" >&2; exit 1; }

key=$(ssh -o BatchMode=yes "${user:-hunter}@$addr" \
  "docker exec n8n-server node -p 'JSON.parse(require(\"fs\").readFileSync(\"/home/node/.n8n/config\",\"utf8\")).encryptionKey'" </dev/null)
[[ "$key" =~ ^[A-Za-z0-9+/=_-]{16,}$ ]] || { echo "could not read the key of n8n on $host" >&2; exit 1; }

plain=$("$av" view "$file")
old=$(sed -nE "s/^vault_n8n_encryption_key:[[:space:]]*['\"]?([^'\"[:space:]]*)['\"]?.*/\1/p" <<<"$plain")
if [ "$old" = "$key" ]; then echo "$file already holds the key n8n uses."; exit 0; fi
if [ -n "$old" ]; then echo "STOP: $file holds another vault_n8n_encryption_key than n8n uses. Nothing was changed." >&2; exit 1; fi

new="$file.new"
trap 'rm -f "$new"' EXIT
{ grep -v '^vault_n8n_encryption_key:' <<<"$plain"; printf "\n# Encrypts the credentials stored in n8n (#97)\nvault_n8n_encryption_key: '%s'\n" "$key"; } \
  | "$av" encrypt --output "$new" - 2>/dev/null
check=$("$av" view "$new")
[ "$(sed -nE "s/^vault_n8n_encryption_key: '(.*)'$/\1/p" <<<"$check")" = "$key" ] \
  && [ "$(grep -v '^vault_n8n_encryption_key:' <<<"$check" | grep -c '^[a-z_]*:')" = "$(grep -v '^vault_n8n_encryption_key:' <<<"$plain" | grep -c '^[a-z_]*:')" ] \
  || { echo "STOP: the new file did not read back correctly. Nothing was changed." >&2; exit 1; }
chmod 600 "$new"; mv "$new" "$file"
echo "Saved in $file. Next: playbooks 01 and 04.2 with --limit $host."
