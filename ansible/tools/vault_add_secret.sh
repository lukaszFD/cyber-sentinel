#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — add a missing random secret to a host's vault.yml
# ============================================================
# For a release that needs a new password nobody has to know. Creates 48 random
# hex characters under the given name. Prints no value and writes nothing
# unencrypted; a name that already has a value stays as it is.
#
#   cd ansible && tools/vault_add_secret.sh <inventory host>[,<host>] <variable> [comment]
#   tools/vault_add_secret.sh rpi5_app vault_egress_db_password "egress proxy (#83)"
#
# Several hosts get the same value. One that already has it passes it on to the
# others; two different values stop the script.
#
# Needs ANSIBLE_VAULT_PASSWORD_FILE.
# ============================================================
set -euo pipefail
usage="usage: $0 <host>[,<host>] <variable> [comment]"
hosts="${1:?$usage}"; name="${2:?$usage}"; note="${3:-}"
[[ "$name" =~ ^vault_[a-z0-9_]+$ ]] || { echo "the name must look like vault_something" >&2; exit 1; }
cd "$(dirname "$0")/.."
: "${ANSIBLE_VAULT_PASSWORD_FILE:?set it to the file with the ansible-vault password}"
av=$(command -v ansible-vault || echo ~/ansible_mac_venv/bin/ansible-vault)
new=""
trap '[ -z "$new" ] || rm -f "$new"' EXIT

current() { sed -nE "s/^$name:[[:space:]]*['\"]?([^'\"[:space:]]+).*/\1/p" <<<"$1" | head -1; }

value=""
for host in ${hosts//,/ }; do
  file="host_vars/$host/vault.yml"
  [ -f "$file" ] || { echo "$file does not exist" >&2; exit 1; }
  plain=$("$av" view "$file"); have=$(current "$plain")
  [ -n "$have" ] || continue
  [ -z "$value" ] || [ "$value" = "$have" ] || { echo "STOP: $name differs between the hosts. Nothing was changed." >&2; exit 1; }
  value=$have
done
value=${value:-$(openssl rand -hex 24)}

for host in ${hosts//,/ }; do
  file="host_vars/$host/vault.yml"
  plain=$("$av" view "$file")
  if [ -n "$(current "$plain")" ]; then echo "$file already has $name."; continue; fi
  new="$file.new"
  { grep -v "^$name:" <<<"$plain"; [ -z "$note" ] || printf '\n# %s\n' "$note"; printf "%s: '%s'\n" "$name" "$value"; } \
    | "$av" encrypt --output "$new" - 2>/dev/null
  check=$("$av" view "$new")
  [ "$(grep -v "^$name:" <<<"$check" | grep -c '^[a-z_]*:')" = "$(grep -v "^$name:" <<<"$plain" | grep -c '^[a-z_]*:')" ] && [ "$(current "$check")" = "$value" ] \
    || { echo "STOP: the new file did not read back correctly. $file was not changed." >&2; exit 1; }
  chmod 600 "$new"; mv "$new" "$file"; new=""
  echo "Added $name to $file."
done
