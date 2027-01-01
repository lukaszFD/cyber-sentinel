#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — add a missing random secret to a host's vault.yml
# ============================================================
# For a release that needs a new password nobody has to know. Creates 48 random
# hex characters under the given name. Prints no value and writes nothing
# unencrypted; a name that already has a value stays as it is.
#
#   cd ansible && tools/vault_add_secret.sh <inventory host> <variable> [comment]
#   tools/vault_add_secret.sh rpi5_app vault_egress_db_password "egress proxy (#83)"
#
# Needs ANSIBLE_VAULT_PASSWORD_FILE.
# ============================================================
set -euo pipefail
host="${1:?usage: $0 <host> <variable> [comment]}"; name="${2:?usage: $0 <host> <variable> [comment]}"; note="${3:-}"
[[ "$name" =~ ^vault_[a-z0-9_]+$ ]] || { echo "the name must look like vault_something" >&2; exit 1; }
cd "$(dirname "$0")/.."
: "${ANSIBLE_VAULT_PASSWORD_FILE:?set it to the file with the ansible-vault password}"
av=$(command -v ansible-vault || echo ~/ansible_mac_venv/bin/ansible-vault)
file="host_vars/$host/vault.yml"
[ -f "$file" ] || { echo "$file does not exist" >&2; exit 1; }
plain=$("$av" view "$file")
if grep -qE "^$name:[[:space:]]*['\"]?[^'\"[:space:]]" <<<"$plain"; then echo "$file already has $name."; exit 0; fi
new="$file.new"
trap 'rm -f "$new"' EXIT
{ grep -v "^$name:" <<<"$plain"; [ -z "$note" ] || printf '\n# %s\n' "$note"; printf "%s: '%s'\n" "$name" "$(openssl rand -hex 24)"; } \
  | "$av" encrypt --output "$new" - 2>/dev/null
check=$("$av" view "$new")
[ "$(grep -v "^$name:" <<<"$check" | grep -c '^[a-z_]*:')" = "$(grep -v "^$name:" <<<"$plain" | grep -c '^[a-z_]*:')" ] && grep -q "^$name: '[0-9a-f]\{48\}'$" <<<"$check" \
  || { echo "STOP: the new file did not read back correctly. Nothing was changed." >&2; exit 1; }
chmod 600 "$new"; mv "$new" "$file"
echo "Added $name to $file."
