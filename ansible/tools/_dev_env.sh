# shellcheck shell=bash
# ============================================================
# Cyber Sentinel — where "dev" is (sourced by the test_*.sh scripts)
# ============================================================
# Dev = group vm-zima: the split layout on the ZimaBoard 2. SSH needs the
# user's YubiKey in the agent (`yk`; check with `ssh-add -l`). Addresses
# come from ansible/host_vars/<host>/local.yml (git-ignored).
#
#   DEV_LIMIT    --limit for a deploy of the whole environment
#   DEV_APP_INV  inventory name of the application VM (n8n, Postgres, UI, Nginx)
#   DEV_DNS_INV  inventory name of the DNS VM (Pi-hole, Unbound, log processor)
#   DEV_APP / DEV_DNS   ssh targets (user@address)
#   DEV_DNS_ADDR        address of the DNS VM (for dig)
#   DEV_SUFFIX   domain suffix of the web UIs
# ============================================================
_dev_host_vars="$(cd "$(dirname "${BASH_SOURCE[0]}")/../host_vars" && pwd)"
_dev_address() {
  sed -nE 's/^ansible_host:[[:space:]]*"?([^"[:space:]]+)"?.*/\1/p' "$_dev_host_vars/$1/local.yml" 2>/dev/null
}
DEV_LIMIT=vm-zima
DEV_APP_INV=zima_app
DEV_DNS_INV=zima_dns
DEV_SUFFIX=zima
DEV_DNS_ADDR="$(_dev_address "$DEV_DNS_INV")"
DEV_APP="hunter@$(_dev_address "$DEV_APP_INV")"
DEV_DNS="hunter@$DEV_DNS_ADDR"
if [ "$DEV_APP" = "hunter@" ] || [ "$DEV_DNS" = "hunter@" ]; then
  echo "No ansible_host for $DEV_APP_INV / $DEV_DNS_INV in ansible/host_vars/<host>/local.yml (see local.yml.example)." >&2
  exit 99
fi
if ! ssh-add -l >/dev/null 2>&1; then
  echo "ssh-agent holds no key: dev needs the YubiKey (run yk)." >&2
  exit 99
fi
export DEV_LIMIT DEV_APP_INV DEV_DNS_INV DEV_SUFFIX DEV_APP DEV_DNS DEV_DNS_ADDR
