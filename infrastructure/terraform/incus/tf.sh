#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel infrastructure — run OpenTofu for the Incus objects
# ============================================================
# Usage: INCUS_HOST=<name> terraform/incus/tf.sh init | plan | apply | ...
# No secret is read here: OpenTofu authenticates with the client
# certificate in incus_client_dir (host_vars/<host>/local.yml),
# trusted by 00_1_bootstrap_host.yml and restricted to the project.
# Runs `tofu init` on the first call.
# ============================================================
set -euo pipefail
cd "$(dirname "$0")"
[ -d .terraform ] || tofu init -input=false
# One state (workspace) per host; no default host.
export TF_VAR_incus_host=${INCUS_HOST:?set INCUS_HOST to a host of ansible/hosts.ini, e.g. rpi5_host}
WS=$TF_VAR_incus_host
[ "$(tofu workspace show)" = "$WS" ] || tofu workspace select -or-create "$WS" >/dev/null
exec tofu "$@"
