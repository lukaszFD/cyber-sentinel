#!/usr/bin/env bash
# Cyber Sentinel infrastructure — whole build of one Incus host:
#   1. Ansible 00_1_bootstrap_host.yml  (Incus, pool, API, project, image, firewall)
#   2. OpenTofu terraform/incus         (the VMs)
#   3. Ansible 00_main.yml              (Tailscale and Vault inside their VMs)
# Usage: INCUS_HOST=<inventory name> ./deploy.sh [arguments for ansible-playbook]
# There is no default host. Then deploy the application: ../ansible/00_main.yml.
set -euo pipefail
cd "$(dirname "$0")"
ANSIBLE_PLAYBOOK=${ANSIBLE_PLAYBOOK:-~/ansible_mac_venv/bin/ansible-playbook}
export INCUS_HOST=${INCUS_HOST:?set INCUS_HOST to a host of ansible/hosts.ini, e.g. rpi5_host}
(cd ansible && $ANSIBLE_PLAYBOOK -e incus_host="$INCUS_HOST" 00_1_bootstrap_host.yml "$@")
terraform/incus/tf.sh apply -input=false -auto-approve
(cd ansible && $ANSIBLE_PLAYBOOK -e incus_host="$INCUS_HOST" 00_main.yml "$@")
