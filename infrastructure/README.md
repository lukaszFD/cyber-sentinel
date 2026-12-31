# Infrastructure: Incus and the virtual machines

Builds the machine Cyber Sentinel runs on in the split layout: Incus on the host, four VMs, Tailscale and HashiCorp Vault
inside theirs. The application itself (Pi-hole, n8n, PostgreSQL, web UIs) is deployed by [`../ansible`](../ansible).

| VM | Role | Configured by |
|---|---|---|
| `tailscale-gateway` | remote access: subnet router + exit node | here |
| `hashicorp-vault` | secrets; on a network that exists only inside the host | here (initialised by `../ansible`) |
| `dns-pihole-unbound` | Pi-hole + Unbound | `../ansible`, role `dns` |
| `cyber-sentinel-app` | n8n, PostgreSQL, AI Config UI, Nginx | `../ansible`, role `app` |

## Layout

```
deploy.sh                      host -> VMs -> inside Tailscale and Vault
ansible/00_1_0_prepare_rpi5    Raspberry Pi only, once: 4K kernel, bridge
ansible/00_1_bootstrap_host    Incus, storage pool, API, VM image, firewall
terraform/incus/               the VMs (OpenTofu)
ansible/00_main                01-04.3: inside the VMs; 05: nightly backup of the VMs (optional)
ansible/host_vars/<host>/      what runs on a host, its addresses (local.yml)
ansible/host_vars/<vm>/        CPU, RAM, disk of a VM
tests/test_infrastructure.yml  acceptance test, read-only
```

## Use

Needs OpenTofu >= 1.8 and Ansible with `community.general` and `ansible.posix` on the control machine.

1. Copy every `local.yml.example` to `local.yml` and `group_vars/all/vault.yml.example` to `vault.yml`, fill them in and
   encrypt `vault.yml` with `ansible-vault`. Git ignores all of them: addresses, MAC addresses and keys never go into this
   public repository.
2. Raspberry Pi only, once: `00_1_0_prepare_rpi5.yml`.
3. Build. There is **no default host**, so that no run reaches production by accident:

   ```bash
   export ANSIBLE_VAULT_PASSWORD_FILE=~/.ansible_vault_pass
   INCUS_HOST=rpi5_host infrastructure/deploy.sh
   ```

4. Check: `INCUS_HOST=rpi5_host terraform/incus/tf.sh plan` says *No changes*, and from `ansible/`
   `ansible-playbook -e incus_host=rpi5_host ../tests/test_infrastructure.yml` passes.
5. Deploy the application: `../ansible/00_main.yml --limit <group>`.

Two hosts are described: `rpi5_host` (Raspberry Pi 5, `arm64`, production) and `zima_host` (ZimaBoard 2, `amd64`,
development). They run the same VMs; only the addresses, the disk and the network type differ.

A new host: an entry in `ansible/hosts.ini` and a folder `ansible/host_vars/<host>/` like `rpi5_host`. The OpenTofu state is
local (one workspace per host, git-ignored); back it up together with the `local.yml` files.
