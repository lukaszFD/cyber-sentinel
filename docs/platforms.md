---
hide:
  - toc
---

# Platforms and VMs

Cyber Sentinel is **one code base for two processor architectures**: `amd64` (x86, e.g. a ZimaBoard 2 or a Proxmox VM) and `arm64` (Raspberry Pi 5). There is no separate branch, compose file or image list per architecture. What differs between hosts is a variable in the inventory.

There are two independent choices:

| Choice | Options | Set by |
|---|---|---|
| Processor | `amd64` or `arm64` | detected on the host, nothing to set |
| Layout | everything on one host, or split into virtual machines | `cs_roles` in `ansible/hosts.ini` |

Both layouts run on both architectures.

## How the machines work together

![Cyber Sentinel — virtual machines and remote access](assets/cyber_sentinel_vms_flow.svg){ width="900" }

The diagram plays by itself. Pick a scenario to follow one flow, hover a box to see its connections, click it for the details. What happens to a domain inside n8n is on the [Architecture](architecture.md) page. (Source: `tools/architecture/build_vms_svg.py`.)

### Remote access

Tailscale is the only way in from outside, and it needs no open port on the router. A phone or laptop away from home uses the same Pi-hole and the same web UIs as at home, through an encrypted tunnel that ends in a VM of its own. That VM forwards traffic and holds no Cyber Sentinel data. It is set up by [`infrastructure/`](https://github.com/lukaszFD/cyber-sentinel/tree/main/infrastructure).

## Why one code base is enough

| Part | How it handles both |
|---|---|
| Registry images | pinned in `group_vars/all/images.yml` by the digest of the **multi-architecture index**; Docker picks the right variant |
| Self-built images (`postgres_db`, `ai-config-ui`, `dns_log_processor`) | built on the target host from the same Dockerfiles |
| Docker Engine | playbook 03 maps the host's architecture to the package repository |
| Fan control | playbook 03 runs it on a Raspberry Pi only |
| Database, workflows, TLS, settings | no difference |

!!! warning "Updating an image"
    Copy the digest of the index, not of one platform, and check that it lists `linux/amd64` **and** `linux/arm64`:

    ```bash
    docker buildx imagetools inspect <repo>:<tag>
    ```

    A digest of a single platform works on one of the two and fails on the other with `exec format error`.

## Layouts

=== "One host"

    The default: `cs_roles: [dns, app, vault]`. One machine runs the whole [Docker Compose](docker-compose.md) stack.

    ```mermaid
    flowchart LR
      LAN((LAN)) -->|DNS| P
      LAN -->|HTTPS| X
      subgraph H["One host, amd64 or arm64"]
        P[Pi-hole] --> U[Unbound]
        P -.log.-> D[dns_log_processor] --> DB[(PostgreSQL)]
        X[Nginx] --> N[n8n]
        X --> A[AI Config UI]
        N --> DB
        N --> V[Vault]
      end
    ```

=== "Split into VMs"

    One role per virtual machine. Used by production. The parts are separated from each other by the hypervisor and a firewall each, and restart on their own.

    ```mermaid
    flowchart LR
      LAN((LAN)) -->|DNS| P
      LAN -->|HTTPS| X
      subgraph H["Incus host, amd64 or arm64"]
        subgraph D1["VM: dns"]
          P[Pi-hole] --> U[Unbound]
          P -.log.-> D[dns_log_processor]
        end
        subgraph A1["VM: app"]
          X[Nginx] --> N[n8n]
          X --> A[AI Config UI]
          N --> DB[(PostgreSQL)]
        end
        subgraph V1["VM: vault"]
          V[Vault]
        end
        D -->|internal network| DB
        N -->|internal network, TLS| V
      end
    ```

| Role | Runs |
|---|---|
| `dns` | Unbound, Pi-hole, `dns_log_processor` |
| `app` | PostgreSQL, n8n, AI Config UI, Nginx, and an Unbound for its own lookups |
| `vault` | HashiCorp Vault as a container of this stack |

In the split layout no host has the role `vault`: Vault is installed in a VM of its own, which has no address on the LAN. On the `app` host two small TCP gateways (`pihole-gateway`, `vault-gateway`) answer on the addresses Pi-hole and Vault have in the one-host layout. Workflows, credentials and playbooks are therefore identical in both.

## Which part does what

| Folder | Responsible for |
|---|---|
| `infrastructure/` | the machine and its VMs: Incus, virtual machines, networks, the Vault VM, remote access |
| `ansible/` | everything inside the `dns` and `app` VMs, or the whole stack on one host |

The one-host layout needs only `ansible/`.

## Differences between the hosts

| | ZimaBoard 2 (`amd64`) | Raspberry Pi 5 (`arm64`) |
|---|---|---|
| Environment | `vm-zima`, suffix `.zima` | `rpi5-prod`, suffix `.prod` |
| Use | development | production |
| Kernel | Debian's own | the 4 KB page variant (`kernel8.img`); the default one of the Pi 5 uses 16 KB pages |
| Vault after a restart | opens itself (key in the TPM 2.0 chip) | opens itself (no TPM on the board) |

The last two rows are handled by `infrastructure/`.

## Kernel settings

The Incus host and every VM use one list: `config/sysctl-hardening.conf`. Playbook `infrastructure/ansible/00_1` copies it to the host, `infrastructure/ansible/03` to the Tailscale and Vault VM, `ansible/03` to the DNS and application VM. Checks: `ansible/tools/test_kernel_settings.sh dev`, and K1 to K3 of the infrastructure test.

- **Forwarding** is not in the list. Docker and Tailscale switch it on themselves and need it.
- **The Tailscale VM** checks the way back of a packet less strictly (`rp_filter = 2`), because a subnet router passes on packets of other networks.
- **In a VM** the modules for USB storage, FireWire, DCCP, SCTP, RDS and TIPC cannot be loaded. The host needs USB storage for the backup disk.

[Lynis](https://cisofy.com/lynis/) also suggests the following. These are left out on purpose:

| Suggestion | Why not |
|---|---|
| `kernel.modules_disabled` | Docker, UFW and Tailscale load modules while they run |
| GRUB password, separate partitions for `/home` and `/var` | whoever reaches the console of a VM already controls the Incus host |
| Password rules, password hashing rounds | SSH takes keys only |
| Another SSH port | only the control machines get through the firewall |
| Malware scanner, file integrity tool, process accounting, log server | more software and load on a small machine; can be added as its own change |

## Restart after updates

Security updates are installed on their own, but a new kernel works only after a restart. Every hour `cs-restart-check` on the application VM asks all machines. One that has waited longer than 7 days is named in the e-mail of the [health alerts](ai-pipeline.md#health-alerts), and so is one that has not answered for 3 days. Nothing restarts by itself.

- **Ask now**, on the application VM: `sudo cs-restart-check show`.
- **Restart a VM:** `sudo reboot` in the VM. The DNS VM takes the DNS of the home network down for about a minute. Vault opens itself.
- **Restart the Incus host:** all VMs stop and start again with it.
- **How a machine answers:** port 9199 says `restart` or `ok` and the values below, and reads nothing. Firewall and systemd let only the application VM in.
- **Values:** `cs-health` notes every 15 minutes how full the disk and memory are, on the host also temperature, state and wear of the SSD and the time of the last VM backup. The Overview shows them under *Machines*; a value over its limit is e-mailed once a day.
- **Setting:** `cs_restart_hosts` in `ansible/host_vars/<app>/local.yml` has the addresses of the Incus host (on the internal network) and the Tailscale VM. Those of the DNS and Vault VM are known.

## Who updates what

| Component | Updated by | How |
|---|---|---|
| Debian packages, kernel | `unattended-upgrades`, every day | then a [restart](#restart-after-updates) when needed |
| Docker Engine, containerd | you, planned | it restarts all containers, on the DNS VM also Pi-hole |
| Tailscale, Vault | you, from a pull request of Renovate | the version is pinned in `infrastructure/ansible/host_vars/` |
| Container images | you, from a pull request of Renovate | pinned in `images.yml` |

Each machine reports how long a newer Docker, Tailscale or Vault has been waiting. After `health_update_max_days` (14) it is named in the e-mail of the [health alerts](ai-pipeline.md#health-alerts). The Vault VM sees only what its package list knows, so Renovate is what counts there.

**Docker:** dev first, then look at the containers and run the tests, then prod.

```bash
cd ansible
ansible-playbook -i hosts.ini 03_setup_system.yml --limit <group> -e docker_upgrade=true
```

**Tailscale** is the remote access. Have a second way in before you start: be at home, or reach the host with SSH without Tailscale. Merge the pull request, run `04_1_tailscale.yml` against dev and connect through it, then against prod. To go back, set the earlier `tailscale_version` and run the playbook again: it may install an older version.

## Backup of the VMs

With a second disk on the Incus host, for example an SSD on USB or SATA, the host saves all its VMs and its own configuration every night at 01:30. The VMs keep running. The disk is encrypted and open only while a backup runs.

| | |
|---|---|
| Kept | the 7 newest backups, one per night; when the disk is full the oldest go first |
| Checked | every file is read back from the disk; the acceptance test (H5) fails when the last good backup is older than 26 hours |
| Helps with | a broken system disk, a failed update, a deleted VM |
| Does not help with | fire or theft of both devices: the disk is next to the host |

**Set up** (playbook `05_vm_backup.yml`, part of `infrastructure/deploy.sh` afterwards):

1. `vault_vm_backup_key` in `infrastructure/ansible/group_vars/all/vault.yml`: `openssl rand -hex 32`. Keep a copy in a password manager. Without it the backups cannot be opened on another machine.
2. `vm_backup_device` in `host_vars/<host>/local.yml`: the whole disk as `/dev/disk/by-id/...`.
3. The first run **erases the disk**, so it has to be allowed. A disk that is already set up is never erased again.

    ```bash
    cd infrastructure/ansible
    ansible-playbook -e incus_host=<host> -e vm_backup_format=true 05_vm_backup.yml
    ```

**On the host**, as root: `cs-vm-backup run` (now), `list`, `open` (mounts the disk at `/run/cs-vm-backup`), `close`. Log: `journalctl -u cs-vm-backup`.

**Restore one VM**, here the application, as root on the host:

```bash
cs-vm-backup open                                   # prints the backups
incus stop --project sentinel-airlock cyber-sentinel-app
incus delete --project sentinel-airlock cyber-sentinel-app      # the damaged VM, for good
incus import --project sentinel-airlock /run/cs-vm-backup/<backup>/cyber-sentinel-app.tar.zst
incus start --project sentinel-airlock cyber-sentinel-app
cs-vm-backup close
```

Keep the name: under another one the VM makes new SSH host keys. The VM comes back as it was at the time of the backup, as after a power cut; PostgreSQL recovers by itself; the VM also carries its own [database dumps](database.md#backup-and-restore). On a new host run `infrastructure/deploy.sh` first. A backup starts only on the same architecture; between `amd64` and `arm64` use a [database dump](#moving-between-architectures).

**Restore the host.** Next to the VMs each backup has `host.tar.zst`: `/etc`, the partition table, the list of packages, the Incus objects, and the OpenTofu state and `local.yml` files as of the last run of the playbook. Build the new host with `infrastructure/deploy.sh`, then take from it what is missing. Unpack it on the encrypted disk or in memory, it holds SSH keys and password hashes:

```bash
cs-vm-backup open
mkdir -m 700 /run/host-files
tar --zstd -xf /run/cs-vm-backup/<backup>/host.tar.zst -C /run/host-files     # etc/, usr/, host/
```

If only the control machine is lost, `host/build/` has what OpenTofu needs to manage the existing VMs again. `vault.yml` is not in the backup: keep a copy of it, with its password, somewhere else.

## Updating Vault

Vault's version is in two places that must agree: `cs_images.vault` (one-machine layout) and `vault_version` in `infrastructure/ansible/host_vars/vault_vm/main.yml` (Vault in a VM).

1. **Copy first.** The storage format can change, so going back means restoring the copy, not installing the old version. In a VM: `incus snapshot create hashicorp-vault before-update`. In one machine: stop the container and copy `config/vault/data`.
2. **Update.** From `infrastructure/ansible`: `ansible-playbook -e incus_host=<host> 04_2_vault.yml 04_3_vault_autounseal.yml`. Vault restarts sealed and the second playbook opens it.
3. **Check.** On dev: `ansible/tools/test_vault_version.sh dev --renew`, then `test_tls_pki.sh`.
4. **Going back:** `incus snapshot restore hashicorp-vault before-update`, and the old number in both files.

From 1.21 to 2.x nothing in this stack had to change. New in 2.x: re-keying and creating a new root token need a valid token, not only the unseal keys. Keep the root token as safe as the keys.

## Deploying the split layout

1. **Create the host and the VMs** with `INCUS_HOST=<host> infrastructure/deploy.sh` ([step 1 of the deployment](deployment.md#step-1-the-machine-and-its-vms)). It also installs Vault, but does not initialise it.
2. **Inventory:** two hosts in one group, each with its role.

    ```ini title="ansible/hosts.ini"
    [my-env]
    my_app ansible_user=admin domain_suffix=example cs_roles="['app']" cs_dns_host=my_dns
    my_dns ansible_user=admin domain_suffix=example cs_roles="['dns']"
    ```

    Add the group to `[all_servers:children]` as well.

    The address of each host goes into `ansible/host_vars/<host>/local.yml`, which git ignores:

    ```yaml
    ansible_host: 192.0.2.44
    ```

3. **Variables:** each host has its own encrypted `ansible/host_vars/<host>/vault.yml`. On top of the [usual keys](secrets-and-tls.md#secrets):

    | Key | Host | Value |
    |---|---|---|
    | `cs_int_ip` | both | own address on the network between the VMs |
    | `cs_dns_upstream` | app | address of the `dns` host there |
    | `cs_vault_upstream` | app | address of the Vault VM there |
    | `cs_vault_ca_file` | app | certificate of that Vault, a path on the control machine |
    | `postgres_host` | dns | address of the `app` host there |

4. **Deploy both hosts together.** The `dns` host writes to the database on the `app` host.

    ```bash
    cd ansible
    ansible-playbook 00_main.yml --limit my-env
    ```

5. **Keep the Vault keys** from the first run in `host_vars/<app host>/vault.yml` ([why](secrets-and-tls.md#secrets)).

!!! note "If Vault was already initialised"
    When the keys were created before the first deployment, 06.1 stops because n8n has no Vault token yet. Run the two playbooks once for the `app` host only, then `00_main.yml` again:

    ```bash
    ansible-playbook 06_1_initialize_provision_vault.yml 06_2_n8n_bootstrap.yml --limit my_app -e n8n_vault_token_mint=true
    ```

Workflows are imported switched off, except Failure Guard. Publish them in n8n on **one** environment only: two environments share the same API quotas.

## Moving between architectures

A PostgreSQL dump (`pg_dump -Fc`) made on one architecture restores on the other, so data moves both ways. Do not copy the Docker volume of PostgreSQL between `amd64` and `arm64`: its files are only valid on the architecture that wrote them.

Not part of the dump, so move them separately: Pi-hole's lists (Teleporter export) and the secrets, which come from `host_vars`.
