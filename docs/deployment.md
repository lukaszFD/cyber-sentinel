# Quick Start

Everything is deployed from this repository, from a control machine. Which steps you need depends on the [layout](platforms.md#layouts):

| Step | Command | What it does | Needed for |
|---|---|---|---|
| 1. The machine | `INCUS_HOST=rpi5_host infrastructure/deploy.sh` | Incus, the virtual machines, Tailscale, the Vault VM | split into VMs |
| 2. The application | `ansible/00_main.yml --limit rpi5-prod` | Pi-hole, Unbound, n8n, PostgreSQL, the web UIs | both layouts |

Step 1 is needed again only when the machine or a VM changes (size, addresses, Tailscale, Vault VM). Everyday updates of Cyber Sentinel are step 2 alone. The commands are under [Run](#run).

## Requirements

=== "Control machine"

    ```bash
    sudo apt update && sudo apt install pipx
    pipx install --include-deps ansible
    pipx inject ansible hvac docker
    ```

    [Trivy](https://trivy.dev/latest/getting-started/installation/) scans the images before each deploy (macOS: `brew install trivy`).

=== "Target server"

    | | |
    |---|---|
    | OS | Debian 12/13 or Raspberry Pi OS |
    | Architecture | `amd64` or `arm64` (detected automatically) |
    | Access | SSH key, user with `sudo` |
    | Resources | 4 GB RAM, 32 GB disk (the stack uses about 2 GB RAM) |

## Inventory

`ansible/hosts.ini` defines two environments in use, production and development, plus spare hosts. Both are split into two hosts each ([Platforms and VMs](platforms.md)):

| Group | Host | Purpose | Domain suffix | SSH login |
|---|---|---|---|---|
| `rpi5-prod` | `rpi5_app`, `rpi5_dns` | production, VMs on a Raspberry Pi 5 (`arm64`) | `.prod` | YubiKey (touch + PIN) |
| `vm-zima` | `zima_app`, `zima_dns` | development, VMs on a ZimaBoard 2 (`amd64`): every change is tested here first | `.zima` | YubiKey (touch + PIN) |
| `vm-prox-dev`, `vm-prox-uat` | `dev_vm`, `uat_vm` | spare: earlier one-host VMs on Proxmox, switched off, not part of a release | `.local`, `.uat` | SSH key on the control machine |
| `local-vm` | `local_vm` | local VM (port 2222) | `.prod` | — |

Fill in the [secrets](secrets-and-tls.md#secrets) of every host first. Addresses are not in the repository either: put each host's `ansible_host` in `ansible/host_vars/<host>/local.yml` (git-ignored, template `local.yml.example`).

The domain suffix is the host variable `domain_suffix`: default `prod` in `group_vars/all/all_servers.yml`, overridden per host in `hosts.ini`. Playbooks 04.1 (n8n `N8N_HOST`, `WEBHOOK_URL`) and 05 (Nginx `server_name`) use it, and each host's Vault PKI issues its TLS certificates for those names only (playbook 06.4, see [TLS certificates](secrets-and-tls.md#tls-certificates)).

Release path: **dev → prod**. A change is deployed to dev exactly as it will go to prod (same playbooks, same upgrade steps, same split into VMs) and tested there; only then it goes to prod. Dev is `amd64` and prod is `arm64`, so the images and the web UIs are checked once more on prod after its deployment.

!!! warning "Always use `--limit`"
Every playbook targets `all_servers`. Without `--limit` the run hits every environment (and overwrites `dev_vm` from its backup).

## Run

### Step 1 — the machine and its VMs

Only for the layout split into VMs; skip it when everything runs on one host. Preparation (site values, secrets, the first run on a Raspberry Pi) is in [`infrastructure/README.md`](https://github.com/lukaszFD/cyber-sentinel/tree/main/infrastructure).

```bash
INCUS_HOST=rpi5_host infrastructure/deploy.sh      # from the top folder of the repository
```

The script runs three parts in order: Ansible sets up the Incus host, OpenTofu creates the VMs, Ansible sets up Tailscale and Vault inside theirs. The host has to be named, there is no default: a run without `INCUS_HOST` stops before it changes anything. A run with nothing to change leaves the VMs alone.

Look before you change a host that is in use:

```bash
INCUS_HOST=rpi5_host infrastructure/terraform/incus/tf.sh plan      # "No changes" or a list
cd infrastructure/ansible
ansible-playbook -e incus_host=rpi5_host ../tests/test_infrastructure.yml   # read-only check
```

!!! danger "Read the plan"
    A VM that the plan wants to **replace** or **destroy** loses its disk, with the database, Vault or the remote access on it. Stop and find out why first.

### Step 2 — the application

`00_main.yml` runs every playbook in order; each one can also be re-run on its own.

```bash
cd ansible
ansible-playbook 00_main.yml --limit vm-zima       # development
ansible-playbook 00_main.yml --limit rpi5-prod     # production
```

`ansible.cfg` already sets the inventory and the vault password file, so no extra flags are needed when running from `ansible/`.

### Checks before a deploy

`00_main.yml` starts with `00_0_preflight.yml`. It works on the control machine and takes about half a minute:

- **Trivy** scans every pinned image for the platform of the target. A CRITICAL vulnerability that is already fixed upstream stops the deploy; HIGH is only shown.
- **The unit tests** run. One failure stops the deploy.

Nothing has been changed on the host at that point. The table names the image and the version with the fix; full reports are in `ansible/.preflight/`. A finding that does not matter here can be accepted with a reason in `ansible/.trivyignore-images.yaml`.

```bash
ansible-playbook 00_0_preflight.yml --limit vm-zima                      # only the checks
ansible-playbook 00_main.yml --limit vm-zima -e preflight_skip=true      # an emergency: deploy without them
```

After the deploy, `ansible/tools/verify_deployment.sh dev` (or `prod`) checks containers, images, logs, database, DNS, web pages, Vault and n8n. It only reads, and writes a report to `.tmp/verification/`.

## After Deployment

Open ports (everything else is denied):

| Port | Service |
|---|---|
| 22/tcp | SSH |
| 53/tcp+udp | Pi-hole DNS |
| 80/tcp | redirect to HTTPS |
| 443/tcp | Nginx |

!!! warning "Port 53"
    Pi-hole answers every client that reaches it (`dns.listeningMode = ALL`, needed to log LAN devices with their own IP). The host must not be reachable from the internet on port 53 — no port forward on the router — otherwise Pi-hole becomes an open resolver.

Web UIs (`<suffix>` is `prod` or `zima`):

| Service | URL |
|---|---|
| AI Config UI | `https://ai-config.<suffix>` |
| n8n | `https://n8n.<suffix>` |
| Pi-hole | `https://pihole.<suffix>` |
| Vault | `https://vault.<suffix>` (the old `hashicorp_vault.<suffix>` still answers in v2.6.x, without a matching certificate) |

Playbook 06.5 keeps these names for **every** environment in prod's Pi-hole (Local DNS records `<name>.<suffix>` → the host's `ansible_host`), because the LAN resolves through it. It runs in prod and zima deploys only; other records in Pi-hole are left alone.

## Playbooks

Each playbook starts with a header describing its purpose, dependencies and sections — see [`ansible/`](https://github.com/lukaszFD/cyber-sentinel/tree/main/ansible) for details.

| # | Playbook | What it does |
|---|---|---|
| 00.0 | `00_0_preflight.yml` | [Checks before a deploy](#checks-before-a-deploy), on the control machine |
| 00.1 | `00_1_restore_proxmox.yml` | Restores a one-host VM from its latest Proxmox backup. Runs only for `vm-prox-dev` — never for `vm-zima` or prod. |
| 01 | `01_setup_secrets.yml` | Renders `.env` on the host from `vault.yml` |
| 02 | `02_setup_security.yml` | UFW firewall |
| 03 | `03_setup_system.yml` | Docker Engine, system packages, Pi 5 fan control |
| 04.1 | `04_1_prepare_stack.yml` | Copies the compose file, Dockerfiles, configs and app sources |
| 04.2 | `04_2_deploy_containers.yml` | Builds and starts the Docker Compose stack; recreates only containers whose image or config changed. Removes containers, volumes, files, cron jobs and images of retired services |
| 04.3 | `04_3_db_postgres.yml` | PostgreSQL schema, partitioning, AI pipeline schema, long-term facts (`cyber_sentinel_dw`); on the first run with `db_dw.sql` it backfills the last 95 days ([database](database.md#schema-cyber_sentinel_dw)) |
| 04.4 | `04_4_tranco_allowlist.yml` | Tranco allow-list: initial load + weekly cron |
| 04.5 | `04_5_ai_config_editor.yml` | Database role for AI Config UI, rebuilds `ai-config-ui` |
| 04.6 | `04_6_post_config.yml` | Fail2Ban, Pi-hole, n8n owner account, workflow import |
| 04.7 | `04_7_postgres_backup.yml` | Nightly dump of PostgreSQL, 7 days ([backup and restore](database.md#backup-and-restore)) |
| 05 | `05_deploy_proxy.yml` | Nginx reverse proxy with TLS, [security headers and a sign-in limit](secrets-and-tls.md#web-protection); removes server blocks and certificates of retired services |
| 06.1 | `06_1_initialize_provision_vault.yml` | Vault init/unseal, secrets, n8n token, Pi-hole API password |
| 06.2 | `06_2_n8n_bootstrap.yml` | n8n community nodes and credentials |
| 06.3 | `06_3_n8n_api_key.yml` | Failure Guard: n8n API key (rotated on every run, stored as an n8n credential) and activation. Run after every 04.6. |
| 06.4 | `06_4_vault_pki_tls.yml` | Nginx TLS certificates from the host's Vault PKI, daily renewal (`cs-pki-renew`), root CA on the control machine ([details](secrets-and-tls.md#tls-certificates)) |
| 06.5 | `06_5_pihole_dns_records.yml` | Pi-hole Local DNS records for every environment, on the DNS hosts of prod and zima |

Re-run a single step the same way:

```bash
ansible-playbook 04_3_db_postgres.yml --limit rpi5-prod
```

A re-run with nothing changed restarts no container: 04.1, 04.2 and 05 report `changed=0`, and 04.6 reloads the Pi-hole lists only when a list was added or removed. (The custom images are built with `BUILDX_NO_DEFAULT_ATTESTATIONS=1`: BuildKit's provenance attestation carries the build time and made every build a new image.) `ansible/tools/test_deploy_idempotency.sh dev` checks it.

Order matters in two places: 04.1 must run before 04.2 (it stages the build contexts), and 04.5 must run after 04.3 (04.3 re-grants table privileges that 04.5 narrows again).

04.3 and 04.5 also deploy the AI Config UI code and the database together: run both after a schema change, or the UI may not understand a new column (for example the `ai_model` text setting).

## Checks before a commit

The repository has [pre-commit](https://pre-commit.com) hooks: they look for secrets (gitleaks) and for mistakes in shell scripts, YAML files and Dockerfiles. GitHub runs the same hooks on every pull request (`lint.yml`).

```bash
pipx install pre-commit
pre-commit install                                          # once per clone
pre-commit run --all-files                                  # everything, by hand
pre-commit run --all-files --hook-stage manual              # Ansible and SQL style, only advice
```

The Dockerfile check runs in a container. On a machine without Docker: `SKIP=hadolint-docker git commit ...`

## Proxmox Restore (optional)

??? note "How to set it up"

    Playbook 00.1 is specific to the author's earlier dev VM and is skipped everywhere else. To use it, add to `host_vars/dev_vm/vault.yml` (that host only; 00.1 reads them from there even when another host runs the task):

    ```yaml
    proxmox_host: ""         # Proxmox VE host, API on port 8006
    proxmox_user_token: ""   # user@realm!tokenid
    proxmox_api_secret: ""
    ```

    The token needs VM power, backup and config rights on the VM and allocate rights on the backup storage; in a home lab `PVEAdmin` on `/` is the simple option.
