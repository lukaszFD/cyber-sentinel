# Deployment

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

=== "Target server"

    | | |
    |---|---|
    | OS | Debian 12/13 or Raspberry Pi OS |
    | Architecture | `amd64` or `arm64` (detected automatically) |
    | Access | SSH key, user with `sudo` |
    | Resources | 4 GB RAM, 32 GB disk (the stack uses about 2 GB RAM) |

## Inventory

`ansible/hosts.ini` defines five environments. Production and `vm-zima` are split into two hosts each ([Platforms and Layouts](platforms.md)):

| Group | Host | Purpose | Domain suffix | SSH login |
|---|---|---|---|---|
| `rpi5-prod` | `rpi5_app`, `rpi5_dns` | production, VMs on a Raspberry Pi 5 (`arm64`) | `.prod` | YubiKey (touch + PIN) |
| `vm-prox-uat` | `uat_vm` | UAT VM on Proxmox: the same changes as prod, before prod; never restored from a backup | `.uat` | SSH key on the control machine |
| `vm-prox-dev` | `dev_vm` | test VM on Proxmox: everything is tried here first; restored from a clean backup by 00.1 | `.local` | SSH key on the control machine |
| `vm-zima` | `zima_app`, `zima_dns` | spare, VMs on a ZimaBoard 2 (`amd64`) | `.zima` | YubiKey (touch + PIN) |
| `local-vm` | `local_vm` | local VM (port 2222) | `.prod` | — |

Addresses are not in the repository: put each host's `ansible_host` in `ansible/host_vars/<host>/local.yml` (git-ignored, template `local.yml.example`).

The domain suffix is the host variable `domain_suffix`: default `prod` in `group_vars/all/all_servers.yml`, overridden per host in `hosts.ini`. Playbooks 04.1 (n8n `N8N_HOST`, `WEBHOOK_URL`) and 05 (Nginx `server_name`) use it, and each host's Vault PKI issues its TLS certificates for those names only (playbook 06.4, see [TLS certificates](#tls-certificates)).

Release path: **dev → UAT → prod**. A change is tested on dev, then deployed to UAT exactly as it will go to prod (same playbooks, same upgrade steps), and only then to prod.

!!! warning "Always use `--limit`"
Every playbook targets `all_servers`. Without `--limit` the run hits every environment (and restores dev).

## Secrets

Every host has **one** complete ansible-vault file, `ansible/host_vars/<host>/vault.yml` (`dev_vm`, `uat_vm`, `rpi5_app`, `rpi5_dns`, …). During deployment its secrets are copied into that host's HashiCorp Vault, where n8n reads them at runtime.

| Part of the file | Holds |
|---|---|
| Shared keys | API keys, Gmail, service and database passwords — the same keys on every host; values may differ (e.g. database passwords) |
| The host's Vault | `vault_root_token`, `vault_unseal_keys`, `vault_n8n_vault_token`, `vault_n8n_token_accessor` |

There is no `group_vars/all/vault.yml`. A new key goes into **every** host's file (`ansible/tools/vault_add_password.sh` does that for generated passwords).

Dev (`dev_vm`), UAT (`uat_vm`) and prod (`rpi5_app`) run separate Vault instances, so their root tokens and unseal keys are different. UAT's file started as a copy of dev's secrets; its Vault keys are filled in after the first 06.1 run on UAT. Templates with every key: `ansible/host_vars/rpi5/vault.yml.example` and `ansible/host_vars/dev_vm/vault.yml.example` (the dev one adds the Proxmox keys); a split environment needs [a few more](platforms.md#deploying-the-split-layout). All `vault.yml` files are git-ignored.

```yaml title="ansible/host_vars/<host>/vault.yml (decrypted) — shared keys"
ansible_become_password: ""        # omit if the user has passwordless sudo

# Service logins
vault_pihole_admin_password: ""
vault_n8n_password: ""

# PostgreSQL
vault_postgres_root_password: ""
vault_postgres_password: ""
vault_ai_config_db_password: ""    # openssl rand -hex 24 (hex only)

# AI Config UI
vault_ai_ui_secret_key: ""         # openssl rand -hex 32
vault_ai_ui_users:                 # password (>= 12 chars) or werkzeug hash
  lukasz: ""

# API keys
vault_virus_total_token: ""
vault_abuse_api_key: ""            # abuse.ch: ThreatFox + URLhaus
vault_gemini_api_key: ""
vault_urlscanio_api_key: ""        # urlscan.io: search (main workflow) + page scans (Deep Recon)
vault_github_blocklists_token: ""  # fine-grained PAT, sentinel-blocklists only: Contents + Pull requests read/write

# Email alerts (Gmail)
vault_n8n_user: ""                 # sender address
vault_n8n_gmail: ""                # Gmail app password
vault_n8n_alert_to: ""             # alert recipient (defaults to the sender)

# TLS certificates are not kept here: each host's Vault PKI issues them
# (playbook 06.4). The vault_<svc>_cert / _key keys of v2.5.x are no longer read.

```

```yaml title="ansible/host_vars/<host>/vault.yml (decrypted) — the same file, this host's Vault"
# Shown once by playbook 06.1 on this host's first Vault init
vault_root_token: ""
vault_unseal_keys: []
# n8n's Vault token: 06.1 prints only the accessor (never the token).
# The token is optional: a standalone 06.2 imports it only when Vault
# says it is valid; a stale or empty value leaves n8n's own token alone
# (read the current one with export:credentials --id=1QU8HZJWvrIPg75B
# --decrypted on the host if you want to store it)
vault_n8n_vault_token: ""
vault_n8n_token_accessor: ""
```

Encrypt each host's file and keep the password in `ansible/.vault_pass` (ignored by git, referenced from `ansible.cfg`):

```bash
ansible-vault create ansible/host_vars/rpi5_app/vault.yml  # and one for every other host
echo "your_passphrase" > ansible/.vault_pass && chmod 600 ansible/.vault_pass
```

!!! danger "Vault keys are shown once"
The first run of playbook 06.1 on a host initialises its HashiCorp Vault and prints `vault_root_token` and `vault_unseal_keys` exactly once, and the accessor of the n8n token (the token itself goes straight into n8n through 06.2 in the same run and is never printed). Copy them into `host_vars/<host>/vault.yml` straight away and keep an offline backup. Losing the unseal keys means losing all Vault data. On later runs 06.1 checks the root token against the host's Vault and stops with a clear message when it belongs to another host.

!!! note "n8n's Vault token on re-runs"
    On an initialized Vault, 06.1 reads the token n8n actually uses from its "HashiCorp Vault account" credential and renews it, even when `vault_n8n_token_accessor` is missing in host_vars (it then prints the accessor to add). It never mints a token on a re-run unless asked: when n8n's token is revoked or expired, run 06.1 and 06.2 together with `-e n8n_vault_token_mint=true`. Leftover `n8n-readonly` tokens are listed at the end of 06.1; `ansible-playbook -i hosts.ini tools/n8n_vault_tokens.yml --limit <host>` shows them and `-e n8n_vault_revoke_orphans=true` revokes every one except n8n's.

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
ansible-playbook 00_main.yml --limit rpi5-prod     # production
ansible-playbook 00_main.yml --limit vm-prox-uat   # UAT VM (no restore)
ansible-playbook 00_main.yml --limit vm-prox-dev   # dev VM
```

`ansible.cfg` already sets the inventory and the vault password file, so no extra flags are needed when running from `ansible/`.

## Playbooks

Each playbook starts with a header describing its purpose, dependencies and sections — see [`ansible/`](https://github.com/lukaszFD/cyber-sentinel/tree/main/ansible) for details.

| # | Playbook | What it does |
|---|---|---|
| 00.1 | `00_1_restore_proxmox.yml` | Restores the dev VM from its latest Proxmox backup. Runs only for `vm-prox-dev` — never for UAT or prod. |
| 01 | `01_setup_secrets.yml` | Renders `.env` on the host from `vault.yml` |
| 02 | `02_setup_security.yml` | UFW firewall |
| 03 | `03_setup_system.yml` | Docker Engine, system packages, Pi 5 fan control |
| 04.1 | `04_1_prepare_stack.yml` | Copies the compose file, Dockerfiles, configs and app sources |
| 04.2 | `04_2_deploy_containers.yml` | Builds and starts the Docker Compose stack; recreates only containers whose image or config changed. Removes containers, volumes, files, cron jobs and images of retired services |
| 04.3 | `04_3_db_postgres.yml` | PostgreSQL schema, partitioning, AI pipeline schema, long-term facts (`cyber_sentinel_dw`); on the first run with `db_dw.sql` it backfills the last 95 days ([database](database.md#schema-cyber_sentinel_dw)) |
| 04.4 | `04_4_tranco_allowlist.yml` | Tranco allow-list: initial load + weekly cron |
| 04.5 | `04_5_ai_config_editor.yml` | Database role for AI Config UI, rebuilds `ai-config-ui` |
| 04.6 | `04_6_post_config.yml` | Fail2Ban, Pi-hole, n8n owner account, workflow import |
| 05 | `05_deploy_proxy.yml` | Nginx reverse proxy with TLS; removes server blocks and certificates of retired services |
| 06.1 | `06_1_initialize_provision_vault.yml` | Vault init/unseal, secrets, n8n token, Pi-hole API password |
| 06.2 | `06_2_n8n_bootstrap.yml` | n8n community nodes and credentials |
| 06.3 | `06_3_n8n_api_key.yml` | Failure Guard: n8n API key (rotated on every run, stored as an n8n credential) and activation. Run after every 04.6. |
| 06.4 | `06_4_vault_pki_tls.yml` | Nginx TLS certificates from the host's Vault PKI, daily renewal (`cs-pki-renew`), root CA on the control machine ([details](#tls-certificates)) |
| 06.5 | `06_5_pihole_dns_records.yml` | Pi-hole Local DNS records for every environment, on the DNS hosts of prod and zima |

Re-run a single step the same way:

```bash
ansible-playbook 04_3_db_postgres.yml --limit rpi5-prod
```

04.1 and 04.2 are idempotent: a re-run with nothing changed reports `changed=0` and restarts no container — Postgres included (the custom images are built with `BUILDX_NO_DEFAULT_ATTESTATIONS=1`: BuildKit's provenance attestation carries the build time and made every build a new image). `ansible/tools/test_deploy_idempotency.sh dev|uat` checks it.

Order matters in two places: 04.1 must run before 04.2 (it stages the build contexts), and 04.5 must run after 04.3 (04.3 re-grants table privileges that 04.5 narrows again).

04.3 and 04.5 also deploy the AI Config UI code and the database together: run both after a schema change, or the UI may not understand a new column (for example the `ai_model` text setting).

## Proxmox Restore (optional)

Playbook 00.1 is specific to the author's dev setup and is skipped everywhere else. To use it, add to `host_vars/dev_vm/vault.yml` (the dev host only; 00.1 reads them from there even when another host runs the task):

```yaml
proxmox_host: ""         # Proxmox VE host, API on port 8006
proxmox_user_token: ""   # user@realm!tokenid
proxmox_api_secret: ""
```

The token needs VM power, backup and config rights on the VM and allocate rights on the backup storage; in a home lab `PVEAdmin` on `/` is the simple option.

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

Web UIs (`<suffix>` is `prod`, `uat` or `local`):

| Service | URL |
|---|---|
| AI Config UI | `https://ai-config.<suffix>` |
| n8n | `https://n8n.<suffix>` |
| Pi-hole | `https://pihole.<suffix>` |
| Vault | `https://vault.<suffix>` (the old `hashicorp_vault.<suffix>` still answers in v2.6.x, without a matching certificate) |

Playbook 06.5 keeps these names for **every** environment in prod's Pi-hole (Local DNS records `<name>.<suffix>` → the host's `ansible_host`), because the LAN resolves through it. It runs in prod and zima deploys only; other records in Pi-hole are left alone. On macOS `.local` goes to mDNS, not to Pi-hole: put the dev names into `/etc/hosts`.

## TLS certificates

Every host's HashiCorp Vault is the CA for its own Nginx (playbook 06.4):

| Part | Details |
|---|---|
| Root CA | `pki/`, EC P-384, 10 years, CN `Cyber Sentinel <ENV> Root CA`. Name Constraints: only names under the host's suffix (`.local`, `.uat`, `.prod`), so a root trusted on a laptop cannot vouch for anything else. |
| Intermediate CA | `pki_int/`, EC P-256, 5 years, signed by the root |
| Leaf certificates | role `pki_int/roles/nginx`: `<hostname>.<suffix>` only, EC P-256, 90 days, not stored in Vault |
| Renewal | `/usr/local/sbin/cs-pki-renew` (`config/hcv/cs_pki_renew.py`), daily from `/etc/cron.d/cs-pki-renew`. Renews a certificate with less than 30 days left, one not issued by this Vault (e.g. the temporary self-signed pair written by 05 on a first deploy), or one whose name does not match. Writes the files atomically, runs `nginx -t` (puts the old files back if it fails) and reloads Nginx. Log: `journalctl -t cs-pki-renew`. |
| Credentials | AppRole `nginx-pki`, policy `nginx-pki` (only `pki_int/issue/nginx` and revoking its own token), 15-minute token, revoked at the end of each run. `role_id` + `secret_id` in `/etc/cyber-sentinel/pki-renew.json` (root, 0600). Both are bound to the Docker gateway address, i.e. they work only from the host through `127.0.0.1:8200` — not through `vault.<suffix>`. |
| Metrics | `/opt/cyber-sentinel/monitoring/textfile_collector/cs_tls.prom` (Prometheus text format; nothing scrapes it since v2.7.0): `cs_tls_cert_expiry_timestamp{service,common_name}`, `cs_tls_renew_last_success_timestamp`, `cs_tls_renew_last_run_success` |

Renew now: `sudo cs-pki-renew --force` (all) or `sudo cs-pki-renew --force --service n8n`. While Vault is sealed renewal fails (logged, `cs_tls_renew_last_run_success 0`) and Nginx keeps the current certificates; there are 30 days of margin.

**Trusting the root CA.** 06.4 saves each host's root to `~/.cyber-sentinel/ca/<host>-root-ca.pem` on the control machine. On macOS it also adds it to the login keychain as trusted for SSL (`pki_trust_root`, true for UAT and prod; dev is skipped because its Vault is re-created on every restore) and removes an older root of the same name together with its trust settings; macOS asks for your password once (re-run 06.4 if the dialog was cancelled). Whether the root is trusted is read from the user trust settings by its SHA-1, so later runs do not ask again. On other systems import the PEM into the browser or system store by hand.

A new CA (e.g. after deleting the `pki`/`pki_int` mounts) is created by re-running 06.4; all certificates are re-issued in the same run and the keychain entry is replaced.