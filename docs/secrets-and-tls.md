# Secrets and TLS

Nothing secret is in the repository. Each host has one encrypted file, its secrets go into that host's HashiCorp Vault, and the same Vault issues the certificates for the web UIs.

## Secrets

Every host has **one** complete ansible-vault file, `ansible/host_vars/<host>/vault.yml` (`rpi5_app`, `rpi5_dns`, `zima_app`, `zima_dns`, …). During deployment its secrets are copied into that host's HashiCorp Vault, where n8n reads them at runtime.

| Part of the file | Holds |
|---|---|
| Shared keys | API keys, Gmail, service and database passwords — the same keys on every host; values may differ (e.g. database passwords) |
| The host's Vault | `vault_root_token`, `vault_unseal_keys`, `vault_n8n_vault_token`, `vault_n8n_token_accessor` |

There is no `group_vars/all/vault.yml`. A new key goes into **every** host's file (`ansible/tools/vault_add_password.sh` does that for generated passwords).

Dev (`zima_app`) and prod (`rpi5_app`) use separate Vault instances, so their root tokens and unseal keys are different. Templates with every key: `ansible/host_vars/rpi5/vault.yml.example` and `ansible/host_vars/dev_vm/vault.yml.example` (the second one adds the Proxmox keys); a split environment needs [a few more](platforms.md#deploying-the-split-layout). All `vault.yml` files are git-ignored.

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

## TLS certificates

Every host's HashiCorp Vault is the CA for its own Nginx (playbook 06.4):

| Part | Details |
|---|---|
| Root CA | `pki/`, EC P-384, 10 years, CN `Cyber Sentinel <ENV> Root CA`. Name Constraints: only names under the host's suffix (`.zima`, `.prod`), so a root trusted on a laptop cannot vouch for anything else. |
| Intermediate CA | `pki_int/`, EC P-256, 5 years, signed by the root |
| Leaf certificates | role `pki_int/roles/nginx`: `<hostname>.<suffix>` only, EC P-256, 90 days, not stored in Vault |
| Renewal | `/usr/local/sbin/cs-pki-renew` (`config/hcv/cs_pki_renew.py`), daily from `/etc/cron.d/cs-pki-renew`. Renews a certificate with less than 30 days left, one not issued by this Vault (e.g. the temporary self-signed pair written by 05 on a first deploy), or one whose name does not match. Writes the files atomically, runs `nginx -t` (puts the old files back if it fails) and reloads Nginx. Log: `journalctl -t cs-pki-renew`. |
| Credentials | AppRole `nginx-pki`, policy `nginx-pki` (only `pki_int/issue/nginx` and revoking its own token), 15-minute token, revoked at the end of each run. `role_id` + `secret_id` in `/etc/cyber-sentinel/pki-renew.json` (root, 0600). Both are bound to the Docker gateway address, i.e. they work only from the host through `127.0.0.1:8200` — not through `vault.<suffix>`. In the split layout they are bound to the application host's internal address, and Nginx refuses the AppRole login (`refuse_paths`). |
| Metrics | `/opt/cyber-sentinel/monitoring/textfile_collector/cs_tls.prom` (Prometheus text format; nothing scrapes it since v2.7.0): `cs_tls_cert_expiry_timestamp{service,common_name}`, `cs_tls_renew_last_success_timestamp`, `cs_tls_renew_last_run_success` |

The renewal also writes the expiry dates and its last success to the database (`cyber_sentinel_ai.host_status`), and the *API Usage Monitor* workflow [sends an e-mail](ai-pipeline.md#health-alerts) when a certificate has less than 20 days left or the renewal has not worked for 3 days.

Renew now: `sudo cs-pki-renew --force` (all) or `sudo cs-pki-renew --force --service n8n`. While Vault is sealed renewal fails (logged, `cs_tls_renew_last_run_success 0`) and Nginx keeps the current certificates; there are 30 days of margin.

**Trusting the root CA.** 06.4 saves each host's root to `~/.cyber-sentinel/ca/<host>-root-ca.pem` on the control machine. On macOS it also adds it to the login keychain as trusted for SSL (`pki_trust_root`, true for UAT and prod; dev is skipped because its Vault is re-created on every restore) and removes an older root of the same name together with its trust settings; macOS asks for your password once (re-run 06.4 if the dialog was cancelled). Whether the root is trusted is read from the user trust settings by its SHA-1, so later runs do not ask again. On other systems import the PEM into the browser or system store by hand.

A new CA (e.g. after deleting the `pki`/`pki_int` mounts) is created by re-running 06.4; all certificates are re-issued in the same run and the keychain entry is replaced.
