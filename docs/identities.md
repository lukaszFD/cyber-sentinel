# Accounts and keys

Every account and key that a program in this stack uses: who uses it, what it may do, where it is kept and how to change it. No values and no addresses.

There is one owner for all of them: the maintainer of this repository. Dev and prod have separate accounts and separate Vaults. `vault.yml` below is `ansible/host_vars/<host>/vault.yml`, encrypted with ansible-vault; the secrets n8n needs are copied from it to HashiCorp Vault.

**Changing a value** that comes from `vault.yml` is always the same: put the new value into the file, then run the playbook in the last column with `--limit <host>`. The date of the last change is not recorded by the stack; note it next to the key in the password manager.

## Database roles

| Role | Used by | May | Kept in | Change |
|---|---|---|---|---|
| `postgres` | the deployment, pg_cron jobs, `cs-pg-backup`, `cs-pki-renew` | everything; not reachable for the applications | `vault.yml` | 01, 04.2, 04.3 |
| app role (`postgres_user`) | n8n | read and write in the schemas of the pipeline, read the statistics | `vault.yml`, Vault, an n8n credential | 01, 04.2, 04.3, 06.1, 06.2 |
| `ai_config_editor` | AI Config UI | the configuration tables, never the collected data | `vault.yml`, Vault | 04.5, 06.1 |
| `dns_log_writer` | `dns_log_processor` | add rows to `dns_queries`, nothing else | `vault.yml` (`vault_dns_log_db_password`), the same value for the application and the DNS host | 01, 04.3, 04.2 |
| `egress_writer` | the container `egress` | add rows to `egress_log`, read `egress_rules`, nothing else | `vault.yml` (`vault_egress_db_password`) | 01, 04.2, 04.3 |
| `engram_writer` | Sentinel Engram, to hand in its findings | run one function, `engram_inbox.engram_submit()`, nothing else; cannot log in where no password is set | `vault.yml` (`vault_engram_db_password`, optional) and the vault of that project | 04.3, then that project |
| `sandbox_ingest` | nobody since v2.7.0 | cannot log in | no password | – |
| `engram_reader` | Sentinel Engram, a separate project, where it is installed | read only | that project | that project |

What each role may read and write in detail: [Database, roles](database.md#roles).

## Keys of outside services

| Key | Used by | May | Kept in | Change |
|---|---|---|---|---|
| VirusTotal | main workflow, link check, simulator, usage monitor | look up; free public API, 500 requests a day | `vault.yml`, `.env` of `egress` and the AI Config UI | new key in the VirusTotal profile, then 01, 04.1, 04.2 |
| abuse.ch | main workflow, sandbox and link checks, simulator | look up in ThreatFox and URLhaus | `vault.yml`, `.env` of `egress` and the AI Config UI | abuse.ch account, then 01, 04.1, 04.2 |
| urlscan.io | main workflow, Deep Recon, sandbox and link checks | search and scan pages | `vault.yml`, `.env` of `egress` | urlscan.io profile, then 01, 04.1, 04.2 |
| Gemini | the AI agents and embeddings | call the models | `vault.yml`, `.env` of `egress` | Google AI Studio, then 01, 04.1, 04.2 |
| Gmail app password | every workflow that sends e-mail | send as the sender's mailbox | `vault.yml`, Vault, an n8n credential | delete and create it in the Google account, then 06.1 and 06.2 |
| GitHub token | Blocklist Publish | contents and pull requests of `sentinel-blocklists` only | `vault.yml`, `.env` of `egress` | new fine-grained token before the old one expires, then 01, 04.1, 04.2 |

RDAP, crt.sh and the block lists need no key.

n8n has none of the five API keys: the proxy [`egress`](docker-compose.md#the-way-out-of-n8n) adds them. Hosts installed before this change had them in Vault, in an n8n credential and in the data of old runs. 06.1 and 06.2 remove the first two; replace the keys once, and the copies in old runs and backups are worthless.

## HashiCorp Vault

| Identity | Used by | May | Kept in | Change |
|---|---|---|---|---|
| root token | playbooks 06.x | everything | `vault.yml` | `vault token create -policy=root`, then revoke the old one |
| unseal keys | 06.1; the automatic unseal of the Vault VM | open Vault after a start (3 of 5) | `vault.yml`, on the Vault host encrypted ([how](platforms.md)) | `vault operator rekey`, then `vault.yml` and infrastructure 04.3 |
| n8n token (policy `n8n-readonly`) | n8n | read the keys of the workflows, nothing else | n8n credential; the accessor in `vault.yml` | 06.1 and 06.2 with `-e n8n_vault_token_mint=true` |
| AppRole `nginx-pki` | `cs-pki-renew` | issue certificates for the web UIs, only from its host | `/etc/cyber-sentinel/pki-renew.json` (root) | delete the file, then 06.4 |

## Accounts of the web UIs

| Account | Used by | May | Kept in | Change |
|---|---|---|---|---|
| Pi-hole administrator | the owner | everything in Pi-hole | `vault.yml`, Vault | 04.6 |
| Pi-hole application password | the main workflow | the API: add a domain to the denylist | Vault only | 06.1 with `-e pihole_api_rotate=true` |
| n8n encryption key | n8n | decrypt the credentials stored in n8n | `vault.yml` (`vault_n8n_encryption_key`), `.env` | never on its own: n8n could not read its credentials. 04.2 stops when it changes |
| certificate authority of `egress` | `egress`, trusted only by n8n | sign the certificates n8n sees behind the proxy | volume `egress_ca` | delete the volumes `egress_ca` and `egress_public`, then 04.2 |
| n8n owner | the owner, the deployment | everything in n8n | `vault.yml`, Vault | in n8n, then `vault.yml` |
| n8n API key | Failure Guard | read runs, switch workflows off | n8n credential only | every run of 06.3 makes a new one |
| AI Config UI users | the owner | AI settings and prompts; every change is logged with the name | `vault.yml` | 01, 04.5 |

## Machines

| Identity | Used by | May | Kept in | Change |
|---|---|---|---|---|
| SSH key of the owner | Ansible, the owner | log in to every host; passwords are switched off in the split layout | hardware key | public key in `local.yml`, then infrastructure 02 |
| `sudo` password of each host | Ansible | become root | `vault.yml` | on the host, then the file |
| Incus client certificate | OpenTofu | create and change the VMs of the project | control machine, outside the repository | infrastructure 00.1 |
| Tailscale auth key | infrastructure 04.1 | add one machine to the network, once | `infrastructure/ansible/group_vars/all/vault.yml` | expires by itself; a new one only for a new machine |
| key of the backup disk | `cs-vm-backup` | open the backups of the VMs | the same file, and a password manager | the disk has to be formatted again |

A new account goes on this page in the same pull request that adds it.
