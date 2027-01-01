# Docker Services

The whole stack is defined in [`docker/docker-compose-cyber-sentinel.yml`](https://github.com/lukaszFD/cyber-sentinel/blob/main/docker/docker-compose-cyber-sentinel.yml). Playbook 04.1 renders it as a Jinja2 template, 04.2 starts it. Secrets come from `.env` (playbook 01); image versions from `ansible/group_vars/all/images.yml`, pinned by digest. The base of the self-built Postgres image is pinned there too (`cs_base_images.postgres_db`: pgvector version, PostgreSQL 16 and the Debian release in the tag, plus the digest) and passed to `Dockerfile.postgres` as a build arg. A floating base tag is not safe: BuildKit resolves it on every build, and a new Debian release under it changes glibc, which changes how text sorts in indexes. When Postgres reports a collation version mismatch, playbook 04.3 rebuilds the indexes (`REINDEX DATABASE CONCURRENTLY`) and records the new version.

## Services

All containers share one bridge network, `internal_network` (`10.10.10.0/24`), with static IPs. Except Unbound and Pi-hole, they use Pi-hole as DNS.

| IP | Service | Image | Role |
|---|---|---|---|
| `.2` | `unbound` | registry | Recursive resolver — the end of the DNS chain |
| `.4` | `pihole` | registry | DNS for the LAN, ad-block, denylist written by n8n; query log `pihole.log` |
| `.6` | `dns_log_processor` | built (Python) | `pihole.log` (read-only mount) → `dns_queries` |
| `.7` | `n8n` | registry | AI decision workflow |
| `.8` | `ai-config-ui` | built (Flask) | AI pipeline configuration |
| `.9` | `postgres_db` | built (pgvector + pg_cron) | The only database |
| `.12` | `vault` | registry | Secrets for n8n |
| `.100` | `nginx-proxy` | registry | TLS reverse proxy — started by playbook 05, not by compose |

In a [split environment](platforms.md) every host runs only the services of its roles. On the `app` host `pihole-gateway` (`.4`) and `vault-gateway` (`.12`) then stand in for Pi-hole and Vault, and the host has an Unbound of its own.

DNS path: `client → pihole → unbound → internet`. Free addresses: `.3`, `.5`, `.10`, `.11`, `.13`, `.14`, `.16`.

## Exposure

Only DNS is published on the host network. Everything with a web UI is reached through Nginx over HTTPS.

| Published | Service | Why |
|---|---|---|
| `0.0.0.0:53` tcp/udp | `pihole` | DNS for the LAN |
| `127.0.0.1:5678` | `n8n` | Loopback only — Docker-published ports bypass UFW |
| `127.0.0.1:8200` | `vault` | Loopback only — used by playbook 06.1 |

All other services have no published ports.

## Hardening

- `ai-config-ui` — read-only filesystem, all capabilities dropped, `no-new-privileges`, 128 MB / 0.25 CPU limit; receives only its own `AI_UI_*` variables and its own least-privilege database role.
- `n8n` — the key of its stored credentials comes from `vault.yml` through `.env`. n8n's settings file is a link to memory (`/run/n8n`), so the volume and its backups do not hold the key. To restore the volume on another host, that host needs the same `vault_n8n_encryption_key`. A host installed before this change keeps the key in the volume until it is moved: `cd ansible && tools/n8n_key_to_vault.sh <host>`, then playbooks 01, 04.1 and 04.2.
- `n8n` — `N8N_PROXY_HOPS=1`: n8n trusts exactly one proxy hop (Nginx, which sends `X-Forwarded-For` and `X-Forwarded-Proto`), so client IPs come from `X-Forwarded-For` and the login rate limiter counts each client separately, not all of them as the Nginx container. Without it every request through Nginx logged `ValidationError ... ERR_ERL_UNEXPECTED_X_FORWARDED_FOR`. Do not raise it unless another proxy sits in front of Nginx: trusting more hops lets clients spoof their IP.
- `vault` — `IPC_LOCK` so secrets are not swapped to disk; TLS terminated by Nginx.

## Data

| Volume | Holds |
|---|---|
| `postgres_data` | the `cyber_intelligence` database |
| `n8n_data` | workflows, credentials, execution history |
| `./config/vault/data` | Vault storage (bind mount) |

No container mounts the Docker socket since Portainer was removed (v2.7.0).

Removing a volume deletes its data. Vault data cannot be recovered without the unseal keys.
