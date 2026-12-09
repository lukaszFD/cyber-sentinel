# Docker Compose

The whole stack is defined in [`docker/docker-compose-cyber-sentinel.yml`](https://github.com/lukaszFD/cyber-sentinel/blob/main/docker/docker-compose-cyber-sentinel.yml). Playbook 04.1 renders it as a Jinja2 template, 04.2 starts it. Secrets come from `.env` (playbook 01); image versions from `ansible/group_vars/all/images.yml`, pinned by digest. The base of the self-built Postgres image is pinned there too (`cs_base_images.postgres_db`: pgvector version, PostgreSQL 16 and the Debian release in the tag, plus the digest) and passed to `Dockerfile.postgres` as a build arg. A floating base tag is not safe: BuildKit resolves it on every build, and a new Debian release under it changes glibc, which changes how text sorts in indexes. When Postgres reports a collation version mismatch, playbook 04.3 rebuilds the indexes (`REINDEX DATABASE CONCURRENTLY`) and records the new version.

## Services

All containers share one bridge network, `internal_network` (`10.10.10.0/24`), with static IPs. Except Unbound and Pi-hole, they use Pi-hole as DNS.

| IP | Service | Image | Role |
|---|---|---|---|
| `.2` | `unbound` | registry | Recursive resolver — the end of the DNS chain |
| `.4` | `pihole` | registry | DNS for the LAN, ad-block, denylist written by n8n; query log `pihole.log` |
| `.5` | `sandbox_log_processor` | built (Python) | Sandbox `urls.jsonl` + sandbox Pi-hole log (read-only) → `cyber_sentinel_sandbox`; own DB role, only its own `SANDBOX_DB_*` vars |
| `.6` | `dns_log_processor` | built (Python) | `pihole.log` (read-only mount) → `dns_queries` |
| `.7` | `n8n` | registry | AI decision workflow |
| `.8` | `ai-config-ui` | built (Flask) | AI pipeline configuration |
| `.9` | `postgres_db` | built (pgvector + pg_cron) | The only database |
| `.10` | `portainer` | registry | Docker management |
| `.12` | `vault` | registry | Secrets for n8n |
| `.13` | `prometheus` | registry | Metrics |
| `.14` | `node_exporter` | registry | Host metrics |
| `.16` | `sandbox-pihole` | registry | DNS of the browser sandbox (also in `sandbox_network`), to reach Unbound |
| `.100` | `nginx-proxy` | registry | TLS reverse proxy — started by playbook 05, not by compose |

DNS path: `client → pihole → unbound → internet`. `.3` is free (it was `passive_dns`, removed in favour of Pi-hole's own log); `.5` (formerly `firefox`) is now `sandbox_log_processor`; `.11` is free (it was `grafana`, removed in v2.5.1).

### Browser sandbox networks

See [Browser Sandbox](sandbox/index.md).

| Network | Subnet | Members |
|---|---|---|
| `sandbox_network` (`internal: true`, no route out) | `10.10.20.0/24` | `.2` `sandbox-mitmproxy`, `.3` `sandbox-pihole`, `.10` `sandbox-browser`, `.100` `nginx-proxy` |
| `sandbox_egress` | `10.10.21.0/24` | `.2` `sandbox-mitmproxy` only — the sandbox's single way out |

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
- `n8n` — `N8N_PROXY_HOPS=1`: n8n trusts exactly one proxy hop (Nginx, which sends `X-Forwarded-For` and `X-Forwarded-Proto`), so client IPs come from `X-Forwarded-For` and the login rate limiter counts each client separately, not all of them as the Nginx container. Without it every request through Nginx logged `ValidationError ... ERR_ERL_UNEXPECTED_X_FORWARDED_FOR`. Do not raise it unless another proxy sits in front of Nginx: trusting more hops lets clients spoof their IP.
- `vault` — `IPC_LOCK` so secrets are not swapped to disk; TLS terminated by Nginx.
- `sandbox-browser` — stateless (profile in tmpfs), only on the internal sandbox network, forced through mitmproxy; recreated nightly by `sandbox-reset`.
- `sandbox-mitmproxy` — refuses private/loopback/link-local destinations, so the sandbox cannot reach the LAN or the stack.
- `sandbox_log_processor` — read-only filesystem, all capabilities dropped, `no-new-privileges`, 128 MB limit, only its own `SANDBOX_DB_*` variables. Docker `HEALTHCHECK`: healthy while the main loop runs and Postgres answers (heartbeat file on a small tmpfs, touched every 15 s; unhealthy after 60 s without one).
- `node_exporter` — host `/proc`, `/sys` and `/` mounted read-only.
- `portainer` — has the Docker socket, i.e. full control of the host's Docker. Keep it behind Nginx.

## Data

| Volume | Holds |
|---|---|
| `postgres_data` | the `cyber_intelligence` database |
| `n8n_data` | workflows, credentials, execution history |
| `prometheus_data` | metrics history |
| `./config/vault/data` | Vault storage (bind mount) |
| `./portainer_data` | Portainer settings (bind mount) |
| `./config/sandbox/mitmproxy` | mitmproxy CA of the browser sandbox (bind mount) |
| `./config/sandbox/logs` | Sandbox URL log `urls.jsonl` (bind mount) |
| `./config/sandbox/pihole` | Sandbox Pi-hole config and query log (bind mount) |

Removing a volume deletes its data. Vault data cannot be recovered without the unseal keys.
