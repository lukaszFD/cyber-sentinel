# Docker Services

The whole stack is defined in [`docker/docker-compose-cyber-sentinel.yml`](https://github.com/lukaszFD/cyber-sentinel/blob/main/docker/docker-compose-cyber-sentinel.yml). Playbook 04.1 renders it as a Jinja2 template, 04.2 starts it. Secrets come from `.env` (playbook 01); image versions from `ansible/group_vars/all/images.yml`, pinned by digest. The base of the self-built Postgres image is pinned there too (`cs_base_images.postgres_db`: pgvector version, PostgreSQL 16 and the Debian release in the tag, plus the digest) and passed to `Dockerfile.postgres` as a build arg. A floating base tag is not safe: BuildKit resolves it on every build, and a new Debian release under it changes glibc, which changes how text sorts in indexes. When Postgres reports a collation version mismatch, playbook 04.3 rebuilds the indexes (`REINDEX DATABASE CONCURRENTLY`) and records the new version.

## Services

All containers except n8n share one bridge network, `internal_network` (`10.10.10.0/24`), with static IPs. n8n has a network of its own without internet, see [below](#the-way-out-of-n8n). Except Unbound and Pi-hole, they use Pi-hole as DNS.

| IP | Service | Image | Role |
|---|---|---|---|
| `.2` | `unbound` | registry | Recursive resolver — the end of the DNS chain |
| `.3` | `egress` | built (mitmproxy) | The only way from n8n to the internet: allow-list and log |
| `.4` | `pihole` | registry | DNS for the LAN, ad-block, denylist written by n8n; query log `pihole.log` |
| `.6` | `dns_log_processor` | built (Python) | `pihole.log` (read-only mount) → `dns_queries` |
| `10.10.11.7` | `n8n` | registry | AI decision workflow |
| `.8` | `ai-config-ui` | built (Flask) | AI pipeline configuration |
| `.9` | `postgres_db` | built (pgvector + pg_cron) | The only database |
| `.12` | `vault` | registry | Secrets for n8n |
| `.100` | `nginx-proxy` | registry | TLS reverse proxy — started by playbook 05, not by compose |

In a [split environment](platforms.md) every host runs only the services of its roles. On the `app` host `pihole-gateway` (`.4`) and `vault-gateway` (`.12`) then stand in for Pi-hole and Vault, and the host has an Unbound of its own.

DNS path: `client → pihole → unbound → internet`. Free addresses: `.5`, `.7`, `.10`, `.11`, `.13`, `.14`, `.16`.

## The way out of n8n

n8n holds the API keys, works with text from strangers and runs code from its workflows. A mistake or a hijacked node there must not be able to send data anywhere. So n8n sits in `n8n_network` (`10.10.11.0/24`), which Docker marks *internal*: no route to the internet and no DNS for outside names. Pi-hole, Vault, PostgreSQL and Nginx are in both networks.

Everything else goes through `egress`:

- **Allow-list.** The table `egress_rules` names each host with its methods and the beginning of the path. You see and change it in the AI Config UI on the page *API and internet → Internet access*; `egress` reads it every 5 seconds. Anything else gets HTTP 403 `egress denied` and is never sent. `rdap.org` redirects to the registry of a domain, so the target of such a redirect is allowed for two minutes.
- **Log.** Each request is a row in `egress_log`: time, method, host, path, status, size. No query string, header or body.
- **HTTPS is opened.** Path and method are visible only inside TLS, so `egress` has a certificate authority of its own. Its key never leaves the volume `egress_ca`; n8n gets only the certificate (`NODE_EXTRA_CA_CERTS`).
- **Keys are added here.** n8n does not have the keys of VirusTotal, abuse.ch, urlscan.io, Gemini and GitHub. It sends the text `injected-by-egress`, and `egress` puts the key in its place, each only for its own provider. The keys come from `vault.yml` through `.env`, like those of the AI Config UI. A stolen copy of n8n's data holds no such key; a hijacked workflow can still *use* a provider while it runs.
- **Mail is passed on closed.** The e-mail node knows no proxy. In n8n the name of the mail server points to `egress`, which relays the encrypted connection to that one server.

What the list can and cannot do:

- The hosts the workflows of this repository need come from `db_ai_pipeline.sql`. In the UI you can switch them off, not change or delete them. A unit test compares them with the addresses in the workflows, so a new source in a workflow needs a line there (playbook 04.3).
- Own entries are public names. A name that points into the home network is refused even when it is in the list.
- n8n's database role can read the list, not change it: the list is what limits n8n. Every change is in the *Change log* with the name of the user.
- Which key goes to which host is fixed in `config/egress/rules.py`.
- Without the database the last list stays in use. A freshly started `egress` allows nothing before it has read the list.

Tests on dev: `ansible/tools/test_egress_proxy.sh dev` and `ansible/tools/test_egress_rules.sh dev`.

!!! note "What it does not stop"
    Data can still leave inside an allowed request, for example in a prompt to Gemini or an e-mail. The log and the comparison on the page *API usage* make such requests visible.

## Exposure

Only DNS is published on the host network. Everything with a web UI is reached through Nginx over HTTPS.

| Published | Service | Why |
|---|---|---|
| `0.0.0.0:53` tcp/udp | `pihole` | DNS for the LAN |
| `127.0.0.1:5678` | `egress`, which passes it to `n8n` | Loopback only — Docker-published ports bypass UFW |
| `127.0.0.1:8200` | `vault` | Loopback only — used by playbook 06.1 |

All other services have no published ports.

## Logs

`docker logs <container>` keeps at most 30 MB per container (three files of 10 MB); then the oldest lines go. The busiest containers write about 0.3 MB a day in a small home network, so that is several weeks. Recreating a container starts an empty log. Every container has the limit: the compose file sets it with `logging: *logging`, playbook 05 for `nginx-proxy`.

## Hardening

Every container runs with `no-new-privileges`, without any capability except the ones below, and with a limit for memory and processes. Docker's own set of 14 capabilities is not used.

| Container | Capabilities | File system | Memory | Processes |
|---|---|---|---|---|
| `unbound` | `SETGID`, `SETUID` | read-only | 256 MB | 32 |
| `pihole` | `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `KILL`, `SETFCAP`, `SETGID`, `SETUID` | writable | 320 MB | 200 |
| `dns_log_processor` | none, own user | read-only | 128 MB | 32 |
| `n8n-server` | none, own user | writable | 1400 MB | 256 |
| `egress` | none, own user | read-only | 256 MB | 64 |
| `postgres_db` | `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID` | read-only | 768 MB | 200 |
| `ai-config-ui` | none, own user | read-only | 128 MB | 64 |
| `pihole-gateway`, `vault-gateway` | `CHOWN`, `SETGID`, `SETUID` | read-only | 64 MB | 32 |
| `nginx-proxy` | `CHOWN`, `DAC_OVERRIDE`, `SETGID`, `SETUID` | read-only | 128 MB | 32 |

- The images that start as root need the capabilities to set owners and to change to their own user.
- `pihole` stays writable because its start script changes files in the image; `n8n-server` because the playbooks copy workflows in with `docker cp`.
- Unbound's caches are 32 MB and 64 MB, so that it stays below its limit when they are full.
- A container that reaches its memory limit is stopped by the kernel and started again by Docker: `docker inspect -f '{{.State.OOMKilled}}' <container>`.

Test on dev: `ansible/tools/test_container_rights.sh dev`. More about single services:

- `ai-config-ui` — read-only filesystem, all capabilities dropped, `no-new-privileges`, 128 MB / 0.25 CPU limit; receives only its own `AI_UI_*` variables and its own least-privilege database role.
- `n8n` — the key of its stored credentials comes from `vault.yml` through `.env`. n8n's settings file is a link to memory (`/run/n8n`), so the volume and its backups do not hold the key. To restore the volume on another host, that host needs the same `vault_n8n_encryption_key`. A host installed before this change keeps the key in the volume until it is moved: `cd ansible && tools/n8n_key_to_vault.sh <host>`, then playbooks 01, 04.1 and 04.2.
- `n8n` — `N8N_PROXY_HOPS=1`: n8n trusts exactly one proxy hop (Nginx, which sends `X-Forwarded-For` and `X-Forwarded-Proto`), so client IPs come from `X-Forwarded-For` and the login rate limiter counts each client separately, not all of them as the Nginx container. Without it every request through Nginx logged `ValidationError ... ERR_ERL_UNEXPECTED_X_FORWARDED_FOR`. Do not raise it unless another proxy sits in front of Nginx: trusting more hops lets clients spoof their IP.
- `egress` — read-only filesystem, all capabilities dropped, own user, 256 MB; its database role `egress_writer` can add rows to `egress_log` and read `egress_rules`, nothing else.
- `vault` — `IPC_LOCK` so secrets are not swapped to disk; TLS terminated by Nginx.

## Data

| Volume | Holds |
|---|---|
| `postgres_data` | the `cyber_intelligence` database |
| `n8n_data` | workflows, credentials, execution history |
| `egress_ca`, `egress_public` | certificate authority of `egress`; its certificate for n8n. Made again when missing (then restart n8n) |
| `./config/vault/data` | Vault storage (bind mount) |

No container mounts the Docker socket.

Removing a volume deletes its data. Vault data cannot be recovered without the unseal keys.
