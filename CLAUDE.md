# CLAUDE.md

Guidance for Claude (Claude Code and the Claude.ai "Cyber Sentinel" project) when working in this repository.

## What this is

Cyber Sentinel is a self-hosted, AI-driven network security stack: DNS filtering and logging (Pi-hole + recursive Unbound; Pi-hole's query log feeds `dns_queries`), threat-intel enrichment and AI verdicts in n8n (Gemini, VirusTotal, abuse.ch ThreatFox/URLhaus, urlscan.io, Shodan), PostgreSQL 16 + pgvector, HashiCorp Vault for secrets, Nginx TLS proxy. Production runs on a Raspberry Pi 5.

There is no application build. The repo is infrastructure-as-code (Ansible + Docker Compose), plus a few Python services and SQL.

## Layout

- `ansible/` — numbered playbooks, run in order by `00_main.yml`; each one can be re-run on its own.
  - `hosts.ini` — inventory: `rpi5_app`/`rpi5_dns` (prod, `.prod`), `zima_app`/`zima_dns` (**dev**, ZimaBoard 2, `.zima`), `dev_vm`/`uat_vm` (old one-host VMs on Proxmox, switched off, not used), `local_vm` (port 2222). `domain_suffix` is a host var (default `prod` in `group_vars/all/all_servers.yml`). Addresses (`ansible_host`) live only in `host_vars/<host>/local.yml` (gitignored; template `local.yml.example`): the repo is public, so never commit an address of the home network — docs use `<rpi5-ip>` or `192.0.2.x`.
  - `group_vars/all/images.yml` — pinned container images (`cs_images.*`).
  - `host_vars/<host>/vault.yml` — the host's only ansible-vault file (gitignored, never commit or print): all secrets plus that host's HashiCorp Vault root token, unseal keys and n8n token + accessor (dev and prod have separate Vaults). A new key goes into every host's file. Templates with every key: `host_vars/<host>/vault.yml.example` (Proxmox keys only for `dev_vm`).
  - `templates/` — Jinja2 templates (`env.j2`, Nginx config, Tranco allowlist sync).
- `infrastructure/` — Incus on the host and the VMs of the split layout: own Ansible (`infrastructure/ansible`), OpenTofu (`infrastructure/terraform/incus`), `INCUS_HOST=<host> infrastructure/deploy.sh` (no default host), test `infrastructure/tests/test_infrastructure.yml`. Site values in git-ignored `local.yml`; never commit OpenTofu state, MAC addresses or `vault.yml`. `ts_vm` is the remote access to the home network: do not replace it or change its Tailscale flags without the user.
- `docker/docker-compose-cyber-sentinel.yml` — the whole stack; templated by Ansible (`{{ cs_images.* }}`), not run directly.
- `config/` — per-service config copied to the host:
  - `ai_config_ui/` — Flask app for editing AI pipeline config (`app.py`, `live_lookup.py`).
  - `dns/` — `log_processor.py` that ships Pi-hole's query log (`pihole.log`) to Postgres.
  - `hcv/` — `cs_pki_renew.py`, daily renewal of the TLS certificates from Vault.
  - `n8n/workflows/` — exported n8n workflows (JSON).
  - `postgres/` — schema SQL (`db_deployment.sql`, partitioning/retention, `db_ai_pipeline.sql`, `db_blocklists.sql`, `db_sandbox.sql`, AI config editor).
  - `pihole/`, `unbound/`.
- `.db/` — SSH tunnel to Postgres, split by OS: `.db/mac/` and `.db/linux/` (`pg_tunnel.sh dev|prod`, `db_dev.sh`, `db_prod.sh`; Mac also has `pgadmin-servers.json`), plus shared ad-hoc SQL. See `.db/README.md`.
- `docs/` + `overrides/` + `mkdocs.yml` — docs site built with Zensical (reads `mkdocs.yml`; version in `requirements-docs.txt`), published to https://lukaszfd.github.io/cyber-sentinel/. Every release has its own page in `docs/releases/`.
- `tests/` — pytest for `dns_log_processor` (`pytest` from the repo root; `tests/requirements.txt` hash-pinned). Runs in CI and inside the real images on dev.
- `.github/workflows/` — CI (`ci.yml`: SQL migration test, clean DB + re-run, and Python unit tests, on every PR), CodeQL, Trivy, OpenSSF Scorecard (`.trivyignore` holds accepted findings).

## Deploying

Run from `ansible/` on the control machine (needs `ansible`, `hvac`, `docker` Python libs):

```bash
ansible-playbook -i hosts.ini 00_main.yml --limit vm-zima
```

- `00_main.yml` starts with `00_0_preflight.yml`: a pinned image with a fixed CRITICAL vulnerability or a failed unit test stops the deploy. Accepted findings, with a reason: `ansible/.trivyignore-images.yaml`. Needs `trivy` on the control machine.
- Always pass `--limit` (`vm-zima`, `rpi5-prod`) — every playbook targets `all_servers`, so a run without it hits prod too (and overwrites the old VM `dev_vm` from its backup, playbook 00.1).
- Environments: **dev** (`vm-zima`: the split layout in VMs on the ZimaBoard 2, `amd64`) gets every change first, then **prod** (`rpi5-prod`: the same split layout on the Raspberry Pi 5, `arm64`). There is no UAT. Dev cannot show a problem that exists only on `arm64` or only in the one-host layout: name what it did not cover. The ZimaBoard is not always on; the VMs themselves come from `INCUS_HOST=zima_host infrastructure/deploy.sh`.
- Dev is never restored automatically: take a `pg_dump` before a test that changes or deletes existing data. Its n8n workflows stay unpublished (dev and prod would both send e-mails and share the API quotas); publish one only for a test.
- Claude may deploy and test on `vm-zima` on its own; ask before wiping its data. Never run playbooks against `rpi5-prod`; give the user the commands.
- SSH: dev and prod accept only the user's YubiKey (PIN + touch). The user loads it with `yk`; check with `ssh-add -l` before a run on dev, never retry failing logins (fail2ban blocks the Mac). Prod steps: hand the command to the user.
- Database: full access on dev (no wiping without asking); read-only `SELECT` on prod.
- Secrets flow: `host_vars/<host>/vault.yml` (ansible-vault) → HashiCorp Vault (playbook `06_1`) → read by n8n at runtime.
- HashiCorp Vault has no auto-unsealer: after a host reboot it is sealed until unsealed with three keys (06.1 or `vault operator unseal`). n8n cannot read secrets meanwhile.
- 04.6 re-imports the n8n workflows **inactive**; they must be published again afterwards (n8n UI or `n8n publish:workflow --id=…` + restart).

## Testing — reliable tests before any merge

> **⚠️ NOTHING IS "READY", "DONE" OR "WORKING" UNTIL ITS TESTS HAVE PASSED ON DEV (`vm-zima`) — ALWAYS.** Local-only, CI-only or "the code looks right" is NOT ready. If dev cannot be tested (the ZimaBoard is off, no YubiKey), the change is NOT READY: say so and why.

Every change gets a reliable test, defined **before** the change is deployed:

1. **Define it first:** a reproducible check with a concrete pass/fail criterion (query result, HTTP code, certificate issuer, log line, metric value) — not "deployed and looked fine". Script it when it has more than a few steps (e.g. `ansible/tools/test_tls_pki.sh`).
2. **Baseline:** run it on the old version (dev, before deploying the change). It must show the bug or the missing feature — a test that already passes on the old version proves nothing.
3. **After:** deploy and run the same test on dev. Fix and repeat until it passes; also re-run the deploy to prove it is idempotent.
4. **Clean trees only:** deploy from a committed tree on the change's branch, with no foreign uncommitted changes (other work goes to its own branch first).
5. **Record:** baseline and final results (summary lines, not "OK") go into the PR's `## Tested` section; the release notes' `### Tested` reuses them.
6. Test data must not reach the user's inbox or real blocklists (switch e-mail/auto-block off on dev for the test and restore it; remove the test data).

Nothing is merged to `main` untested on dev. A step that could not be tested is named in the PR as open, with the reason.

**Report every deploy or test with a results table:** one row for dev (plus prod, GitHub CI, local when they apply) — tested yes/no, what ran (test, playbooks, commit), baseline result, after result. An environment that was not tested still gets its row with the reason.


## Conventions

- Add or bump container images only in `group_vars/all/images.yml`; keep them pinned.
- Stack must work on both `amd64` and `arm64`.
- Schema changes go into the matching `config/postgres/*.sql` file and must stay idempotent (re-runnable deploys).
- n8n workflows are edited in the n8n UI and exported to `config/n8n/workflows/`; keep credentials out of the JSON.
- When behaviour changes, update the related page in `docs/` (and `docs/releases/vX.Y.Z.md` for a release).
- Never commit secrets, `.env`, `ansible/.vault_pass` or decrypted vault files.

## Issues and pull requests

- Work is tracked in GitHub Issues: an **epic** (`type:epic`) per roadmap section, **tasks** as its sub-issues, each closed by one PR. Labels `type:*`, `area:*`, `prio:*`. Milestones are versions (`v2.6.0`); the backlog has none. `docs/future-roadmap.md` is rendered live in the browser from issues (`docs/assets/js/roadmap.js`, public GitHub API): never write plans into it by hand. An epic's first paragraph is its summary on the page; its `- [ ]` lines are ideas with no issue yet (remove the line once the issue exists as a sub-issue); long designs go after the checklist or in `<details>`.
- New work starts from an issue (create one if missing, with labels, milestone and parent epic). Issue forms: `.github/ISSUE_TEMPLATE/` (feature, bug, epic; blank issues off, security → private reporting); PR template `.github/pull_request_template.md` (Definition of Done + results table). Branch `YYYYMMDD_<english_name>` (e.g. `20261126_roadmap_issue_links`, date of the day it starts); PR title `<type>(<area>): <summary>` (it becomes the commit on `main`); PR body `Closes #N` and the template checklist.
- `main` requires a PR, **linear history** (squash or rebase merge; merge commits are refused) and **all review threads resolved** — code scanning comments from Trivy/CodeQL count too.
- A release tag goes on the **merge commit after the PR is merged** — never before (see `release-docs`).
- What Claude does on GitHub (`gh`):
  - **Freely:** read and edit issues (labels, milestones, sub-issues, comments), the Project board, CI runs and security alerts; open pull requests from the user's branches.
  - **Only when the user allows it, each time:** `git commit`, `git push`, a tag, a GitHub Release.
  - **Never:** merge or approve a PR (the user accepts every PR), push to `main`, change repo settings or rulesets.
- Claude works on the branch the user points to (or creates `YYYYMMDD_<english_name>` when asked), never on `main`. `.claude/settings.json` enforces the commit/push/tag prompts and blocks `gh pr merge`.

### Where Claude works

- Claude works in the main checkout on the user's branch, never in `.claude/worktrees/*` — the user follows every changed file in the IDE. A session started with a worktree says so at once and asks the user to start a new session in the main folder with the worktree option off.
- Deploys and tests run in a visible terminal tab (not filtered in the background), so the user can follow them live.

## Skills (`.claude/skills/`)

- `grill-me` — interview the user about a plan until every decision is made; use before any non-trivial change.
- `add-cti-provider` — new threat-intel source end to end (Vault, SQL, n8n, prompt, UI, docs).
- `db-schema-change` — idempotent Postgres changes and dev testing.
- `add-stack-service` — new container behind Nginx TLS with a pinned multi-arch image.
- `adr` — a decision record in `docs/adr/` when an architectural decision is made or replaced.
- `feature-design` — a short design in the issue, questioned with `grill-me`, before the code of a larger feature.
- `prompt-change` — a new prompt, scoring rule or model: golden set, comparison with the old version, replay.
- `verify-deployment` — read-only check of dev or prod with evidence; after every deploy, before any "works".
- `retro` — lessons of a closed task; the user accepts each rule before it is written.
- `release-docs` — release notes with upgrade path, version bumps, milestone, tag on the merge commit and GitHub Release.

## Claude.ai project notes

<!-- Paste the custom instructions / key notes from the Claude.ai "Cyber Sentinel" project here
     so Claude Code sessions follow the same rules. -->
