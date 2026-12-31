# Releases

All versions are on [GitHub Releases](https://github.com/lukaszFD/cyber-sentinel/releases).

| Version | Type | Date | Focus |
|---|---|---|---|
| [v3.0.0](#v300) | In preparation | not released yet | Separate virtual machines on Incus for DNS, the application, Vault and remote access; one code base for `amd64` and `arm64`; the machine and its VMs are built from this repository |
| [v2.7.0](#v270) | Stable | 22 December 2026 | AI Config UI redesign (grouped menu, Overview, Pipeline settings as the path of a domain, Verdicts page, live setting checks), link checks on the Sandbox page, long-term facts in `cyber_sentinel_dw`, audit attribution and locked prompt versions, one `ai_model` setting; Prometheus, Portainer and the browser sandbox removed |
| [v2.6.2](#v262) | Stable | 10 December 2026 | `ai_enabled` switch (rule-only verdicts without Gemini), image bumps (n8n 2.50.9, Trivy image alerts 1027 → 704), Python 3.13 in the self-built images, n8n Vault token renewed instead of re-minted and never printed, CI scanners and tests |
| [v2.6.1](#v261) | Stable | 9 December 2026 | Idempotent deploy (Postgres no longer restarts on every run), pinned Postgres base image with a collation check, one e-mail per verdict from Deep Recon, Deep Recon domain age, `N8N_PROXY_HOPS`, animated architecture diagram |
| [v2.6.0](#v260) | Stable | 8 December 2026 | Nginx TLS from each environment's HashiCorp Vault PKI with daily renewal, UAT environment, Blocklists review buttons fixed |
| [v2.5.1](#v251) | Stable | 26 November 2026 | Healthcheck for `sandbox_log_processor`, malicious list header names the sandbox, Grafana removed, prod housekeeping after v2.5.0 |
| [v2.5.0](#v250) | Stable | 20 November 2026 | Browser sandbox: isolated ungoogled-chromium behind mitmproxy and its own Pi-hole, data in `cyber_sentinel_sandbox`, abuse.ch / urlscan.io checks, Sandbox page; Firefox removed |
| [v2.4.0](#v240) | Stable | 18 November 2026 | Pi-hole query log as the DNS source: real client IPs, cached and blocked answers, `passive_dns` removed, 3-month retention |
| [v2.3.0](#v230) | Stable | 16 November 2026 | API call log and usage page, VirusTotal budget from the provider's counter, Failure Guard |
| [v2.2.0](#v220) | Stable | 16 November 2026 | Own Pi-hole blocklists: AI classification, review, daily pull request to sentinel-blocklists |
| [v2.1.0](#v210) | Stable | 26 October 2026 | VirusTotal budget, urlscan.io and Shodan context, Deep Recon |
| [v2.0.0](#v200) | Stable | 7 October 2026 | PostgreSQL as the only database, AI agent pipeline, AI Config UI |
| [v1.0.3](#v103) | Release | 5 September 2026 | Local inference on Hailo-10H (removed in v2.0.0) |
| [v1.0.2-rc1](#v102-rc1) | Release candidate | 5 May 2026 | 1–5 threat scale, partitioning, unified Vault playbook |
| [v1.0.1](#v101) | Release | — | Ansible deployment |
| [v1.0.0](#v100) | Release | — | First version |

---

## v3.0.0

!!! note "In preparation"
    Runs in production on a Raspberry Pi 5. It is released after the tests on dev and UAT ([#181](https://github.com/lukaszFD/cyber-sentinel/issues/181)); progress: [milestone v3.0.0](https://github.com/lukaszFD/cyber-sentinel/milestone/7).

Cyber Sentinel can now run in separate virtual machines, on x86 and on ARM, and this repository builds those machines too. It is a major version because production moves from one host into VMs and every host needs a file v2.7.0 did not have. The one-host layout stays and is still the default. There is no in-place upgrade from one host to VMs: the VMs are new and the database is moved with a dump.

### Infrastructure ([#177](https://github.com/lukaszFD/cyber-sentinel/issues/177))

- **New folder `infrastructure/`**: Ansible sets up the Incus host, OpenTofu creates the VMs, Ansible sets up Tailscale and HashiCorp Vault in theirs. It came from the repository `sentinel-airlock`.
- **Two deployment steps** ([Deployment](deployment.md#run)): `INCUS_HOST=<host> infrastructure/deploy.sh` for the machine, then `ansible/00_main.yml --limit <group>` for the application. The first one has no default host, so no run reaches production by accident.
- **Four VMs**: DNS (Pi-hole, Unbound), the application (n8n, PostgreSQL, AI Config UI, Nginx), Vault on a network that exists only inside the host, and remote access through Tailscale. Vault opens itself after a restart.
- Acceptance test `infrastructure/tests/test_infrastructure.yml`, read-only.

### One code base for amd64 and arm64 ([#178](https://github.com/lukaszFD/cyber-sentinel/issues/178))

- `cs_roles` (`dns`, `app`, `vault`; default all three) selects what a host runs. On an application host two small gateways, `pihole-gateway` and `vault-gateway`, keep the usual addresses, so workflows and credentials are the same in both layouts.
- Pi-hole's Local DNS records moved from playbook 06.4 to the new **06.5**, which also works on a separate DNS host.
- 03 frees port 53 on hosts with `systemd-resolved` and installs `cron`, which cloud images lack.
- New page [Platforms and Layouts](platforms.md) with an animated diagram of the VMs and the way in from outside.

### Fixes

- **Unbound recovers after a break of the internet connection** ([#179](https://github.com/lukaszFD/cyber-sentinel/issues/179)): it kept answering `SERVFAIL` for up to 15 minutes after a router restart, now it asks the name servers again within about a minute.

### Security

- **Host addresses left the repository** ([#180](https://github.com/lukaszFD/cyber-sentinel/issues/180)): `ansible_host` is in `ansible/host_vars/<host>/local.yml`, which git ignores.
- 06.1 initialises Vault over its API and no longer writes the answer with the keys to Ansible's log.
- **Known and open:** HIGH/CRITICAL findings in the images ([#174](https://github.com/lukaszFD/cyber-sentinel/issues/174)), a time source for the Vault VM ([#182](https://github.com/lukaszFD/cyber-sentinel/issues/182)), DNSSEC validation in Unbound ([#183](https://github.com/lukaszFD/cyber-sentinel/issues/183)).

### Upgrading from v2.7.0

**Every host, before anything else:** copy `ansible/host_vars/<host>/local.yml.example` to `local.yml` and enter the host's address.

=== "Stay on one host"

    No new key in `vault.yml`. 04.6 imports the workflows **inactive**: note the published ones first and publish them again afterwards.

    ```bash
    docker exec n8n-server n8n list:workflow --active=true      # on the host
    ansible-playbook 00_main.yml --limit <group>                # from ansible/
    ```

=== "Move into VMs"

    Do it on a spare machine or with a complete backup: the host is set up again and DNS is down meanwhile.

    1. Unpublish the workflows on the old host. Then save, away from the host, a dump of the database (`pg_dump -Fc cyber_intelligence`), Pi-hole's settings (Teleporter), the Vault keys and `.env`. Check that the dump opens with `pg_restore --list`.
    2. Fill in `infrastructure/ansible/host_vars/` and run step 1 of the [deployment](deployment.md#step-1-the-machine-and-its-vms).
    3. Set up the two hosts and their extra keys as in [Deploying the split layout](platforms.md#deploying-the-split-layout) and run step 2. Save the Vault keys it prints.
    4. On the application host: stop `n8n-server` and `ai-config-ui`, create `cyber_intelligence` again, restore the dump with `--no-owner --no-privileges`, restart `postgres_db`, then run 04.3 and 04.5 and start both containers.
    5. Import the Teleporter file, publish the workflows, point the router's DNS and Tailscale at the new DNS host.

### Tested

- **Production** (Raspberry Pi 5, `arm64`, 30–31 December 2026): new VM layout with the restored database; acceptance test of the VMs 9/9; `tofu plan` from this repository reports *No changes*; all web UIs answer, at home and through Tailscale.
- **Unbound** ([#179](https://github.com/lukaszFD/cyber-sentinel/issues/179)): baseline 25 of 27 names still failed 20 s after a break, with the new settings all 27 resolved.
- **Open:** dev and UAT ([#181](https://github.com/lukaszFD/cyber-sentinel/issues/181)), a second full run of both steps (idempotency) on production, the upgrade on one host.

---

## v2.7.0

Upgrades v2.6.2 in place. No pipeline data is lost; the history of Prometheus, the Portainer settings and the raw logs of the browser sandbox are deleted with their services (#168). 04.6 re-imports the workflows **inactive**: publish them again (see *Upgrading*). Every change below was tested on dev and UAT before it reached prod: [#144](https://github.com/lukaszFD/cyber-sentinel/issues/144), [#74](https://github.com/lukaszFD/cyber-sentinel/issues/74), [#75](https://github.com/lukaszFD/cyber-sentinel/issues/75), [#77](https://github.com/lukaszFD/cyber-sentinel/issues/77), [#76](https://github.com/lukaszFD/cyber-sentinel/issues/76), [#160](https://github.com/lukaszFD/cyber-sentinel/issues/160), [#161](https://github.com/lukaszFD/cyber-sentinel/issues/161), [#162](https://github.com/lukaszFD/cyber-sentinel/issues/162), [#165](https://github.com/lukaszFD/cyber-sentinel/issues/165), [#168](https://github.com/lukaszFD/cyber-sentinel/issues/168), [#171](https://github.com/lukaszFD/cyber-sentinel/issues/171).

### Stack — services removed ([#168](https://github.com/lukaszFD/cyber-sentinel/issues/168))

- **Prometheus, node_exporter, Portainer and the browser sandbox** (`sandbox-browser`, `sandbox-mitmproxy`, `sandbox-pihole`, `sandbox_log_processor`) left the stack. The sandbox moves to machines of its own and a link scan in the AI Config UI; host metrics are decided later — until then nothing reports disk usage, temperature or SSD SMART.
- The deploy cleans up existing hosts: 04.2 removes the containers, the `prometheus_data` volume, the copied configs, the Portainer database, the sandbox browser files and logs, the `sandbox-reset` and SMART metrics cron jobs and scripts, and the images (about 6 GB); 05 removes the Nginx server blocks and certificates of `portainer`, `sandbox`, `sandbox-dns` and the two sandbox networks; 06.4 drops them from certificate renewal and from prod's Pi-hole Local DNS; 06.1 deletes the Portainer password from HashiCorp Vault.
- Playbooks 04.7 and 07 are gone. Kept: the `cyber_sentinel_sandbox` schema with its history, *Sandbox Scan* and the Sandbox page. `cs_tls.prom` is still written by `cs-pki-renew`.
- `db_sandbox.sql` 1.1: the ingest role `sandbox_ingest` is `NOLOGIN` without a password. Vault keys no longer used: `vault_portainer_password`, `vault_sandbox_db_password`, `vault_sandbox_pihole_admin_password` (they can stay in `vault.yml`).

### Images and dependencies

- `psycopg` 3.3.9 → **3.3.10** in the AI Config UI (Dependabot [#165](https://github.com/lukaszFD/cyber-sentinel/issues/165)); in the image that ran every UI test on dev and UAT.
- GitHub Actions: `github/codeql-action` 4.39.6 → **4.39.7** (Dependabot [#170](https://github.com/lukaszFD/cyber-sentinel/issues/170)) — fixes GHSA-r4rr-x8p7-qv2x (tokens given to `codeql-action/init` could leak through later steps, debug artifacts or the Actions cache). CI only.

### Security

- **Known and deferred:** the images that still run have HIGH/CRITICAL Trivy findings with fixes available, all there before this release — Vault 97 + 6, n8n 67 + 2, Postgres 51 + 1, Pi-hole 22, nginx 5, AI Config UI 5 (code scanning, 2026-12-22). They need tested image bumps: [#174](https://github.com/lukaszFD/cyber-sentinel/issues/174) (Vault also [#134](https://github.com/lukaszFD/cyber-sentinel/issues/134)).
- The Trivy alerts of the removed images (`sandbox_browser`, `mitmproxy`, `portainer`, `prometheus`, `node_exporter`, 568) are no longer refreshed; dismiss them in the Security tab.
- Link checks never send a link's parameters, fragment, login or token-like path to outside services, and nothing in the stack opens the link ([#171](https://github.com/lukaszFD/cyber-sentinel/issues/171)).

### n8n

- **Adhoc Link Scan** ([#171](https://github.com/lukaszFD/cyber-sentinel/issues/171)), new workflow `AdhocLinkScan001`, every minute: one link from the Sandbox page — VirusTotal report by URL id (never a submission) and domain, URLhaus, ThreatFox, urlscan.io search; a private urlscan.io scan only when asked for. No e-mail, no blocking; calls logged with caller `adhoc`.
- **One Gemini model setting** (#144). The model name was a constant `AI_MODEL` in three Code nodes, kept in sync by hand with the *Google Gemini Chat Model* nodes; a change in one place wrote the wrong model into the audit. Now the main workflow, Deep Recon and Blocklist Candidates all read `ai_settings.ai_model`: the chat model node calls `models/` + that name and the audit (`verdict_audit`, `deep_recon`, `blocklist_classifications`) records the same name. Default `gemini-3.1-flash-lite`.
- **Audit attribution** (#75). *Load AI configuration* returns `prompt_sha256`, the hash of the active template text; *Parse AI Agent output* passes it on together with `proposed_score`, the model's own score before the clamp to `ai_max_deviation`; *Insert AI audit* stores both.

### AI Config UI

- **Check a link on the Sandbox page** ([#171](https://github.com/lukaszFD/cyber-sentinel/issues/171)): paste a link, see what will be sent — it is cut down to `scheme://host/path` (no parameters, fragment, login or token-like path part) — and send it for checking by outside services. Nothing in the stack opens the link, only the reduced form is stored and sent. Results: hit / suspicious / no known hits per source with report links, a *Block* button for a hit. Settings `adhoc_scan_enabled`, `adhoc_scan_daily_limit` (10), `adhoc_vt_hit_min` (3) in step 10.
- **Grouped side menu** ([#160](https://github.com/lukaszFD/cyber-sentinel/issues/160)): the 13 pages are in a side menu in four groups — *Monitor* (Overview, Verdicts, Deep recon, API usage, Change log), *Configure* (Pipeline settings, Prompts, Threat scale), *Lists* (Allow-list, Trusted infra, Blocklists), *Tools* (Simulator, Sandbox) — instead of one long top bar. The current page is marked (sub-pages too, e.g. a prompt version or a verdict). *Pipeline settings* (the former *Settings*; also *Prompt* is now *Prompts*) carries an orange badge with the number of setting conflicts (#77) on every page. All pages share one layout with a max content width; on a phone the menu sits above the content. URLs are unchanged.
- **Overview** ([#161](https://github.com/lukaszFD/cyber-sentinel/issues/161)): the start page answers "is the pipeline working, and is anything waiting for me?" with four live tiles — the main workflow (stale when the newest verdict is older than 24 h), VirusTotal requests used of the daily limit, verdicts in the last 7 days with failed AI runs, and the last nightly long-term facts load (a failed load is shown). *Needs your attention* lists a setting conflict (link to *Pipeline settings*), a failed nightly load and blocklist candidates waiting for review, only when there are some. *Latest verdicts* shows the newest five with a link to *Verdicts*.
- **Pipeline settings as the path of a domain** ([#162](https://github.com/lukaszFD/cyber-sentinel/issues/162)): the 10 steps are cards in the order a domain goes through them (step number, key value, one sentence, status *on* / *off* / *conflict*); a card opens the editor of that one step, which lists the steps it is linked to. A VirusTotal scale shows the LOW and MEDIUM levels, the AI gate and the Pi-hole block threshold and moves while you type. A conflict banner offers two quick fixes — *Block from &lt;gate&gt; instead* or *Let the AI look from &lt;threshold&gt;* — that go through the same server checks as a save and also work without JavaScript. `POST /settings/check` also returns the cards and the scale.
- **Settings, step 4 — AI model (Google Gemini)**: a text field for `ai_model`, checked against `gemini-…` model ids; a wrong value is refused with a message and the database refuses it as well. Saved values apply from the next workflow run. The Overview shows the model next to the other pipeline settings.
- **Verdicts page** ([#76](https://github.com/lukaszFD/cyber-sentinel/issues/76)): *Verdicts* in the menu lists the newest verdicts (50, or 500) with filters — date range, AI status, final score, "AI changed the score", model, prompt version, domain — and a CSV export of the same filter. Each verdict has a page with the rule and final score, what the model proposed, the AI answer (English summary, Polish analysis, primary evidence, deviation reason, cited past verdicts as links), the rule trace and the evidence per source (collapsed), the AI error and the Deep Recon result. Stats per prompt version (runs, failed, raised, lowered, average score, history cited, limited by `ai_max_deviation`, VirusTotal count not cited in the evidence), verdicts per day, the score distribution and the top AI errors cover the filter and the long-term facts. Read-only: the UI role reads `v_verdicts_ui` and has no privilege on the verdict tables.
- **Settings — dependencies** ([#77](https://github.com/lukaszFD/cyber-sentinel/issues/77)): a live summary at the top shows the path a domain takes with the current values (VirusTotal gate → AI → e-mail threshold → Pi-hole blocking → Deep Recon). Settings that belong to a switch are hidden while it is Off; rarely changed values are under *Advanced* in each step. The page asks the server on every edit (`POST /settings/check`, the same rules as the save), and the first *Save* shows the list of changes. Hard errors stop the save: the Pi-hole block threshold may no longer be lower than the AI gate (it used to block domains that never got an AI verdict or an e-mail), plus the existing VirusTotal budget and level rules. Odd but working combinations — gate at or below the LOW level, Deep Recon + sandbox urlscan.io scans above the shared daily limit, a switch with no effect — are warnings: a new warning needs *I understand the warnings* before saving.
- **Prompts (main, Deep Recon, blocklist)**: a version that produced verdicts shows *used · N*. Its text is read-only and it has no Delete button; saving a new text or deleting it is refused with "Copy it to a new version". The note stays editable. The same rule holds after a verdict reset, because the long-term facts remember the version.

### SQL

- `db_ai_pipeline.sql` 2.7.0: `ai_settings.text_value` (a row holds `value` or `text_value`, never both) and the text key `ai_model` (#144); `setting_text()`; `verdict_audit.proposed_score` (1–5) and `prompt_sha256` (64 hex), indexes on the prompt versions used by verdicts and Deep Recon (#75).
- **New `db_dw.sql`** — schema `cyber_sentinel_dw` (#74): `fact_verdict` (one row per verdict, kept after resets; includes `proposed_score`, `prompt_sha256` and the latest finished Deep Recon), `fact_dns_daily` (counts only, no domain names, no client IPs), `fact_api_daily`, `dim_prompt` (every prompt text by hash), `etl_log`. Days are Europe/Warsaw calendar days. pg_cron job `dw_load_recent` reloads the last 8 days at 02:30 UTC; 04.3 backfills 95 days once. Read-only for the AI Config UI role and the n8n role. No partitions and no retention: this data must be in the PostgreSQL backup (#63).
- `db_sandbox.sql` 1.1 → 1.2: the ingest role `sandbox_ingest` is `NOLOGIN` (#168); `adhoc_scans` (reduced links only, enforced by a CHECK), `adhoc_scan_request()` for the UI (daily limit), `claim_adhoc_scans()` / `record_adhoc_scan()` for n8n (SECURITY DEFINER), three `adhoc_*` settings (#171).
- `db_blocklists.sql` 1.3: index on `blocklist_classifications.prompt_version`.
- `db_ai_config_editor.sql` 1.7 → 1.9: `UPDATE (value, text_value)` on `ai_settings`; read-only `cyber_sentinel_dw`; `prompt_use_count()` and the used-version lock in the three prompt guard triggers (#144, #74, #75); SELECT on `v_verdicts_ui` (#76); SELECT on `adhoc_scans`, EXECUTE on `adhoc_scan_request()` (#171).

### Tests

New acceptance tests in `ansible/tools/`: `test_ui_grouped_nav.sh` (menu groups, active item and conflict badge on every page; settings restored), `test_ui_overview.sh` (tiles equal the database, attention list, latest verdicts; one synthetic `etl_log` row and two settings, restored), `test_ui_pipeline_settings.sh` (step cards, editors, scale, quick fixes with and without JavaScript; settings restored), `test_verdicts_page.sh` (synthetic verdicts, removed afterwards), `test_settings_dependencies.sh` (Flask test client against the real database, values restored), `test_ai_model_single_source.sh` (static + `--e2e` with real Gemini verdicts), `test_dw_long_term_facts.sh` (+ `--cron`, a real pg_cron run), `test_audit_attribution.sh` (+ `--e2e`; the UI check uses Flask's test client against the real database). `test_retired_services.sh` (R1–R6: the seven services and their files, networks, cron jobs, images and Nginx entries are gone, the stack and the sandbox data stay) and `test_adhoc_link_scan.sh` (L1–L7, real runs against the outside services). Unit tests `tests/ui/test_link_reduce.py` (33 cases) run in CI. The CI SQL migration test runs `db_dw.sql` too; the browser sandbox unit tests left with the service.

### Upgrading from v2.6.2

**Deadline: before 2027-01-01** — on that day pg_cron drops the September 2026 partitions of `dns_queries` and `api_call_log`; deploy before it, or September is missing from the long-term facts. No new key in `vault.yml`; `vault_portainer_password`, `vault_sandbox_db_password` and `vault_sandbox_pihole_admin_password` are no longer used and can stay.

**1. Before the upgrade** (on the RPi, `ssh hunter@<rpi5-ip>`):

```bash
docker exec postgres_db psql -U postgres -d cyber_intelligence -Atc "SHOW timezone"   # must be Etc/UTC (the DW day boundary assumes UTC)
docker exec n8n-server n8n list:workflow --active=true                                # workflows to publish again after 04.6
docker exec hashicorp_vault vault status | grep Sealed                                 # false; otherwise run 06.1 first
```

**2. Deploy** (from `ansible/` on the Mac, YubiKey), in this order:

```bash
ansible-playbook -i hosts.ini 01_setup_secrets.yml --limit rpi5-prod              # .env without the sandbox ingest login
ansible-playbook -i hosts.ini 04_1_prepare_stack.yml --limit rpi5-prod            # compose file without the seven services, new UI sources
ansible-playbook -i hosts.ini 04_2_deploy_containers.yml --limit rpi5-prod        # removes the retired containers, volume, files, cron jobs, images; rebuilds the UI
ansible-playbook -i hosts.ini 04_3_db_postgres.yml --limit rpi5-prod              # ai_model, audit columns, cyber_sentinel_dw + 95-day backfill, adhoc_scans
ansible-playbook -i hosts.ini 04_5_ai_config_editor.yml --limit rpi5-prod         # grants, prompt lock, the new UI
ansible-playbook -i hosts.ini 04_6_post_config.yml --limit rpi5-prod              # imports the workflows INACTIVE (Adhoc Link Scan is new)
ansible-playbook -i hosts.ini 05_deploy_proxy.yml --limit rpi5-prod               # Nginx without portainer / sandbox, sandbox networks removed
ansible-playbook -i hosts.ini 06_1_initialize_provision_vault.yml --limit rpi5-prod  # Portainer password out of Vault
ansible-playbook -i hosts.ini 06_3_n8n_api_key.yml --limit rpi5-prod              # re-activates Failure Guard
ansible-playbook -i hosts.ini 06_4_vault_pki_tls.yml --limit rpi5-prod            # renewal list and Local DNS without the retired names
```

Do not publish workflows on the RPi while 04.6 is running. Playbooks 04.7 and 07 no longer exist.

**3. After the deploy**

1. On the RPi, publish again every workflow from step 1 except Failure Guard, plus `AdhocLinkScan001`, then restart n8n:

    ```bash
    for id in <ids from step 1> AdhocLinkScan001; do docker exec -u node n8n-server n8n publish:workflow --id=$id; done; docker restart n8n-server
    ```
2. Check (read-only):

    ```sql
    SELECT text_value FROM cyber_sentinel_ai.ai_settings WHERE key = 'ai_model';                  -- gemini-3.1-flash-lite
    SELECT status, count(*) FROM cyber_sentinel_dw.etl_log WHERE job = 'load_day' GROUP BY 1;     -- ok 95, no error
    SELECT jobname, schedule FROM cron.job WHERE jobname = 'dw_load_recent';                      -- 30 2 * * *
    SELECT key, value FROM cyber_sentinel_ai.ai_settings WHERE key LIKE 'adhoc%';                 -- enabled 1, limit 10, vt_hit_min 3
    SELECT rolcanlogin FROM pg_roles WHERE rolname = 'sandbox_ingest';                            -- f
    ```
    `docker ps` shows unbound, pihole, dns_log_processor, n8n-server, postgres_db, ai-config-ui, hashicorp_vault and nginx-proxy only.
3. The next day: `etl_log` has new `ok` rows from 02:30 UTC; the first new verdict has `proposed_score` and `prompt_sha256` in `verdict_audit`.

### Tested

Baseline on the old version and the same test after the change, on dev and UAT, plus a second deploy (idempotency). Prod was upgraded in four steps by the user.

**Dev and UAT**

- **#144** (`test_ai_model_single_source.sh`): baseline 12 failed on dev and UAT (no setting, model hard-coded in 3 nodes and 3 constants). After: M0–M6 pass on both; e2e E1 (a non-existent probe model reaches Gemini, which answers "not found"; the verdict records the probe) and E2 (`gemini-flash-lite-latest` → `ai_status = ok`, model recorded) pass on both. The AI model field was saved in the UI on dev by the user; the UI form on UAT was not clicked.
- **#74** (`test_dw_long_term_facts.sh`): baseline W1 failed on dev and UAT (no schema). After: W0–W12 pass on both (95 days backfilled, yesterday's DNS and API facts equal the live counts, a reset verdict keeps its fact row, `load_day` twice gives the same rows, UI role still cannot read `dns_queries`); W13 (a real pg_cron run) passes on both. CI migration test (clean DB + re-run) passes. Not seen yet: the first nightly run at 02:30 UTC.
- **#75** (`test_audit_attribution.sh`): baseline A0 failed on dev and UAT. After: A0–A7 pass on both (the deployed *Insert AI audit* query stores both columns; the lock refuses edits and deletes for main, recon, blocklist and DW-only use, the note stays editable; the UI refuses with "Copy it to a new version"); e2e E1 passes on both (a real verdict with `proposed_score` and the active template's hash).
- **#77 + #163** (`test_settings_dependencies.sh`): baseline 5 of S1–S6 failed on dev and UAT (no check endpoint, a block threshold below the gate was saved, no confirmation, no diff). After: S1–S7 pass on both, also after a second 04.5; S7 — an existing gate/Pi-hole conflict no longer blocks unrelated saves.
- **#76** (`test_verdicts_page.sh`): baseline V1–V6 failed on dev and UAT. After two 04.3 + 04.5 runs: V1–V7 pass on both (filters, per-prompt stats, CSV, the UI role cannot write `verdict_audit`); no synthetic verdict left. CI-equivalent migration test 7/7 twice.
- **#160, #161, #162** (`test_ui_grouped_nav.sh`, `test_ui_overview.sh`, `test_ui_pipeline_settings.sh`; `test_settings_dependencies.sh` again): baseline on UAT N1–N5, O1–O5 and P1–P5 failed. After (commit `70ae109`, 04.5): N1–N5, O1–O5, P1–P5 and S1–S7 pass on dev and UAT; a second 04.5 on both leaves the container unchanged (`changed=3`, only the editor SQL steps that always run) and the same tests pass again. In the browser on dev (by the user): a card opens its step editor, the VirusTotal scale and the card statuses follow the values while editing.
- **#165** (psycopg 3.3.10): the AI Config UI image with 3.3.10 ran every UI test above and #171 on dev and UAT (`psycopg` 3.3.10 confirmed in both containers).
- **#168** (`test_retired_services.sh`): baseline R1–R4 and R6 failed on dev and UAT (7 containers, 2 networks, the Prometheus volume, 6 images, cron jobs and directories, 9 Nginx files, the ingest role could log in). After: R1–R6 pass on dev (upgrade path, a seeded sandbox row kept; clean deploy from the Proxmox restore `ok=208 failed=0`; second run) and on UAT (upgrade, second run: the new clean-up steps unchanged); TLS 12/12, image pins and the UI tests pass on both. UAT disk 22 → 12 GB used.
- **#171** (`test_adhoc_link_scan.sh`, real n8n runs against VirusTotal, abuse.ch and urlscan.io): baseline L1–L3 and L5–L7 failed on dev and UAT (no form, no queue); L4 (nothing in the stack resolves the scanned host) passed before and after. After (`f302815`, 04.3, 04.5, 04.6, 06.3, workflow published): L1–L7 pass on dev and UAT — a link with `user:pw@`, a JWT path segment, `?token=` and `#fragment` is stored and sent as `https://host/reset/` only, no secret in the database, the API log or n8n's run data, VirusTotal asked by URL id only, one urlscan.io scan that urlscan.io reports as private, a URLhaus-listed URL is a hit and nothing is added to the blocklists, the daily limit refuses, provider HTML is escaped. A second 04.3/04.5 leaves the UI container unchanged. Menu, Overview, Pipeline settings and settings-dependency tests pass on both. Found and fixed on the way: n8n had no UPDATE on `adhoc_scans`, so claim/record became SECURITY DEFINER instead of a wider grant.
- **#170**: CI only; the PR's CodeQL, Trivy, Scorecard and zizmor jobs ran with 4.39.7.

**Prod (RPi 5, deployed by the user)**

- **Prod** (RPi 5, 2026-12-14, deployed by the user): #144 and #74 from `main` (`3ff04cd`). Before: `SHOW timezone` = `Etc/UTC`; Blocklist Candidates (0 errors in 7 days) and Blocklist Publish (daily) running on n8n 2.50.9. 04.3 `ok=12 changed=9` (backfill run), 04.5 `ok=12 changed=5`, 04.6 `ok=19 changed=8`, 06.3 `ok=14 changed=3`, all `failed=0`; 6 workflows published again, 8 active as before. After: `ai_model` = `gemini-3.1-flash-lite`; `etl_log` 95 `ok` days (2026-09-10 … 2026-12-13), no error — September is kept before its partitions are dropped on 2027-01-01; `dw_load_recent` scheduled `30 2 * * *`; daily DNS facts 112k–172k queries, 15–20 clients. #75 deployed the same day with the same four playbooks (`bb34257`).
- **2026-12-14, #77 + #163 + #76** from `main` (`c5f61d9`): 04.3 and 04.5; the Verdicts page and the settings dependencies confirmed in the browser.
- **2026-12-22, #160–#162 + #165 + #168** from `main` (`761a7ab`): 01, 04.1, 04.2, 04.3, 04.5, 05, 06.1, 06.4, all `failed=0` (04.2 removed the 7 containers, the Prometheus volume, files, the sandbox cron job and the images; 05 removed 9 Nginx files and both sandbox networks; 06.4 removed 9 Local DNS records). After: 8 stack containers (a separate, non-repo `codex-news-ui` untouched); sandbox data unchanged (1879 observables, 1891 checks, 4331 URL events); `sandbox_ingest` cannot log in; 8 workflows active as before; disk 23 → 18 GB; the new UI checked in the browser.
- **2026-12-22, #171** from `main` (`1620e61`): 04.3 `ok=12 changed=8`, 04.5 `ok=12 changed=5`, 04.6 `ok=15 changed=7`, 06.3 `ok=14 changed=3`, all `failed=0`; the 8 workflows published again plus *Adhoc Link Scan* — 9 active; `adhoc_scans` and the three `adhoc_*` settings present. Open: a first link check on prod in the browser.

---

## v2.6.2

Fixes, hardening and one switch. Upgrades v2.6.1 in place and no data is lost. The deploy pulls newer pinned images, so most containers are recreated once and HashiCorp Vault comes back **sealed** (06.1 unseals it). n8n moves from 2.41.6 to 2.50.9 and migrates its own database on start: back up `n8n_data` first.

### n8n — AI switch

- **`ai_enabled`** ([#117](https://github.com/lukaszFD/cyber-sentinel/issues/117)): a new `ai_settings` row (category `pipeline`, default `1`). With `0`, observables that pass the VirusTotal gate get a rule-based verdict only: the AI Agent is not called and nothing is sent to Gemini. The verdict is stored with `ai_status = skipped` and the summary "AI switched off (ai_enabled = 0)"; alerts still go out when the final score reaches `email_min_score`. It is the first step of the kill criterion in the AI Inventory.
- The AI Config UI has the switch in stage 4.

### Images and dependencies

- **Pinned registry images** ([#131](https://github.com/lukaszFD/cyber-sentinel/issues/131)), newest release of the current major line, multi-arch digests (amd64 + arm64) in `ansible/group_vars/all/images.yml`: n8n 2.41.6 → **2.50.9** (the 2.41 line is no longer patched), Vault 1.21.3 → 1.21.4, Pi-hole 2026.09.0 → 2026.11.0 (also the sandbox Pi-hole), nginx 1.31.6 → 1.31.11, Unbound 1.26.1 → 1.26.3, Prometheus v3.15.0 → v3.16.0, node-exporter v1.12.1 → v1.13.1, Portainer 2.45.1 → 2.45.5, ungoogled-chromium ls201 → ls202. mitmproxy 12.3.1 is already the newest.
- **Self-built images** (Dependabot #124–#129): `python:3.13-slim` for `ai-config-ui`, `dns_log_processor`, `sandbox_log_processor` and the (disabled) unsealer; `gunicorn` 27.0.1 and `psycopg` 3.3.9 in the AI Config UI. `cs_base_images` in `images.yml` follows to `python:3.13-slim`.

### Vault and n8n token

- **06.1 renews the token n8n actually uses** ([#133](https://github.com/lukaszFD/cyber-sentinel/issues/133)). Prod had no `vault_n8n_token_accessor` in its vault.yml, so every run of 06.1 minted a new `n8n-readonly` token and printed it in full, while n8n kept the old one: prod had collected 7 unused valid tokens. 06.1 now reads the token from n8n's "HashiCorp Vault account" credential and renews it (n8n's accessor wins over host_vars; the run says which accessor to put into vault.yml), never mints on a re-run unless asked (`06_1 … 06_2 … -e n8n_vault_token_mint=true`), prints accessors only, and lists unused `n8n-readonly` tokens.
- **`ansible/tools/n8n_vault_tokens.yml`**: report of n8n's token and every `n8n-readonly` token; `-e n8n_vault_revoke_orphans=true` revokes all except n8n's.
- **06.2 checks the token before it replaces n8n's** ([#137](https://github.com/lukaszFD/cyber-sentinel/issues/137)). A standalone 06.2 used to import `vault_n8n_vault_token` from vault.yml without checking it; a stale value broke every Vault read in n8n. Now a stale value is reported and not imported while n8n's own token is valid; with neither valid it stops with the mint command. `vault_n8n_vault_token` is optional.

### CI and tests

- **GitHub scanners** ([#61](https://github.com/lukaszFD/cyber-sentinel/issues/61)): all actions pinned by SHA, least-privilege workflow permissions, Dependabot for every dependency directory, Trivy scan of every image that runs (`trivy-image/<name>`, arm64, HIGH/CRITICAL with a fix), dependency review on PRs, zizmor for the workflows.
- **SQL migration test** ([#57](https://github.com/lukaszFD/cyber-sentinel/issues/57)): CI runs every schema script on a clean Postgres of the real image, then a second time (idempotency).
- **pytest** for `dns_log_processor` and `sandbox_log_processor` ([#58](https://github.com/lukaszFD/cyber-sentinel/issues/58), [#59](https://github.com/lukaszFD/cyber-sentinel/issues/59)): 63 tests, run in CI.
- **Issue forms, PR template with a Definition of Done**, SECURITY.md version ([#56](https://github.com/lukaszFD/cyber-sentinel/issues/56)).
- New acceptance tests in `ansible/tools/`: `test_ai_enabled_switch.sh`, `test_image_pins.sh`, `test_dependency_bumps.sh`, `test_n8n_vault_token.sh`, `test_n8n_vault_cred.sh`.

### Docs

- **AI Inventory** page ([#78](https://github.com/lukaszFD/cyber-sentinel/issues/78)): models, prompts, what the AI may do, data sent to Gemini, kill criterion; `ai_enabled = 0` is the switch.
- `docs/deployment.md`: n8n's Vault token on re-runs, `vault_n8n_vault_token` optional.
- CLAUDE.md and skills: a change is ready only after its tests pass on dev **and** UAT; results table per environment.

### SQL

- `db_ai_pipeline.sql` 2.6.2: `ai_settings` row `ai_enabled` (`ON CONFLICT DO NOTHING`); the `email_min_score` description covers rule-only verdicts.

### Security

Open code scanning alerts at release time: 718. Almost all are Trivy findings in the images (690 high, 13 critical); they appeared on 2026-12-09 with the first image scan (#61). The image bumps in this release closed about 320 (from 1027; critical 45 → 13). The rest are in images where a newer release of the same line does not help yet: ungoogled-chromium (Debian packages, isolated sandbox network), Vault (fixed only in 2.x — [#134](https://github.com/lukaszFD/cyber-sentinel/issues/134)), the pinned Postgres base, mitmproxy, and the Debian packages of `python:3.13-slim` in the three self-built images. Also open: 13 OpenSSF Scorecard checks and CodeQL `py/url-redirection` in the AI Config UI (#53). No Dependabot or secret scanning alerts. Seven unused n8n Vault tokens on prod were revoked (#133).

### Upgrading from v2.6.1

Vault must be unsealed before you start.

**1. Before the upgrade** (on the RPi, `ssh hunter@<rpi5-ip>`):

```bash
docker exec postgres_db sh -c '. /etc/os-release; echo "$VERSION_CODENAME"; ldd --version | head -1'   # bookworm, glibc 2.36
docker exec n8n-server n8n list:workflow --active=true                                                # workflows to publish again after 04.6
docker stop n8n-server && sudo tar czf ~/n8n_data_$(date +%F).tgz -C ~ n8n_data && docker start n8n-server   # n8n 2.50 migrates its DB
```

**2. Deploy** (from `ansible/` on the Mac, YubiKey):

```bash
ansible-playbook -i hosts.ini 04_1_prepare_stack.yml --limit rpi5-prod                # build contexts, Python 3.13 Dockerfiles
ansible-playbook -i hosts.ini 04_2_deploy_containers.yml --limit rpi5-prod            # new images; Vault restarts SEALED
ansible-playbook -i hosts.ini 06_1_initialize_provision_vault.yml --limit rpi5-prod   # unseal; renews n8n's token, prints its accessor
ansible-playbook -i hosts.ini 04_3_db_postgres.yml --limit rpi5-prod                  # ai_settings: ai_enabled
ansible-playbook -i hosts.ini 04_5_ai_config_editor.yml --limit rpi5-prod             # AI Config UI with the switch
ansible-playbook -i hosts.ini 05_deploy_proxy.yml --limit rpi5-prod                   # nginx 1.31.11
ansible-playbook -i hosts.ini 04_6_post_config.yml --limit rpi5-prod                  # imports all workflows INACTIVE
ansible-playbook -i hosts.ini 06_3_n8n_api_key.yml --limit rpi5-prod                  # re-activates Failure Guard
```

Do not publish workflows on the RPi while 04.6 is running: a `docker restart n8n-server` during its import kills it (`rc=137`).

**3. After the deploy**

1. Publish again every workflow from step 1 except Failure Guard (on the RPi, after 06.3 has finished):

    ```bash
    for id in ILhKRbyvF5NaIRYL DpRecon2SentnlX1 BlkCandidates01X BlkPublish0001XY ApiUsageMonitor1 SandboxScan0001X; do
      docker exec n8n-server n8n publish:workflow --id=$id     # only the ones that were active in step 1
    done
    docker restart n8n-server
    ```

2. Revoke unused n8n Vault tokens (06.1 lists them) and store the accessor 06.1 printed:

    ```bash
    ansible-playbook -i hosts.ini tools/n8n_vault_tokens.yml --limit rpi5-prod -e n8n_vault_revoke_orphans=true
    ansible-vault edit host_vars/rpi5/vault.yml      # vault_n8n_token_accessor: "<accessor from 06.1>"
    ansible-playbook -i hosts.ini tools/n8n_vault_tokens.yml --limit rpi5-prod | grep 'n8n uses'   # "(matches host_vars)"
    ```

3. Check: `docker exec n8n-server n8n list:workflow --active=true` shows the same list as step 1; `ai_enabled` = 1 in the AI Config UI (stage 4).

### Tested

Each change has an acceptance test in `ansible/tools/` or CI, run on `main` before the change (baseline) and on the change, on dev and UAT (details in PRs #115, #118–#121, #123, #130, #132, #136, #138):

- **#123 `ai_enabled`** (`test_ai_enabled_switch.sh`, evaluates the deployed workflow against the host's settings, no e-mail sent). Baseline on dev and UAT: 4 of 9 failed (setting missing, AI still called, no alert for a rule score of 4). After: 9/9 on both.
- **#132 images** (`test_image_pins.sh`). Baseline on dev and UAT: `P1 FAIL`, 11 containers on the old images; F1–F6 pass. After: 7/7 on both, again after a second deploy (04.2 `changed=0`); all containers healthy without restarts, DNS, 8 Nginx vhosts, Vault unsealed, Prometheus 2/2, Failure Guard active. Deep Recon (`test_deep_recon_rdap.sh`) 3/3 on n8n 2.50.9 on dev and UAT. Trivy on the PR: all 15 image scans pass; open image alerts on `main` 1027 → 704.
- **Dependabot #124–#129** (`test_dependency_bumps.sh`). Baseline on dev and UAT: V1–V4 failed (Python 3.12.16, gunicorn 23.0.0, psycopg 3.2.10). After: 8/8 on both, also after a second deploy (`changed=0`); unsealer image builds with Python 3.13.18.
- **#136 / #133 06.1** (`test_n8n_vault_token.sh`, prod's case: no accessor in host_vars). Baseline on dev and UAT: token value printed, tokens 1 → 2, no renewal. After: 4/4 twice on both (0 token lines, 1 → 1, same n8n token renewed). Revoked n8n token: 06.1 alone stops; 06.1 + 06.2 with `n8n_vault_token_mint=true` loads a new token, exactly one `n8n-readonly` token left.
- **#138 / #137 06.2** (`test_n8n_vault_cred.sh`). Baseline on dev and UAT: a revoked vault.yml token replaced n8n's working token, no warning. After: 6/6 twice on both (n8n keeps its token, stale value reported, a valid new token still imported). Not tested: both tokens invalid → 06.2 stops (same pattern as the tested stop in 06.1).
- **CI and tests** (#115, #118, #119, #120): SQL migration test passes on the real image on dev and UAT and in CI, and fails on a deliberately non-idempotent script; scanner gaps S1–S8 pass; issue forms and PR template T1–T5 pass; pytest 63 passed inside the deployed images on dev and UAT.
- **Prod** (RPi 5, 2026-12-10, upgraded by the user along *Upgrading from v2.6.1*). Before: `bookworm`, glibc 2.36, 8 published workflows, `n8n_data` backed up. Deploy: 04.1, 04.2, 06.1, 04.3, 04.5, 05 all `failed=0` (Vault unsealed by 06.1; `[04.3.0.1]` `ok`, no reindex). The first 04.6 failed (`rc=137`) because workflows were published on the RPi during its import; 04.6 + 06.3 run again: `ok=19 changed=7` / `ok=14 changed=3`, `failed=0`. 8/8 workflows published again. 06.1 before #136 minted one more token and printed it; that token was revoked by accessor right away. After #136: 06.1 `ok=31 failed=0`, n8n's token renewed, 7 unused tokens listed and revoked (`count=1`), accessor stored in vault.yml (`matches host_vars`); a second 06.1 run `changed=0`, no new token. The new n8n 2.50.9 workflow runs on prod were not checked yet at release time.

---

## v2.6.1

Fixes only. Upgrades v2.6.0 in place and no data is lost. The first deploy recreates `ai-config-ui` (new switch) and `n8n-server` (`N8N_PROXY_HOPS`). It also recreates any self-built container whose image was built with a provenance attestation, up to `postgres_db`, `dns_log_processor` and `sandbox_log_processor`. That happened on dev and UAT (containerd image store); prod's images had none, so Postgres kept running there. After that, a deploy that changes nothing restarts nothing. Do not deploy 04.2 from an older checkout: it builds Postgres on the unpinned base that moved to Debian trixie (see *Postgres base image*).

### Deploy (Ansible)

- **Idempotent 04.1 / 04.2** ([#106](https://github.com/lukaszFD/cyber-sentinel/issues/106)): BuildKit's default provenance attestation carries the build time, so every build produced a new image ID, and `up` recreated the four self-built containers on every run, Postgres included. 04.2 now builds with `BUILDX_NO_DEFAULT_ATTESTATIONS=1` (04.5 as well, for `ai-config-ui`). Build `[04.2.1.0d]` and start `[04.2.1.1]` are separate tasks, and `changed` is reported only when an image ID or a container really changed. `config/vault/data` is created only by `[04.1.4.2]` (100:1000, 0700); before, two tasks fought over its owner and mode on every run. A deploy with no changes now reports `changed=0` for 04.1 and 04.2.
- **Postgres base image pinned** ([#107](https://github.com/lukaszFD/cyber-sentinel/issues/107)): `Dockerfile.postgres` was built `FROM pgvector/pgvector:pg16`, a floating tag that BuildKit resolves on every build. In December 2026 that tag moved to Debian 13 trixie (glibc 2.41) and pgvector 1.0.0, while the databases were created on bookworm (glibc 2.36) with the `vector` extension 0.8.7. The result was `collation version mismatch` warnings, text indexes possibly out of order, and a library ahead of the installed extension. The base is now `cs_base_images.postgres_db` in `images.yml`: `pgvector/pgvector:0.8.7-pg16-bookworm@sha256:484e8380…` (amd64 and arm64), passed as the build arg `PGVECTOR_IMAGE`.
- **Collation check in 04.3** (`[04.3.0.1]`): when Postgres reports a collation version mismatch, 04.3 runs `REINDEX DATABASE CONCURRENTLY` on that database and then, only if that succeeded, `ALTER DATABASE … REFRESH COLLATION VERSION`. Tables stay writable during the reindex. When the versions match, the step does nothing.
- **`N8N_PROXY_HOPS=1`** for `n8n-server` ([#93](https://github.com/lukaszFD/cyber-sentinel/issues/93)): n8n now trusts the one Nginx hop. express-rate-limit no longer logs `ERR_ERL_UNEXPECTED_X_FORWARDED_FOR` on every request and no longer keys all clients on the Nginx IP.

### n8n — Deep Recon

- **One e-mail per verdict** ([#66](https://github.com/lukaszFD/cyber-sentinel/issues/66)): recon almost always lowered a 3/5 by one point, so most verdicts produced a second e-mail. A **lower** proposed score is now e-mailed only with the new setting `recon_email_on_downgrade = 1` (default `0`). A **higher** score is e-mailed as before (`recon_email_enabled`). Every result stays on the Deep recon page. The root cause, VirusTotal looked up by IP only, is planned for v2.7.0 ([#88](https://github.com/lukaszFD/cyber-sentinel/issues/88), [#89](https://github.com/lukaszFD/cyber-sentinel/issues/89), [#90](https://github.com/lukaszFD/cyber-sentinel/issues/90)).
- **Domain age** ([#91](https://github.com/lukaszFD/cyber-sentinel/issues/91)): the RDAP lookup sends a `User-Agent` (rdap.org answered 403 without one) and reads the `application/rdap+json` body that n8n delivers as text. `deep_recon.message` says why when there is no domain age (`RDAP no_data: …`, `RDAP error: …`).

### AI Config UI

- Stage 7 has a new switch, *Also e-mail when the second look lowers the score* (`recon_email_on_downgrade`). The Deep recon page shows `raised only` or `raised and lowered`.

### Docs

- The Architecture page has an animated, interactive data-flow diagram ([#101](https://github.com/lukaszFD/cyber-sentinel/issues/101)). It fetches the SVG with `cache: "no-cache"`, so a browser with an old cached copy no longer falls back to the static image ([#103](https://github.com/lukaszFD/cyber-sentinel/issues/103)).

### SQL

- `db_ai_pipeline.sql` 2.6.1: an `ai_settings` row `recon_email_on_downgrade` (`ON CONFLICT DO NOTHING`).

### Security

Open code scanning alerts at release time: 31 (4 high, 25 medium, 2 low), the same as in v2.6.0. They are OpenSSF Scorecard posture checks, plus Trivy DS-0026 on the disabled unsealer and CodeQL `py/url-redirection` in the AI Config UI (#53, open since v2.0). The four `high` ones are still deferred to v2.7.0 ([#61](https://github.com/lukaszFD/cyber-sentinel/issues/61)). There are no Dependabot or secret scanning alerts. Pinning the Postgres base closes a supply-chain gap: until now, a rebuild could silently pull a new upstream image.

### Upgrading from v2.6.0

Vault must be unsealed.

**1. Read-only check before the upgrade** (on the RPi, `ssh hunter@<rpi5-ip>`). Note the output:

```bash
docker exec postgres_db sh -c '. /etc/os-release; echo "$VERSION_CODENAME"; ldd --version | head -1'
docker exec postgres_db psql -U postgres -d cyber_intelligence -XAt \
  -c "SELECT datname, datcollversion, pg_database_collation_actual_version(oid) FROM pg_database WHERE datcollversion IS NOT NULL" \
  -c "SELECT 'vector ' || extversion FROM pg_extension WHERE extname = 'vector'"
docker exec n8n-server n8n list:workflow --active=true   # workflows to publish again after 04.6
```

- If it shows `bookworm`, glibc 2.36 and `vector 0.8.7`, prod is in the expected state.
- If it shows `trixie` / glibc 2.41, an earlier deploy already rebuilt Postgres on the moved base. Do the optional REINDEX in step 3.
- If `vector` is anything other than 0.8.x, stop and check before the upgrade.

**2. Deploy** (from `ansible/` on the Mac, YubiKey):

```bash
ansible-playbook -i hosts.ini 04_1_prepare_stack.yml --limit rpi5-prod      # compose: N8N_PROXY_HOPS, PGVECTOR_IMAGE; build contexts
ansible-playbook -i hosts.ini 04_2_deploy_containers.yml --limit rpi5-prod  # Postgres on the pinned base; 5 containers recreated once
ansible-playbook -i hosts.ini 04_3_db_postgres.yml --limit rpi5-prod        # recon_email_on_downgrade; [04.3.0.1] collation check
ansible-playbook -i hosts.ini 04_5_ai_config_editor.yml --limit rpi5-prod   # UI role and grants after 04.3, ai-config-ui with the new switch
ansible-playbook -i hosts.ini 04_6_post_config.yml --limit rpi5-prod        # imports Deep Recon (and all workflows) INACTIVE
ansible-playbook -i hosts.ini 06_3_n8n_api_key.yml --limit rpi5-prod        # re-activates Failure Guard
```

**3. After the deploy**

1. Publish again every workflow from step 1's `list:workflow --active=true` except Failure Guard (06.3 activates it). Workflows that are not in the repo are not touched by 04.6. On the RPi:

    ```bash
    for id in ILhKRbyvF5NaIRYL DpRecon2SentnlX1 BlkCandidates01X BlkPublish0001XY ApiUsageMonitor1 SandboxScan0001X; do
      docker exec n8n-server n8n publish:workflow --id=$id     # only the ones that were active in step 1
    done
    docker restart n8n-server
    ```

2. Only if step 1 showed trixie: `docker exec postgres_db psql -U postgres -d cyber_intelligence -c "REINDEX DATABASE CONCURRENTLY cyber_intelligence"`. It takes a few minutes and the tables stay writable. Postgres no longer reports a mismatch after going back to bookworm, but index entries written while it ran on glibc 2.41 should be rebuilt.
3. Check: run the step 1 commands again. They should show `bookworm`, glibc 2.36, `datcollversion` = actual for every database, and `vector 0.8.7`. Also check `docker exec n8n-server printenv N8N_PROXY_HOPS` → `1`.
4. Check idempotence: run 04.1 and 04.2 again. Both should report `changed=0`, and the `StartedAt` of `postgres_db` should not change: `docker inspect -f '{{.State.StartedAt}}' postgres_db` before and after.

### Tested

Each change has an acceptance test in `ansible/tools/`. Each test was run on `main` before the change (baseline) and on the change, on dev and UAT (details in PRs #105, #108–#112):

- **#106** (`test_deploy_idempotency.sh`). Baseline on dev and UAT: 04.1 run 2 `changed=2`, 04.2 run 2 `changed=2`, 4 containers recreated. After: `changed=0` / `changed=0`, 0 of 7 watched containers recreated, `config/vault/data` 100:1000 700, Vault unsealed. An intermediate attempt with `provenance: false` in compose still failed (Compose v2.40 ignores it).
- **#107** (`test_postgres_base_pin.sh`). Baseline on dev and UAT: unpinned `FROM`, trixie with glibc 2.41, collation 2.36→2.41 on all three databases, `vector` 0.8.7 vs library 1.0.0. After: pinned base, bookworm with glibc 2.36, no mismatch, 0.8.7 = 0.8.7, amcheck `bt_index_check` 239 btree indexes and 0 failed, healthy. `[04.3.0.1]` was exercised on dev with a forced mismatch: reindex (`changed`), then `ok` on the re-run. On UAT, along the prod path, it reported `ok` twice.
- **#93** (`test_n8n_proxy_hops.sh`). Baseline on dev and UAT: variable not set, 3 `ERR_ERL_UNEXPECTED_X_FORWARDED_FOR` lines after a login attempt. After: `N8N_PROXY_HOPS=1`, 0 lines.
- **#66** (`test_recon_email_downgrade.sh`, which evaluates the deployed `Score changed?` node against the host's settings, with no e-mail sent). Baseline on dev and UAT: setting missing, 3→2 sends an e-mail. After: setting = 0, 3→2 no e-mail, 3→4 e-mail, the switch and the master switch work (7/7).
- **#91** (`test_deep_recon_rdap.sh`). Baseline on dev and UAT: 1 of 3 checks passed. After: 3 of 3 (wp.pl `domain_age_days = 10451`, google.de with the RDAP reason).
- **#103** (`test_architecture_svg_cache.py`, local headless Chromium): baseline: static image after a normal reload. After: scenario bar with 10/10 buttons.
- **Combined v2.6.1** (all five branches on one local branch). Deployed on dev and UAT with 04.1, 04.2, 04.3, 04.5, 04.6, 06.3, all `failed=0`, and all four host tests passed on both. Published workflows before and after: only Failure Guard.
- **Prod** (RPi 5, 2026-12-09, upgraded by the user along *Upgrading from v2.6.0*). The read-only check before the upgrade showed `bookworm`, glibc 2.36, `datcollversion` = actual (2.36) on all four databases, `vector 0.8.7`, Vault unsealed and 8 published workflows. Deploy: 04.1 `ok=17 changed=3`, 04.2 `ok=7 changed=2`, 04.3 `ok=10 changed=7` (`[04.3.0.1]` `ok`, no reindex needed), 04.5 `ok=12 changed=3`, 04.6 `ok=19 changed=8`, 06.3 `ok=14 changed=3`, all `failed=0`. The `postgres_db` image was unchanged: it had been built on 2026-11-18, when `pg16` still pointed to this exact base, so the pinned build hit the cache. Postgres kept running (StartedAt 2026-11-23), and only `ai-config-ui` and `n8n-server` were recreated. After: `bookworm`, glibc 2.36, no collation mismatch, `vector 0.8.7` / library 0.8.7, `recon_email_on_downgrade = 0`, `N8N_PROXY_HOPS=1`, all containers running (Postgres, AI Config UI and sandbox processor healthy). All 8 workflows were published again. A `REINDEX DATABASE CONCURRENTLY cyber_intelligence` was run by mistake (not needed on bookworm) and finished OK. Idempotence: a second 04.1 + 04.2 gave `changed=0` / `changed=0`, and the StartedAt of `postgres_db`, `ai-config-ui` and `n8n-server` did not change.

---

## v2.6.0

Nginx certificates now come from each environment's own HashiCorp Vault CA and renew themselves; a UAT environment sits between dev and prod. Upgrades v2.5.1 in place, no data is lost. **The TLS keys `vault_<svc>_cert` / `vault_<svc>_key` are no longer read** — delete them after the upgrade.

### TLS certificates from HashiCorp Vault PKI

- **Per-environment CA in each Vault** ([#95](https://github.com/lukaszFD/cyber-sentinel/issues/95)) — new playbook `06_4_vault_pki_tls.yml`: root CA `pki/` (EC P-384, 10 years, Name Constraints = the host's suffix), intermediate `pki_int/` (EC P-256, 5 years), role `nginx` issuing 90-day EC P-256 certificates for `<hostname>.<suffix>` only. Details: [Deployment → TLS certificates](deployment.md#tls-certificates).
- **Automatic renewal** — `cs-pki-renew` runs daily from cron and renews a certificate 30 days before it expires (AppRole `nginx-pki`, usable only from the host). Metrics `cs_tls_cert_expiry_timestamp`, `cs_tls_renew_last_success_timestamp`, `cs_tls_renew_last_run_success` in the node_exporter textfile collector; log `journalctl -t cs-pki-renew`.
- **No certificates in ansible-vault** — the `vault_<svc>_cert` / `vault_<svc>_key` keys and the KV copies `secret/cyber-sentinel/certs/*` are gone. Playbook 05 writes a temporary self-signed pair only for a service with no certificate on disk and never overwrites one; the service catalog moved to `nginx_services` in `group_vars/all/all_servers.yml`.
- **`vault.<suffix>`** replaces `hashicorp_vault.<suffix>` (an underscore is not a valid host name). The old name still answers in v2.6.x, without a matching certificate.
- **Root CA on the Mac** — 06.4 saves `~/.cyber-sentinel/ca/<host>-root-ca.pem` and, on macOS, trusts it in the login keychain (UAT and prod; dev is skipped).
- **Pi-hole Local DNS for every environment** — in prod deploys 06.4 keeps `<name>.<suffix>` → host IP for dev, UAT and prod in prod's Pi-hole (Local DNS records of other devices are left alone).

### UAT environment

- **New environment UAT** ([#94](https://github.com/lukaszFD/cyber-sentinel/issues/94), [#98](https://github.com/lukaszFD/cyber-sentinel/pull/98)) — `vm-prox-uat` / `uat_vm` (Proxmox VM, suffix `.uat`) gets every change exactly as prod will, before prod; it is never restored from a backup. Release path: dev → UAT → prod. See [Deployment](deployment.md).
- `domain_suffix` is a host variable (`prod` by default, `local` for dev, `uat` for UAT in `hosts.ini`).
- Working rules: reliable tests before any merge — a reproducible check run as a baseline on the old version and again on dev and UAT (`CLAUDE.md` → *Testing*); `ansible/tools/test_tls_pki.sh` and `ansible/tools/proxmox_backup_vm.yml` (backup of a VM before a risky change).

### AI Config UI

- **Blocklists review buttons** ([#87](https://github.com/lukaszFD/cyber-sentinel/issues/87), [#92](https://github.com/lukaszFD/cyber-sentinel/pull/92)) — Approve on the `expired` tab renews the entry (`expires_at` = now + `blocklist_malicious_ttl_days`) instead of "No changes."; Approve on `rejected` gives a fresh expiry when the old one has passed; "Renew selected" on `expired`; select-all checkbox and paging past the first 200 rows.

### Security

Open code scanning alerts at release time: 31 (4 high, 25 medium, 2 low), all from OpenSSF Scorecard and Trivy config checks — none in the stack's own code. The four `high` ones are Scorecard posture checks (token permissions in `trivy.yml` and `codeql.yml`, branch protection, code review), deferred to v2.7.0 ([#61](https://github.com/lukaszFD/cyber-sentinel/issues/61)). No Dependabot or secret scanning alerts. TLS: private keys of the CAs never leave Vault; leaf keys are EC P-256, 0600; the root's Name Constraints limit each CA to its own suffix.

### Upgrading from v2.5.1

Vault must be unsealed. On the Mac: the keychain step opens a macOS password dialog — approve it (*Update Settings*). If it was cancelled, run 06.4 again: everything else is already in place and only the keychain step runs; later runs do not ask again.

```bash
cd ansible
ansible-playbook -i hosts.ini 04_1_prepare_stack.yml --limit rpi5-prod   # stages the AI Config UI sources (#92)
ansible-playbook -i hosts.ini 04_5_ai_config_editor.yml --limit rpi5-prod # rebuilds ai-config-ui only (Blocklists buttons)
ansible-playbook -i hosts.ini 05_deploy_proxy.yml --limit rpi5-prod      # vault.<suffix> server block, keeps the current certificates
ansible-playbook -i hosts.ini 06_1_initialize_provision_vault.yml --limit rpi5-prod   # no longer copies certificates to KV
ansible-playbook -i hosts.ini 06_4_vault_pki_tls.yml --limit rpi5-prod   # CA, AppRole, cron, new certificates, keychain, Pi-hole Local DNS
```

Then:

1. Check: `sudo cs-pki-renew` on the RPi says `nothing to renew`; `https://n8n.prod`, `https://vault.prod` and the other UIs open without a certificate warning (after the keychain step; restart the browser if it cached the old certificate).
2. Pi-hole → Local DNS records: `vault.prod`, `vault.uat`, `vault.local` and the other names are there; the old `hashicorp_vault.*` records stay one release.
3. Delete the `vault_*_cert` / `vault_*_key` keys from `host_vars/rpi5/vault.yml` (`ansible-vault edit`); `vault.yml.example` shows what stays. Delete the old self-signed certificates from the Mac keychain if you had trusted them by hand.

### Tested

**TLS / Vault PKI (#95)**, acceptance test `ansible/tools/test_tls_pki.sh` (18 checks):

- Dev (2026-12-08): baseline on v2.5.1 + UAT env (`main` 8518959) 8/18 (self-signed and wrong pairs, e.g. `vault.local` served `ai_config.local`; no renewal job, AppRole or metrics). Upgrade 05 → 06.1 → 06.2 → 06.4 all `failed=0`, 7 certificates issued → 18/18. `cs-pki-renew --force`: 7 new serials, exactly those served by Nginx. Re-run 05 + 06.1 + 06.4: served serials unchanged, 06.4 no changes. Deleted `n8n.crt/.key`: 05 wrote a temporary self-signed pair (`OU=bootstrap`), `cs-pki-renew` replaced only that one from the intermediate. Sealed Vault: `cs-pki-renew` rc=1 (`Vault is sealed`), `cs_tls_renew_last_run_success 0`, last-success timestamp kept, Nginx still HTTP 200; after unseal rc=0 and metric 1. Pi-hole Local DNS on dev's Pi-hole (`-e pihole_dns_sync_target=dev_vm`): 24 records (3 hosts × 8 names), unmanaged `printer.lan` kept, stale `grafana.local` removed, second run no change, `dig` answers per environment. Full `00_main` from the branch (restore from the user's backup) `failed=0`, 18/18.
- UAT (2026-12-08, after the user's clean backup): baseline 8/18; upgrade 05 → 06.1 → 06.2 → 06.4 `failed=0` → 18/18; root trusted in the macOS login keychain, next 06.4 run `changed=0` without a password prompt; forced rotation served the new serials; re-run 05 + 06.1 + 06.4 left them unchanged; cron file accepted, the cron command logs to `journalctl -t cs-pki-renew`.
- Found and fixed by these tests: the AppRole token could not revoke itself (`token_no_default_policy`), and the keychain check asked for the password on every run.
- Prod (RPi 5, 2026-12-08), upgrade from v2.5.1 by the user (05 → 06.1 → 06.4 `--limit rpi5-prod`): acceptance test baseline 8/18 → after 18/18. Read-only check from the Mac: all 7 `*.prod` names served by `Cyber Sentinel PROD Intermediate CA` (SAN = name, `openssl verify` OK against the PROD root, Name Constraints `prod` critical, 90 days); HTTPS answers verified with the PROD root (no `-k`); `hashicorp_vault.prod` still answers; prod Pi-hole resolves `*.prod` → .2, `*.uat` → .7, `*.local` → .5; PROD and UAT roots trusted in the Mac's keychain.
- Still open after the release: deleting the unused `vault_*_cert` / `vault_*_key` keys (and the old `vault_grafana_*` / `vault_firefox_*` keys) from the hosts' `vault.yml` (step 3 above).
- UAT environment (#98): first full deploy of UAT and a fresh dev deploy, `failed=0`; on 2026-12-07 both re-deployed from a clean export of `main` (dev `ok=184 changed=73 failed=0`, UAT `ok=163 changed=36 failed=0`).
- Blocklists buttons (#92): dev — every tab × button through the Flask test client on the dev DB with the UI role; dev and UAT run it since the 2026-12-07 deploys.
- Not tested: 06.4 right after the very first Vault init on an empty host (in-run root token).

---

## v2.5.1

Follow-ups of v2.5.0: Docker now knows whether `sandbox_log_processor` works, the malicious list says where its entries come from, Grafana is gone, and the prod install is tidied up. Upgrades v2.5.0 in place. **The `grafana` container, its data volume and its dashboards are removed.**

### Changes

- **Healthcheck for `sandbox_log_processor`** ([#50](https://github.com/lukaszFD/cyber-sentinel/issues/50)) — the processor touches a heartbeat file every 15 s while its main loop runs and Postgres answers (`SELECT 1`, so a dead server is noticed even when no logs come in). The image's `HEALTHCHECK` marks the container `unhealthy` after 60 s without one. The file lives on a small tmpfs (`/run/heartbeat`), the root filesystem stays read-only. Closes Trivy DS-0026.
- **Malicious list header** ([#51](https://github.com/lukaszFD/cyber-sentinel/issues/51)) — the description in `lists/malicious.txt` names both sources: pipeline (VirusTotal detections) and browser sandbox hits. The next Blocklist Publish pull request changes only that line.
- **Grafana removed** ([#55](https://github.com/lukaszFD/cyber-sentinel/issues/55)) — container, `grafana_data` volume, dashboards (`config/grafana/`), Nginx entry and certificate, vault keys `vault_grafana_*`, and the `v_grafana_*` views (dropped by `db_deployment.sql`; nothing else used them). Prometheus and node_exporter stay: they are the data source for the planned health agent ([#46](https://github.com/lukaszFD/cyber-sentinel/issues/46)). Playbooks 04.2 and 05 remove the container, volume, config directory, server block and certificate on existing hosts.

### Prod housekeeping

- Local DNS records `sandbox.prod` and `sandbox-dns.prod` in the main Pi-hole ([#52](https://github.com/lukaszFD/cyber-sentinel/issues/52)).
- `host_vars/rpi5/vault.yml` matches `vault.yml.example`; spare n8n Vault tokens revoked ([#53](https://github.com/lukaszFD/cyber-sentinel/issues/53)).
- Remaining v2.5.0 sandbox scenarios on prod ([#54](https://github.com/lukaszFD/cyber-sentinel/issues/54)).

### Security

Open code scanning alerts at release time: 31, all from OpenSSF Scorecard and Trivy config checks — none in the stack's own code. The four `high` ones are Scorecard posture checks (token permissions in `trivy.yml` and `codeql.yml`, branch protection, code review); they are deferred to v2.6.0 ([#61](https://github.com/lukaszFD/cyber-sentinel/issues/61)). No Dependabot or secret scanning alerts.

### Upgrading from v2.5.0

No new vault keys. The `vault_grafana_password`, `vault_grafana_api_key`, `vault_grafana_cert` and `vault_grafana_key` keys are no longer read: delete them from `host_vars/rpi5/vault.yml` (and `dev_vm`). The Pi-hole Local DNS record `grafana.<suffix>` can go too. Rebuild the processor, remove Grafana, update the database and Nginx:

```bash
cd ansible
ansible-playbook -i hosts.ini 04_1_prepare_stack.yml --limit rpi5-prod
ansible-playbook -i hosts.ini 04_2_deploy_containers.yml --limit rpi5-prod
ansible-playbook -i hosts.ini 04_3_db_postgres.yml --limit rpi5-prod
ansible-playbook -i hosts.ini 05_deploy_proxy.yml --limit rpi5-prod
```

Check: `docker ps --filter name=sandbox_log_processor` shows `(healthy)` about a minute after the start; `docker ps -a --filter name=grafana` and `docker volume ls | grep grafana` show nothing.

### Tested

- Dev (2026-11-26): 04.1 → 04.2 → 04.3, all `failed=0`. `sandbox_log_processor` `healthy` right after the start. Postgres stopped at 13:12:38 → processor `unhealthy` at 13:14:28 (log: `Postgres unavailable`, backoff up to 60 s); Postgres started at 13:14:29 → `Connected to Postgres`, `healthy` again at 13:15:24. `blocklist_render()` returns the new malicious header.
- Dev (2026-11-26), Grafana removal: 04.1 → 04.2 → 04.3 → 05, all `failed=0`. Container `grafana`, volume `cyber-sentinel_grafana_data`, `config/grafana` on the host, the five `v_grafana_*` views and Nginx `grafana.conf` / certificate gone; `nginx -t` OK; ai-config, n8n, Pi-hole and the sandbox answer through Nginx; all other containers up (`healthy` where defined).
- Prod (RPi 5, 2026-11-26), upgrade from v2.5.0 with 04.1 → 04.2 → 04.3 → 05, all `failed=0`: `sandbox_log_processor` `healthy`; container `grafana`, its volume, `config/grafana` and the Nginx `grafana.conf` / certificate removed; `nginx -t` OK; no `v_grafana_*` view left; `blocklist_render()` returns the new malicious header. Prod housekeeping: `host_vars/rpi5/vault.yml` matches `vault.yml.example` (Proxmox and Grafana keys removed, n8n token keys added) and the spare n8n tokens are revoked (#53); `sandbox.prod` and `sandbox-dns.prod` resolve and open (#52). Scenarios (#54): 7 — `sudo sandbox-reset` gives a fresh browser; 11 — a live URLhaus URL opened in the sandbox gave a hit e-mail; 12 — the Sandbox page shows the session, its requests, DNS and observables.

---

## v2.5.0

Adds a browser sandbox for opening suspicious links: an isolated ungoogled-chromium whose whole traffic goes through mitmproxy and its own Pi-hole. Every request and DNS query lands in a separate schema, `cyber_sentinel_sandbox`, and is checked against abuse.ch and urlscan.io; hits are e-mailed, shown on a new Sandbox page and blocked for the whole LAN through the own blocklist. Also fixes two queue views that had become slow with the v2.4.0 DNS volume (51 s → 4 s). Upgrades v2.4.0 in place; no data is lost. **The `firefox` container is removed** — the sandbox replaces it.

### Highlights

- **Browser sandbox** at `https://sandbox.<suffix>` — ungoogled-chromium in the Selkies web viewer, profile on tmpfs, wiped by `sudo sandbox-reset` and every night at 04:00.
- **Every request recorded** — mitmproxy is the only way out; one record per request, error or blocked attempt (headers, redirects, server IP, body SHA-256, upstream certificate).
- **Own Pi-hole without adlists** at `https://sandbox-dns.<suffix>/admin`, with its own password.
- **Sandbox data in Postgres** — new schema `cyber_sentinel_sandbox`, filled by the new container `sandbox_log_processor`.
- **CTI checks** — new n8n workflow **Sandbox Scan**: abuse.ch (URLhaus, ThreatFox, MalwareBazaar) for hosts, IPs, URLs and payload hashes; urlscan.io search and private scans for top-level pages; e-mail on hits.
- **Sandbox page** in the AI Config UI: sessions, requests, DNS, observables and their checks.
- **Sandbox hits blocked for the LAN** — the full host of every hit goes to the own malicious blocklist and into the daily pull request in sentinel-blocklists.
- **Isolated** — the sandbox never reaches the LAN, the stack or the main Pi-hole; none of its traffic lands in `cyber_sentinel.dns_queries` or the main queue.
- **Firefox removed** — container, Nginx entry and certificate files.
- **Faster queue views** — the main workflow's queue and the Blocklists page went from ~50 s to 3–4 s on prod (the Blocklists page no longer returns 503).

### Browser Sandbox

- Containers: `sandbox-browser` (`linuxserver/ungoogled-chromium`), `sandbox-mitmproxy` (`mitmproxy/mitmproxy` 12.3.1), `sandbox-pihole` (same pin as the main Pi-hole), `sandbox_log_processor` (built, `python:3.12-slim`). Images pinned by digest in `images.yml`, all multi-arch.
- Networks: `sandbox_network` `10.10.20.0/24` is `internal: true` (no route out; Nginx joins it only to serve the viewer); `sandbox_egress` `10.10.21.0/24` holds only mitmproxy. `sandbox_log_processor` sits on `internal_network` (`.5`, formerly firefox) and is not reachable from the sandbox.
- Chromium is forced through the proxy by a managed policy (`ProxySettings`, no bypass; WebRTC only through the proxy).
- The mitmproxy addon `config/sandbox/sandbox_logger.py` refuses any destination that resolves to a non-public address and pins the checked IP, so DNS rebinding cannot reach the LAN. Refused attempts are logged as `blocked`.
- TLS is intercepted with mitmproxy's own CA (created on the host, private key 0600); 04.7 puts the public certificate into the Chromium policy. Upstream certificates are not enforced, but each chain is verified and the result stored.
- Memory limits: browser 1.5 GB (+512 MB shared memory), mitmproxy 384 MB, Pi-hole 256 MB, log processor 128 MB.

### Sandbox Data and CTI

- `db_sandbox.sql` (new, playbook 04.3): `url_events` and `dns_queries` (monthly partitions, 3 months, added to `partitioned_tables()`), `observables`, `observable_checks`, `ingest_state`, queue and session views, settings `sandbox_*` in `ai_settings`.
- `sandbox_log_processor`: exactly-once ingest (batch and file position in one transaction, resumes across rotation), role `sandbox_ingest` with EXECUTE on four ingest functions only, non-root, read-only file system, no capabilities, only its own `SANDBOX_DB_*` variables.
- Noise filter: allow-listed hosts (Tranco top N, manual) and their URLs are never looked up; static assets are not stored as URL observables; hashes only for payload types, whatever the host.
- Top-level pages whose server failed (`error`, e.g. a dead phishing site) are still URL observables, so urlscan.io search can show older scans.
- **Blocklist:** view `v_blocklist_hits`; `blocklist_sync_malicious()` (Blocklist Publish) adds those hosts to `blocklist_entries` as `malicious`, `approved`, new source `sandbox` (check constraint widened in `db_blocklists.sql`).
- **Sandbox Scan** (every 2 minutes): `claim_checks()` → one HTTP node for all lookups → `record_checks()`; private urlscan.io scans capped by `sandbox_urlscan_daily_limit` (20) and fetched by a later run; every request in `api_call_log` (caller `sandbox`); Failure Guard as Error Workflow.

### AI Config UI

- New **Sandbox** page (read-only): counters, urlscan budget, ingest heartbeat, sessions, the requests and DNS of a session with hits marked, observables with their latest checks. Only urlscan.io and abuse.ch report links are rendered; URLs from browsed sites are shown as text.
- Settings step 10 *Browser sandbox*.

### Ansible

- New playbook **04.7** (`04_7_browser_sandbox.yml`, in `00_main.yml` as `[00.2.7]`): CA policy for Chromium, sandbox Pi-hole without adlists and its password, `/usr/local/bin/sandbox-reset` and its 04:00 cron.
- 04.1 stages `config/sandbox/*` and the processor's build context; 04.2 removes the retired `firefox` container (with `passive_dns`); 04.3 runs `db_sandbox.sql`; 04.5 grants the UI read access; 04.6 imports *Sandbox Scan*.
- 05: new entries `sandbox` and `sandbox_dns` with their own certificates (`vault_sandbox_*`, `vault_sandbox_dns_*`); while those are empty the old firefox pair and pihole's are used. The old `firefox.conf` and its cert files are deleted.
- 01: `.env` gets `SANDBOX_DB_USER` / `SANDBOX_DB_PASSWORD`.

### Per-host Vault Files

- Dev and prod run separate HashiCorp Vaults, so each host now has **one complete** ansible-vault file, `ansible/host_vars/<host>/vault.yml` (`rpi5`, `dev_vm`): all shared keys (API keys, Gmail, passwords, certificates) plus that host's `vault_root_token`, `vault_unseal_keys`, `vault_n8n_vault_token` and `vault_n8n_token_accessor`. `group_vars/all/vault.yml` is gone. Templates with every key: `host_vars/<host>/vault.yml.example` (the Proxmox keys of playbook 00.1 only for `dev_vm`; 00.1 reads them from the dev host); `group_vars/all/vault.yml.example` is removed. All `vault.yml` files are git-ignored.
- `ansible/tools/vault_add_password.sh` generates passwords (letters and digits) and adds them to every host's file without printing them, a separate value per host.
- 06.1 checks the root token against the host's Vault (`[06.1.2.4]`) and stops with a clear message instead of a hidden 403.
- 04.2 pulls registry images in a separate, retried step (`[04.2.1.0a]`): the sandbox browser image is about 5 GB and a slow registry could time out the whole `up`.

### Performance Fix

- `v_pending_observables` (main workflow, every minute) and `v_blocklist_ai_queue` (Blocklists page, Blocklist Candidates) group a week of `dns_queries`. Postgres pushed the allow-list checks (`is_allowlisted()`, `blocklist_is_protected()`) below the `GROUP BY`, so they ran for every raw DNS row instead of once per domain. With the Pi-hole log as the source (v2.4.0) that is ~750k rows a week on prod: 51 s and 55 s per call, Postgres at 100% CPU, and the Blocklists page returned 503 (the UI role times out at 15 s). The grouping CTE is now `MATERIALIZED`: 3.9 s and 2.6 s on the same data, same results. Ships with 04.3 (`db_ai_pipeline.sql` 2.6, `db_blocklists.sql` 1.1); run 04.5 after it.

### Database Helpers

- `.db/` split by OS: `.db/mac/` (Homebrew YubiKey module, uses ssh-agent after `yk`, prod on local port 5433, `pgadmin-servers.json` for pgAdmin) and `.db/linux/` (previous scripts). See `.db/README.md`.

### Upgrading from v2.4.0

New keys in `ansible/host_vars/rpi5/vault.yml` (letters and digits only — they end up in SQL and `.env`):

| Key | Required | Value |
|---|---|---|
| `vault_sandbox_db_password` | yes | 32 random characters (`openssl rand -hex 16`) |
| `vault_sandbox_pihole_admin_password` | no | 24+ characters; the main Pi-hole's password is used while empty |
| `vault_sandbox_cert` / `vault_sandbox_key` | no | certificate for `sandbox.<suffix>`; the firefox pair is used while empty |
| `vault_sandbox_dns_cert` / `vault_sandbox_dns_key` | no | certificate for `sandbox-dns.<suffix>`; pihole's pair is used while empty |

1. **Vault file.** Move the prod secrets into one file: copy the old `group_vars/all/vault.yml` to `ansible/host_vars/rpi5/vault.yml` (still encrypted, same `.vault_pass`), make sure it holds prod's `vault_root_token`, `vault_unseal_keys`, `vault_n8n_vault_token` and `vault_n8n_token_accessor` (with the accessor set, 06.1 renews the n8n token instead of minting a new one on every run), then remove `group_vars/all/vault.yml`. Add the keys above (`VAULT_HOSTS=rpi5 ansible/tools/vault_add_password.sh` generates the two passwords). Check that Ansible sees it:

    ```bash
    cd ansible && ansible-inventory -i hosts.ini --host rpi5 | grep -c '"vault_'
    ```

2. **RPi memory limits.** Docker ignores the sandbox memory limits (browser 1.5 GB) unless the memory cgroup is on. Append `cgroup_enable=memory cgroup_memory=1` to the single line in `/boot/firmware/cmdline.txt` (once — check the line before rebooting), reboot, then check:

    ```bash
    ssh <user>@<host> 'docker info 2>/dev/null | grep -i "no memory limit" || echo "memory limits OK"'
    ```

    HashiCorp Vault comes back **sealed** after the reboot (there is no auto-unsealer): unseal it with three of the keys before the playbooks, `ssh -t <user>@<host> 'for i in 1 2 3; do docker exec -it hashicorp_vault vault operator unseal; done'`.

3. **Disk space.** The sandbox browser image is about 5 GB; keep at least 8 GB free on `/` before 04.2 (`ssh <user>@<host> 'df -h /'`; `docker image prune` frees old layers).
4. Add two Local DNS records in the main Pi-hole pointing at the host: `sandbox.<suffix>` and `sandbox-dns.<suffix>`. The `firefox.<suffix>` record can go. On a Mac, names ending in `.local` are resolved by mDNS and never reach Pi-hole: put them in `/etc/hosts` instead (not needed for `.prod`).
5. Render `.env`, stage the files, create the schema, start the containers (this also removes `firefox`), grant the UI, import the workflow, configure the sandbox and update Nginx:

```bash
cd ansible
ansible-playbook -i hosts.ini 01_setup_secrets.yml       --limit rpi5-prod
ansible-playbook -i hosts.ini 04_1_prepare_stack.yml     --limit rpi5-prod
ansible-playbook -i hosts.ini 04_3_db_postgres.yml       --limit rpi5-prod
ansible-playbook -i hosts.ini 04_2_deploy_containers.yml --limit rpi5-prod
ansible-playbook -i hosts.ini 04_5_ai_config_editor.yml  --limit rpi5-prod
ansible-playbook -i hosts.ini 04_6_post_config.yml       --limit rpi5-prod
ansible-playbook -i hosts.ini 04_7_browser_sandbox.yml   --limit rpi5-prod
ansible-playbook -i hosts.ini 05_deploy_proxy.yml        --limit rpi5-prod
ansible-playbook -i hosts.ini 06_3_n8n_api_key.yml       --limit rpi5-prod
```

04.3 runs before 04.2 so the processor finds its role and functions when it starts (it waits and retries otherwise).

6. 04.6 re-imports all workflows and leaves them **inactive**: publish the main workflow, Deep Recon, Blocklist Candidates, Blocklist Publish, API Usage Monitor and the new **Sandbox Scan** in n8n. 06.3 re-activates Failure Guard.
7. Check:

```bash
ssh <user>@<host> 'docker ps --filter name=sandbox --format "{{.Names}} {{.Status}}"'   # four containers, Up
ssh <user>@<host> 'docker logs --tail 5 sandbox_log_processor'                         # Connected to Postgres, following both logs
```

Open `https://sandbox.<suffix>`, load any HTTPS site, then:

```sql
SELECT event, count(*) FROM cyber_sentinel_sandbox.url_events WHERE ts > now() - interval '15 minutes' GROUP BY 1;
SELECT kind, status, verdict, count(*) FROM cyber_sentinel_sandbox.observables GROUP BY 1, 2, 3;
```

Within a few minutes the observables get a verdict, and the AI Config UI → Sandbox shows the session.

### Fresh Installs

Create `ansible/host_vars/<host>/vault.yml` with every key (templates above) and, on a Raspberry Pi, turn on the memory cgroup (step 2). `00_main.yml` runs every playbook above; afterwards copy the Vault credentials 06.1 prints into the host's file. The `firefox` removal in 04.2 and 05 does nothing on a new host.

### Tested

- Dev (2026-11-23): full `00_main.yml`. Sandbox: Chromium viewer, traffic only through mitmproxy (direct egress refused), the router's address blocked, `urls.jsonl` with server IP and upstream TLS, nothing in the main `dns_queries`, processor following both logs, rows in `url_events` / `dns_queries` / `observables`, allow-listed hosts `skipped_trusted`. Sandbox Scan: URLhaus / ThreatFox `no_hit` and a private urlscan.io scan for a clean page; two offline URLhaus entries → `hit` on host and URL, e-mail flagged, both hosts in `v_blocklist_hits` and on the rendered malicious list (sync tested in a rolled-back transaction; publishing is off on dev). A dead phishing page (`error`) now gives a URL observable and an urlscan.io search hit. View fix: same results, Blocklists queries pass under the UI role's 15 s limit. Open: `sandbox-reset` (needs sudo) and the Sandbox page in the browser.
- Prod (RPi 5, 2026-11-23), upgrade from v2.4.0 with the steps above: memory cgroup on (sandbox browser capped at 1.5 GB), Vault unsealed by hand after the reboot, all playbooks `failed=0`; the four sandbox containers up, `sandbox_log_processor` connected and following both logs, schema and the `sandbox` blocklist source in place, all workflows published, `sandbox.prod` and `sandbox-dns.prod` answering through Nginx. The view fix was found on prod right after the upgrade (main queue 51 s, Blocklists page 503, Postgres at 100% CPU) and applied with 04.3 + 04.5: 3.9 s and 2.6 s, Postgres at ~5% CPU.

---

## v2.4.0

`dns_queries` is now filled from Pi-hole's own query log instead of a separate dnsmasq container. Every row carries the real client IP, answers from Pi-hole's cache and blocked answers are captured, and the stack runs one container less. Upgrades v2.3.0 in place. **Retention is shortened from 6 to 3 months**: the next monthly partition job deletes data older than that.

### Highlights

- **Real client IPs** — `source_ip` is the device that asked (e.g. `192.0.2.69`), for queries and answers. Before, every query came from `10.10.10.4` (Pi-hole) and every answer had `'N/A'`.
- **Cached and blocked answers** — new `query_type` values `cached` (answered from Pi-hole's cache) and `blocked` (gravity / denylist), next to `query` and `reply`.
- **`passive_dns` removed** — Pi-hole forwards straight to Unbound (`10.10.10.2#53`); `Dockerfile.pdns` and the dnsmasq container are gone.
- **LAN clients accepted** — Pi-hole `dns.listeningMode = ALL`, so devices on the LAN are answered and logged.
- **3-month retention** for all partitioned tables.

### DNS Pipeline

- Chain: LAN client → Pi-hole → Unbound. Pi-hole writes `pihole.log`; `config/pihole/log` on the host is bind-mounted into `pihole` (rw) and `dns_log_processor` (ro).
- Playbook 04.6 reads four Pi-hole settings and writes only those that differ: `dns.upstreams = ["10.10.10.2#53"]`, `dns.queryLogging = true`, `misc.extraLogging = true` (each line carries the query id and client, so answers are attributed to the device that asked), `dns.listeningMode = ALL`.
- **Port 53 is published on the host: the host must not be reachable from the internet on port 53**, otherwise Pi-hole becomes an open resolver.

### dns_log_processor

- Rewritten; Python 3.12 (`python:3.12-slim`, pinned in `cs_base_images`), only `psycopg2-binary` as dependency.
- Writes one row per query and per answer: `query`, `reply`, `cached`, `blocked`. An answer gets the client and record type of its query; Pi-hole v6's `UDP` / `TCP` line prefix is supported.
- Reopens the log after rotation (inode change) or truncation (`copytruncate`).
- Batched inserts (`BATCH_SIZE` 200 rows or every `FLUSH_INTERVAL` 2 s); after a Postgres restart it reconnects with backoff and keeps up to `MAX_BUFFER` rows; SIGTERM flushes the buffer.
- Skips queries Pi-hole makes itself (`127.0.0.1`, `::1`: the 30-second `pi.hole` healthcheck, reverse lookups of client names); `SKIP_CLIENTS` overrides the list.
- Starts at the end of the file, like `tail -f`: lines written while it was down are not imported.

### Database

- `sp_drop_old_partitions()` keeps **3 months** (was 6) for `dns_queries`, `network_events`, `threat_indicators` and `api_call_log`. One value for all tables, so `threat_indicators.dns_query_id` never points at a dropped row.
- No table changes. `cached` and `blocked` are new values of `dns_queries.query_type`. The queue views (`v_pending_observables`, `v_blocklist_ai_queue`) still take public IPv4 answers only, so blocked answers (`0.0.0.0`) never enter them.
- Cached answers now count towards `query_count` in the queue views, so `blocklist_min_queries` is reached sooner than before. Raise it in the AI Config UI if the blocklist queue grows too fast.

### Upgrading from v2.3.0

No new `vault.yml` keys. The SQL scripts are idempotent; existing rows stay, apart from the shorter retention.

1. **Before the upgrade:** export whatever you want to keep that is older than 3 months. The partition job on the 1st of the month at 02:00 drops it.
2. Check that port 53 of the host is not reachable from the internet (no port forward on the router).
3. Stage the new files:

```bash
cd ansible
ansible-playbook -i hosts.ini 04_1_prepare_stack.yml --limit rpi5-prod
```

4. **Switch Pi-hole to Unbound before 04.2.** 04.2 removes `passive_dns`, while Pi-hole still forwards to it (`10.10.10.3`) until 04.6 runs. Without this step the LAN has no DNS between 04.2 and 04.6:

```bash
ssh <user>@<host> 'docker exec pihole pihole-FTL --config dns.upstreams "[\"10.10.10.2#53\"]"'
```

5. Remove `passive_dns`, rebuild `dns_log_processor`, apply the retention change and set the Pi-hole options:

```bash
ansible-playbook -i hosts.ini 04_2_deploy_containers.yml --limit rpi5-prod
ansible-playbook -i hosts.ini 04_3_db_postgres.yml       --limit rpi5-prod
ansible-playbook -i hosts.ini 04_6_post_config.yml       --limit rpi5-prod
```

6. 04.6 re-imports all workflows and leaves them **inactive**: publish the main workflow, Deep Recon, Blocklist Candidates, Blocklist Publish and API Usage Monitor again in n8n. Run `06_3_n8n_api_key.yml` afterwards to re-activate Failure Guard.
7. Check:

```bash
ssh <user>@<host> 'docker logs --tail 5 dns_log_processor'   # "Following /var/log/pihole/pihole.log", "Connected to Postgres"
```

```sql
SELECT query_type, count(*), count(DISTINCT source_ip)
FROM cyber_sentinel.dns_queries
WHERE timestamp > LOCALTIMESTAMP - interval '10 minutes'
GROUP BY 1;
```

Rows written between 04.2 and 04.6 (before `extraLogging` is on) may have `source_ip = 'N/A'`; they are harmless.

### Fresh Installs

A new installation from this release needs no extra steps: `00_main.yml` sets up the Pi-hole log, the processor and the Pi-hole options. Upgrade-only code changes nothing on a new host, because each step is guarded or only removes something that is not there:

- `[04.1.2.3]` removes the leftovers of `passive_dns`; on a new host there is nothing to remove.
- `[04.2.1.0]` removes the `passive_dns` container only if it exists.
- The *Upgrade from v2.2* block in `db_ai_pipeline.sql` runs only while `vt_lookup_log` is still a table.

These steps stay for one or two releases so that older installations can upgrade, and will be removed after that.

### Tested

- Dev, fresh install of the release branch: full `00_main.yml` on a VM restored from a base backup, `failed=0`; Pi-hole options set, the processor waited for `pihole.log` and then followed it; queries from a LAN device stored as `query` / `reply` / `blocked` with its own IP and queued in `v_pending_observables`; retention function at 3 months.
- Dev, during development: real Pi-hole lines (400) parsed; every `reply` / `cached` / `blocked` row has a client IP; a query from a LAN device stored with its own IP; `v_pending_observables.source_ips` shows real clients; 04.1 and the 04.6 Pi-hole task re-run without changes; log rotation and truncation tested locally.
- Prod (RPi 5), upgrade from v2.3.0 with the steps above: within minutes `query` / `reply` / `cached` / `blocked` rows from LAN devices and containers, no new rows without a client, `v_pending_observables` filling with real client IPs.

---

## v2.3.0

Counts every outgoing API request and stops a failing workflow after a few runs instead of thousands. Upgrades v2.2.0 in place; no data is lost.

### API Call Log

- New table `api_call_log` (partitioned by month, kept 6 months): one row per request to VirusTotal, Gemini, urlscan.io, Shodan, abuse.ch, RDAP and crt.sh — provider, caller, endpoint, HTTP status, outcome. `vt_lookup_log` became a view on it; its rows are moved once.
- All workflows log their calls in one *Log API calls* node; the main workflow logs VirusTotal right after the call. The VirusTotal request is no longer retried inside a run, so one claim is one call.
- The partition jobs (`sp_add_future_partitions()`, `sp_drop_old_partitions()`) handle tables of both schemas through `cyber_sentinel.partitioned_tables()`.

### VirusTotal Budget From the Provider

- New workflow **API Usage Monitor** (hourly at :05) stores VirusTotal's own counter for the key (`overall_quotas`; free, it does not use the quota). `v_vt_budget` uses the higher of this and the local count, so calls from the dev environment and manual tests reduce the budget too.
- The AI Config UI simulator goes through the same budget (`api_claim()`): same per-minute limit and reserve; its separate in-memory limit (`AI_UI_VT_MIN_INTERVAL`, `AI_UI_VT_DAILY_LIMIT`) is gone.
- One e-mail per provider and UTC day when usage crosses `api_alert_threshold_pct` (80 %) of `vt_daily_limit` / `api_daily_limit_<provider>`. Only VirusTotal is stopped by its budget.

### Failure Guard

- New workflow **Failure Guard**, set as the Error Workflow of every workflow. After `failure_guard_threshold` (10) failed runs in a row it deactivates the workflow and sends **one** e-mail per streak; a successful run resets the count.
- Works while Vault is sealed: n8n credentials only, sender and recipient in `ops_settings` (written by 04.3).
- New playbook **06.3** issues its n8n API key (rotated on every run) and activates it — n8n runs an Error Workflow only while it is active.

### AI Config UI

- **API usage** page: today per provider (local count, VirusTotal's counter, limit), per caller and per hour, the last 30 days, rate limits and errors, usage alerts and Failure Guard alerts.
- Settings step 9 *API usage and failures*.

### Upgrading from v2.2.0

The SQL scripts are idempotent; existing data stays.

```bash
cd ansible
ansible-playbook 04_3_db_postgres.yml      --limit rpi5-prod
ansible-playbook 04_5_ai_config_editor.yml --limit rpi5-prod
ansible-playbook 04_6_post_config.yml      --limit rpi5-prod \
  --start-at-task "[04.6.4.1] Verify workflow JSON exists on control host"
ansible-playbook 06_3_n8n_api_key.yml      --limit rpi5-prod
```

- 04.3 must run before 04.5: it moves `vt_lookup_log` and recreates `v_vt_budget`, whose UI grant 04.5 restores.
- 04.6 re-imports all six workflows and leaves them **inactive**: publish the main workflow, Deep Recon, both blocklist workflows and *API Usage Monitor* again in n8n. 06.3 runs after 04.6 and activates *Failure Guard* itself.
- Optional: `vault_n8n_alert_to` in `vault.yml` for a different recipient (default: the sender).

---

## v2.2.0

Own Pi-hole blocklists: domains that get through Pi-hole but should not — malicious, tracking, telemetry — are published as plain domain lists to the public repository [sentinel-blocklists](https://github.com/lukaszFD/sentinel-blocklists), which Pi-hole pulls as adlists. Upgrades v2.1.0 in place; no data is lost.

### Three Lists

- `lists/malicious.txt` — every Pi-hole auto-block of the main workflow, approved automatically. A domain stays `blocklist_malicious_ttl_days` (default 90) after its last block; a new block extends it. The backup Pi-hole gets these blocks too.
- `lists/tracking.txt`, `lists/telemetry.txt` — AI classification, approved by a human.
- Domains only, exact match, one per line: Pi-hole does not block IPs, and telemetry often shares CDN IPs with normal sites.
- The database is the source of truth; `blocklist_render()` generates the files from it.

### Blocklist Candidates (n8n, daily 03:20)

- Candidates: domains with a public IPv4 answer in the last `blocklist_lookback_days`, queried at least `blocklist_min_queries` times, whose name contains an active pattern (`telemetry`, `metrics`, `analytics`, `track`, …), not classified yet and not on any list.
- Gemini in batches (`blocklist_ai_batch_size`, at most `blocklist_ai_daily_limit` per day), **no VirusTotal calls**. Returns category (telemetry / tracking / ads / functional / unknown), vendor, confidence, breakage risk and a reason.
- Telemetry and tracking at or above `blocklist_ai_min_confidence` become review candidates; an e-mail announces them. Answers about domains that were not in the batch are dropped.
- A classified or rejected domain is never sent to the AI or proposed again.

### Blocklist Publish (n8n, daily 05:20)

- The branch `n8n/daily-update` is rebuilt from `main` on every run with the full generated files, so there is always one pull request showing the whole difference. A pull request left open after the lists became equal to `main` again is closed.
- The merge stays manual (a ruleset on `main` of sentinel-blocklists requires a pull request).
- `blocklist_publish_enabled = 0` (default) is a dry run: lists are generated, compared and logged only.
- Every run is logged in `blocklist_publish_log` (dry run / no change / published / error); a new or updated pull request and errors are e-mailed.
- A domain covered by a **manual** allow-list entry (the domain or a parent) is never published. Tranco entries and trusted infrastructure do not protect: telemetry usually sits on popular vendor domains.

### AI Config UI

- **Blocklists** page: candidates with vendor, confidence and breakage risk; approve / reject selected rows; published, expired and rejected entries per list; manual additions; last publish runs with links to the pull request; preview of the generated files.
- *Remove* on a published entry sets it to rejected, so neither the AI nor the malicious sync adds it again.
- **Name patterns** editor and a versioned **classifier prompt**.
- Settings for all `blocklist_*` keys.

### Database

New script `db_blocklists.sql` (playbook 04.3): `blocklist_entries`, `blocklist_classifications`, `blocklist_name_patterns`, `blocklist_prompt_templates`, `blocklist_publish_log`, views `v_blocklist_ai_queue` and `v_blocklist_published`, functions `blocklist_record_classifications()`, `blocklist_sync_malicious()`, `blocklist_render()`, `blocklist_is_protected()`. The AI Config UI role gets matching grants (no DELETE on `blocklist_entries`).

### Upgrading from v2.1.0

The SQL scripts are idempotent; existing data and tuned settings stay.

1. Create a fine-grained GitHub token for `lukaszFD/sentinel-blocklists` only — *Contents* and *Pull requests* read/write — and set it as `vault_github_blocklists_token` in `vault.yml`.
2. Run the playbooks:

```bash
cd ansible
ansible-playbook 06_1_initialize_provision_vault.yml --limit rpi5-prod
ansible-playbook 04_3_db_postgres.yml               --limit rpi5-prod
ansible-playbook 04_5_ai_config_editor.yml          --limit rpi5-prod
ansible-playbook 04_6_post_config.yml               --limit rpi5-prod
```

3. In n8n: publish *Blocklist Candidates* and *Blocklist Publish* (imported inactive).
4. Check a dry run in the AI Config UI (Blocklists → publish log), then set `blocklist_publish_enabled = 1`.
5. In Pi-hole, add the adlists and run a gravity update:

```
https://raw.githubusercontent.com/lukaszFD/sentinel-blocklists/main/lists/malicious.txt
https://raw.githubusercontent.com/lukaszFD/sentinel-blocklists/main/lists/tracking.txt
https://raw.githubusercontent.com/lukaszFD/sentinel-blocklists/main/lists/telemetry.txt
```

### Next

API call monitoring: counting real requests per provider and caller, VirusTotal's own quota counter, usage in the AI Config UI and alerts before the daily limit. Delivered in [v2.3.0](#v230).

---

## v2.1.0

More context for each verdict and a second look at high-scored domains. Upgrades v2.0.0 in place; no data is lost.

### VirusTotal Budget

The main workflow runs every minute instead of every 3 minutes, and `claim_next_observable()` decides whether a run may call VirusTotal.

- Daily limit (500), per-minute limit (4) and a reserve kept per hour until the 00:00 UTC reset — `vt_daily_limit`, `vt_per_minute_limit`, `vt_reserve_per_hour`.
- A backlog is cleared at up to 60 observables per hour instead of 20.
- Every call is logged in `vt_lookup_log`; overlapping runs never take the same pair, and a failed run is retried after 15 minutes.
- Calls used and left today are shown in the AI Config UI settings.

### More Context in the Main Workflow

- **Shodan InternetDB** for every IP (free, no key): open ports, software, known CVEs, tags and the hostnames seen on the IP.
- **urlscan.io search** for observables above the VirusTotal gate: earlier scans of the domain's page (title, HTTP status, TLS issuer and certificate age, urlscan verdict) and other sites seen on the same IP.
- Both are context for the AI agent and the e-mail; the rule score is unchanged. Prompt version 1.2 (inactive draft) describes the new evidence.
- E-mail shows hostnames on the IP, related sites and the certificate; CVEs stay in the data for the AI only.

### Deep Recon

New hourly workflow that re-assesses verdicts scored ≥ `recon_min_score` (default 3).

- Sources: RDAP (domain age, registrar), crt.sh (certificate history), urlscan.io page scan (page text, forms, certificate, domains the page loads from).
- AI analyst without tools: confirms or contradicts the verdict and may propose a score within `recon_max_deviation`. Verdicts are never changed automatically.
- E-mail when the proposed score differs from the verdict.
- Page content is treated as untrusted: data only, scripts and comments stripped, URLs defanged.
- New table `deep_recon`, queue `v_pending_recon`, versioned prompt in `recon_prompt_templates`.

### AI Config UI

- **Deep recon** page: results, filters, re-queue, links to urlscan.io reports.
- Recon prompt editor with versions.
- Settings for the VirusTotal budget, urlscan.io, Shodan and Deep Recon with plain descriptions.

### Upgrading from v2.0.0

The SQL scripts are idempotent; existing data stays.

```bash
cd ansible
ansible-playbook 04_3_db_postgres.yml     --limit rpi5-prod
ansible-playbook 04_5_ai_config_editor.yml --limit rpi5-prod
ansible-playbook 04_6_post_config.yml      --limit rpi5-prod
```

- Set `vault_urlscanio_api_key` in `vault.yml`; if it was empty before, also run `06_1_initialize_provision_vault.yml`.
- In n8n: publish *Deep Recon* and the re-imported main workflow; delete *Site Recon* if it was ever imported.
- In the AI Config UI: activate prompt version 1.2.

---

## v2.0.0

**Stable production release.** Not a release candidate: the database schema, the AI pipeline and the deployment are complete and running in production on the Raspberry Pi 5. It replaces the v1.0.2-rc1 line, which was never promoted to a final v1.0.2.

v2.0.0 does three things: moves all data to one PostgreSQL database, turns the AI step into an agent with memory and guardrails, and moves its configuration out of the workflow into the database and a web UI.

### One Database

MySQL and MongoDB are removed. Everything now lives in **PostgreSQL 16** with `pgvector` and `pg_cron`.

- Two schemas: `cyber_sentinel` for DNS traffic and verdicts, `cyber_sentinel_ai` for the AI pipeline.
- Raw CTI responses moved from MongoDB to a JSONB table (`threat_data_raw`).
- Native declarative partitioning by month for `dns_queries`, `threat_indicators` and `network_events`; 6-month retention run by `pg_cron`.
- Foreign keys restored where PostgreSQL allows them on partitioned tables.
- Plain, idempotent SQL files applied in a fixed order by Ansible; Liquibase is no longer used.
- Separate roles for n8n and for the AI Config UI, each with only the access it needs.

Details: [Database](database.md).

### AI Pipeline

The workflow was rebuilt around a deterministic score that the AI reviews, rather than an AI that scores from scratch.

- **VirusTotal gate** — observables below `vt_gate_min_malicious` detections are closed as clean without further API calls or AI tokens.
- **Rule engine in the database** — `compute_threat_score()` returns a 1–5 score with a step-by-step trace from VirusTotal, ThreatFox and URLhaus.
- **AI agent** — Gemini reviews the evidence and the rule score and may adjust it by at most `ai_max_deviation`. Output is a fixed JSON schema with a rationale in English and Polish.
- **Vector memory** — every verdict is embedded and stored in pgvector; the agent searches similar past cases with the `historical_verdicts` tool.
- **Guardrails enforced by the workflow** — score clamped to the allowed range, rule score kept if the agent fails, CTI data treated as untrusted input.
- **Audit** — `verdict_audit` records rule score, final score, what the agent changed and why, model and prompt version.
- **Pi-hole auto-block** — domains above `pihole_block_min_vt_malicious` detections (not trusted infrastructure) are added to the Pi-hole denylist; every attempt is logged.
- **Allow-list** — Tranco top domains (weekly sync) plus manual entries are skipped; exclusions keep user-content platforms such as `github.io` under analysis.

Details: [n8n Workflow](n8n.md).

### AI Config UI

New web UI (`ai-config-ui`) for everything the pipeline reads from the database: thresholds, versioned prompts, allow-lists, trusted infrastructure and threat level wording. Includes a simulator that runs live lookups without touching the queue. Every change is logged with the user who made it.

### Simplified Stack

- Removed: MySQL, MongoDB, Hailo-10H / `hailo-ollama`, Open WebUI, local models. AI runs on Gemini only.
- All images pinned by digest.
- n8n and Vault listen on loopback only; web UIs are reached through Nginx.
- n8n credentials created automatically with fixed IDs (playbook 06.2), so the imported workflow runs without manual setup.
- Documentation rewritten and shortened.

### Upgrading from v1.x

There is no in-place migration from MySQL/MongoDB. Deploy v2.0.0 on a clean host or a clean Docker setup; historical v1 data is not carried over.

```bash
cd ansible
ansible-playbook 00_main.yml --limit rpi5-prod
```

New secrets are required in `vault.yml` — see [Deployment](deployment.md#secrets).

---

## v1.0.3

Added local inference on the Hailo-10H accelerator: `hailo-ollama` as a systemd service and Open WebUI behind Nginx. Testing showed that the 1.5–3B models available on the device were not reliable enough for multi-source threat scoring, so Gemini stayed the reasoning engine. **Removed in v2.0.0.**

## v1.0.2-rc1

Introduced the 1–5 threat scale loaded from the database, URLhaus as a supporting source only, a score cap for trusted infrastructure, monthly partitioning with 6-month retention (MySQL), severity-coloured alert emails and a single Vault lifecycle playbook. Never promoted to a final release; superseded by v2.0.0.

## v1.0.1

Moved the whole deployment to Ansible, merged the Vault playbooks and updated the Grafana dashboards.

## v1.0.0

First version: DNS capture, CTI enrichment and the first AI workflow.