# Database

One PostgreSQL 16 instance (`postgres_db`) with the `pgvector` and `pg_cron` extensions. Database `cyber_intelligence`, four schemas:

| Schema | Holds | Written by |
|---|---|---|
| `cyber_sentinel` | DNS traffic, CTI results and verdicts — the data | `dns_log_processor`, n8n |
| `cyber_sentinel_ai` | Everything that drives the AI pipeline — settings, prompts, allow-lists, audit, vector memory | AI Config UI, n8n, Tranco sync |
| `cyber_sentinel_sandbox` | What the browser sandbox saw until v2.7.0 — requests, DNS, observables, CTI checks ([details](blocklists-and-links.md#checks-of-stored-data)) and link checks | n8n *Sandbox Scan* (`sandbox_log_processor` until v2.7.0) |
| `cyber_sentinel_dw` | Long-term daily facts — verdicts, DNS counts, API calls, prompt texts — kept after the 3-month retention and verdict resets | pg_cron job `dw_load_recent` |

The SQL lives in [`config/postgres/`](https://github.com/lukaszFD/cyber-sentinel/tree/main/config/postgres) and is applied in this order. Every file is idempotent and re-runs on each deployment.

| # | File | Playbook | Creates |
|---|---|---|---|
| 1 | `db_deployment.sql` | 04.3 | `cyber_sentinel` schema, app role, tables, views |
| 2 | `db_dns_log_role.sql` | 04.3 | login of `dns_log_processor` |
| 3 | `db_partitioning_retention.sql` | 04.3 | partitions, retention functions, pg_cron jobs |
| 4 | `db_ai_pipeline.sql` | 04.3 | `cyber_sentinel_ai` schema, scoring, allow-list, work queue, API call log and VirusTotal budget, Deep Recon, Failure Guard |
| 5 | `db_blocklists.sql` | 04.3 | own blocklists: entries, AI classifications, name patterns, classifier prompt, publish log |
| 6 | `db_sandbox.sql` | 04.3 | `cyber_sentinel_sandbox` schema, ingest role (no login), check queue, session views, ad-hoc link checks (`adhoc_scans`) |
| 7 | `db_dw.sql` | 04.3 | `cyber_sentinel_dw` schema, load functions, pg_cron job `dw_load_recent`, one-time 95-day backfill ([04.3.1.9]) |
| 8 | `db_ai_config_editor.sql` | 04.5 | AI Config UI role, audit log, guard triggers |

**Tested on every pull request.** The *SQL migration test* job in CI (`.github/workflows/ci.yml`) builds the real `postgres_db` image (the pinned base from `images.yml`, with pg_cron preloaded) and renders the six files with test values, as Ansible does. It runs them in this order on a clean database and then a second time on the same database. It also runs the checks from 04.3 and 04.5, and prints the time per file. An SQL error or a statement that cannot run twice fails the pull request. Run it locally with `ansible/tools/test_sql_migration.py` (see its header).

## Schema `cyber_sentinel`

```mermaid
erDiagram
    dns_queries ||--o{ threat_indicators : "analysed as"
    ai_analysis_results ||--o{ threat_indicators : "verdict"
    dic_threat_levels ||--o{ ai_analysis_results : "score"
    dic_indicator_types ||--o{ threat_indicators : "type"
    threat_indicators ||--o{ threat_indicator_details : "per provider"
    dic_source_providers ||--o{ threat_indicator_details : "source"
    threat_data_raw ||--o{ threat_indicator_details : "raw payload"
    dns_queries ||--o{ network_events : "related"
    threat_indicators ||--o{ network_events : "related"
```

Links to and from `dns_queries`, `threat_indicators` and `network_events` are kept by the application: a partitioned table can only be a foreign-key target through its full partition key.

**Tables**

| Object | What it does |
|---|---|
| `dns_queries` | Every DNS query and answer from Pi-hole's log, with the client IP. `query_type`: `query`, `reply` (forwarded to Unbound), `cached` (Pi-hole cache), `blocked` (gravity / denylist). Partitioned by month. |
| `threat_indicators` | Links a DNS query to its verdict; counts re-scans. Partitioned by month. |
| `ai_analysis_results` | Final verdict: score 1–5, label, summary in English and Polish. |
| `threat_indicator_details` | Which CTI provider contributed to a verdict, with a pointer to its raw response. |
| `threat_data_raw` | Raw JSON responses from VirusTotal, ThreatFox, URLhaus, urlscan.io, Shodan InternetDB and RDAP (JSONB). |
| `network_events` | Reserved for IDS / packet-capture events. Partitioned by month. |
| `partition_maintenance_log` | Every partition added or dropped, including failures. |

**Dictionaries**

| Object | What it does |
|---|---|
| `dic_threat_levels` | The 1–5 scale: wording, recommended action and whether the level counts as malicious. Editable in the AI Config UI. |
| `dic_indicator_types` | Observable types: FQDN, IP, HASH. |
| `dic_source_providers` | CTI providers. |

**Views**

| Object | Used by |
|---|---|
| `v_threat_scale_for_agent` | The threat scale as text, injected into the AI agent prompt. |
| `v_partition_info` | Rows and size per partition. |

## Schema `cyber_sentinel_ai`

```mermaid
erDiagram
    ai_analysis_results ||--|| verdict_audit : "1:1"
    ai_analysis_results ||--o{ verdict_vectors : "embedding"
    ai_analysis_results ||--o{ pihole_block_log : "block attempt"
    ai_analysis_results ||--o{ deep_recon : "second look"
    prompt_templates ||--o{ verdict_audit : "prompt_version"
    recon_prompt_templates ||--o{ deep_recon : "prompt_version"
    blocklist_prompt_templates ||--o{ blocklist_classifications : "prompt_version"
    blocklist_classifications ||--o| blocklist_entries : "fqdn (candidate)"
    pihole_block_log ||--o{ blocklist_entries : "fqdn (malicious)"
    domain_allowlist_staging ||--o{ domain_allowlist : "weekly sync"
```

`ai_analysis_results` belongs to `cyber_sentinel`. The AI schema extends each verdict without changing the CTI tables.

**Pipeline configuration** — edited in the AI Config UI

| Object | What it does |
|---|---|
| `ai_settings` | Every threshold and switch the workflows read: VirusTotal budget and gate, scoring limits, AI deviation, cache, email and Pi-hole thresholds, urlscan.io search, Shodan, Deep Recon (`recon_*`). A row holds a number (`value`) or a text (`text_value`), never both; the only text setting is `ai_model`, the Gemini chat model of all AI workflows (#144). |
| `prompt_templates` | Versioned system prompt for the AI agent. Exactly one version is active. |
| `recon_prompt_templates` | Versioned system prompt for the Deep Recon analyst. Exactly one version is active. |
| `trusted_infrastructure` | Big providers (by AS owner or domain) whose low-detection noise is ignored and whose score is capped. |
| `domain_allowlist` | Domains never sent for analysis: Tranco top list (weekly) plus manual entries. |
| `domain_allowlist_exclusions` | Platforms where anyone can publish under a subdomain (`github.io`, `ngrok.io`, …). They override Tranco entries. |
| `excluded_clients` | Devices, by IP address, whose DNS queries are never sent to external services, for example a work laptop. Domains that another device asks for too are still analysed, and so is everything after the device gets a new address: a known company domain belongs in the manual allow-list. |
| `device_names` | Names of devices by IP address, shown next to the address in the AI Config UI and in the alert e-mail. They are not part of the evidence, so no other service gets them. Reserve the address in the router, or the name ends up on another device. |
| `v_manual_allowlist` | The only way to edit the allow-list from the UI — manual rows only. |
| `blocklist_name_patterns` | Name fragments (`telemetry`, `track`, …) that make a domain a candidate for AI classification. |
| `blocklist_prompt_templates` | Versioned system prompt for the blocklist classifier. Exactly one version is active. |
| `blocklist_entries` | Own blocklists: one row per domain and list (`malicious`, `tracking`, `telemetry`) with status `candidate` / `approved` / `rejected`, source, expiry and who reviewed it. AI and the malicious sync add rows; the UI approves, rejects and adds manual ones. |

**Pipeline data** — written by n8n

| Object | What it does |
|---|---|
| `v_pending_observables` | Work queue: new domain + IP pairs, without private IPs, allow-listed domains, queries of excluded devices and pairs analysed in the last `cache_ttl_days`. |
| `api_call_log` | One row per outgoing CTI / AI request: provider, caller, endpoint, HTTP status, outcome; for Gemini also execution, prompt version, model, requests, tokens and time. Partitioned by month, kept 3 months. VirusTotal claims of the main workflow also stop overlapping runs from taking the same pair. |
| `egress_log` | One row per request that left n8n or was refused: method, host, path without the query, status, size, reason. Written only by the container `egress`; n8n can read it. Partitioned by month, kept 3 months. |
| `egress_rules` | What n8n may reach on the internet: host, methods, beginnings of the path, on/off. Edited on *API and internet → Internet access*; n8n can only read it. |
| `v_egress_compare` | Per hour and provider: requests in `api_call_log` next to those in `egress_log`. |
| `vt_lookup_log` | View on `api_call_log` (VirusTotal calls of the main workflow); a table until v2.2. |
| `domain_list_entries` | [Lists of bad domains](ai-pipeline.md#lists-of-bad-domains) from ThreatFox, URLhaus and CERT Polska. Written by `domain_list_load()` and `domain_list_load_certpl()`, read by `domain_list_lookup()`. |
| `retro_hits` | Domains ThreatFox or CERT Polska listed after a device had asked for them: devices, number of queries, first and last one. Written by `retro_hunt()`. |
| `unblock_reviews` | One row per second check of a domain blocked in Pi-hole: evidence, reason, status, who decided. Written only through the functions in `db_unblock.sql`. |
| `engram_findings`, `engram_reports`, `engram_proposals` | What Sentinel Engram found, the reports about it, and the proposals of the AI with your decision. Kept 12 months. Written only through the functions in `db_engram.sql`. |
| `api_provider_quota` | Providers' own usage counters, written hourly by *API Usage Monitor* (kept 14 days). |
| `v_vt_budget` | VirusTotal calls used today (the higher of the local count and VirusTotal's counter), in the last minute, calls left, reserve, next reset. |
| `v_api_usage_today` / `v_api_usage_daily` | Usage per provider today with limit and share; calls per day, provider and caller. |
| `api_alert_log` | Providers e-mailed for crossing `api_alert_threshold_pct`, one row per UTC day. |
| `ops_settings` | Text settings Failure Guard needs while Vault may be down (e-mail sender and recipient). Written by playbook 04.3. |
| `workflow_failure_alerts` | Workflows Failure Guard stopped: failures, first failure, failed node, error. |
| `workflow_heartbeat` | When Sentinel Engram last handed in findings, and when the main workflow last asked for work, once a minute. After 15 minutes without it the panel's *Overview* says *Not running*. |
| `verdict_audit` | Per verdict: rule score, final score, the model's `proposed_score` before the clamp, what the agent changed and why, model, prompt version and `prompt_sha256` (hash of the template text), evidence. Also the "already analysed" cache. |
| `v_verdicts_ui` | One row per verdict for the AI Config UI's Verdicts page: audit, stored verdict text and the latest Deep Recon. The UI role reads verdicts only through this view (#76). |
| `verdict_vectors` | Vector memory of past verdicts (3072-dim Gemini embeddings) searched by the agent's `historical_verdicts` tool. |
| `pihole_block_log` | Every automatic Pi-hole block attempt and its result. |
| `v_pending_recon` | Deep Recon queue: verdicts with score ≥ `recon_min_score` from the last `recon_lookback_days`, without a recent recon of the same domain. Empty while `recon_enabled = 0`. |
| `deep_recon` | One row per re-assessed verdict: domain age and registrar (RDAP), certificate history (crt.sh), page scan (urlscan.io links and facts), and the analyst's result — page type, brand, credential harvesting, confirms / contradicts, proposed score and reason (`score_changed` when it differs from the verdict). |
| `v_blocklist_ai_queue` | Domains waiting for blocklist classification: pattern match, enough queries, not classified, not on a list, not manually allow-listed, asked for by a device that is not excluded. |
| `blocklist_classifications` | One AI answer per domain: category, vendor, confidence, breakage risk, reason. A domain here is not sent to the AI again. |
| `v_blocklist_published` | Approved, not expired, not manually allow-listed entries — exactly what goes into the files. |
| `blocklist_publish_log` | One row per publish run: dry run, no change, published (with pull request) or error. |

**Logs**

| Object | What it does |
|---|---|
| `settings_snapshots`, `settings_presets` | Saved sets of all settings with a note, and the ready-made sets the panel offers. |
| `config_change_log` | Who changed which setting, prompt or list, with old and new values. Append-only. |
| `domain_allowlist_sync_log` | Result of each Tranco sync. |

**Functions**

| Object | What it does |
|---|---|
| `compute_threat_score()` | Deterministic 1–5 score from VirusTotal, ThreatFox and URLhaus results, with a step-by-step trace. |
| `score_features()` | Turns the evidence of one domain into the input of `compute_threat_score()`; the same for the workflow, the preview of settings and the prompt tests. |
| `settings_impact()` | Scores recent domains with other settings and returns both results; changes nothing. |
| `is_allowlisted()` | Allow-list check; the most specific rule wins. |
| `setting()` | Reads one value from `ai_settings`; fails on a missing key. |
| `setting_text()` | Reads one text value (`ai_model`) from `ai_settings`; fails on a missing key. |
| `sp_sync_domain_allowlist()` | Applies the weekly Tranco list as a delta; aborts if the list is suspiciously short. |
| `claim_next_observable()` | Notes the time in `workflow_heartbeat`, returns the next pending observable and logs the claim, or nothing when the queue is empty or the VirusTotal budget is used up. |
| `api_call_result()` | Fills in the HTTP status of the main workflow's VirusTotal claim. |
| `claim_domain_report()` | Claims a VirusTotal call for the report about a domain, within the budget. |
| `llm_usage_open()` / `llm_usage_record()` | Gemini calls without token counts, and their result (*API Usage Monitor*). |
| `api_calls_record()` | Logs a batch of calls (the *Log API calls* nodes). |
| `api_claim()` / `api_call_finish()` | VirusTotal claim and result for the simulator; the only way the UI writes the log. |
| `api_quota_record()` / `api_usage_alerts_due()` | Stores a provider counter; returns the providers to e-mail today and marks them. |
| `recon_requeue()` | Removes one `deep_recon` row so its verdict gets a new second look; the only way the UI deletes from that table. |
| `blocklist_record_classifications()` | Stores one AI batch and turns telemetry / tracking answers into review candidates. |
| `blocklist_sync_malicious()` | Copies Pi-hole auto-blocks into the malicious list and extends their expiry. |
| `blocklist_render()` | Full content of the three list files. |
| `blocklist_is_protected()` | TRUE when a manual allow-list entry covers the domain. |

## Schema `cyber_sentinel_dw`

Long-term facts for prompt evaluation and trends ([#74](https://github.com/lukaszFD/cyber-sentinel/issues/74)). The source tables keep 3 months and `.db/reset_ai_verdicts.sql` deletes verdicts; this schema keeps a small copy for good: no partitions, no retention, not in `partitioned_tables()`, no foreign keys to the source tables.

| Object | What it does |
|---|---|
| `fact_verdict` | One row per verdict: domain, IP, VirusTotal detections, rule, final and proposed score, `score_changed_by_ai`, `prompt_sha256`, AI status, model, prompt version, error, cited history count, and the latest finished Deep Recon (page status, confirms / contradicts, confidence, proposed score, recon prompt version). No evidence JSON. Kept when the verdict is reset. |
| `fact_dns_daily` | DNS queries per day, `query_type` and `record_type` (`*` = whole day, `-` = no record type): queries, distinct domains, distinct clients. **Counts only — no domain names, no client IPs.** An empty day has a `*` row with zeros. |
| `fact_api_daily` | Outgoing API calls per day, provider, caller and outcome. |
| `fact_llm_daily` | Gemini per day, step, prompt version and model: calls, requests, errors, tokens, average time. |
| `eval_cases`, `eval_batches`, `eval_runs` | [Prompt tests](ai-pipeline.md#prompt-tests): the known cases, the tests started in the panel, and each answer. Views `v_eval_results` and `v_eval_summary`. |
| `dim_prompt` | Every text of the main, recon and blocklist prompts by `(family, version, sha256)`: an in-place edit of a version shows up as a second hash. |
| `verdict_review` | Labels from the panel's page *Verdicts → Review*: the score a person expected, with a copy of the verdict. No foreign key, so a label survives a reset. |
| `etl_log` | One row per loaded day (`ok` / `error`, row counts, error text) and per prompt snapshot. |
| `load_day(date)` | Reloads one day: verdict facts are upserted (never deleted), DNS and API facts replaced. |
| `load_recent(n)` | The last *n* completed days, each in its own sub-transaction — a failing day is logged and the others still load. Also takes a prompt snapshot. |

**Day boundary** — every fact uses the calendar day in **Europe/Warsaw** (winter 23:00–23:00 UTC, summer 22:00–22:00 UTC). The source columns are UTC: the Postgres server runs in `Etc/UTC`, so `dns_queries.timestamp` and `verdict_audit.analyzed_at` hold UTC; `api_call_log.called_at` has a time zone. VirusTotal's quota resets at 00:00 UTC, so a `fact_api_daily` day is not a quota day.

**Loading** — pg_cron job `dw_load_recent` runs `load_recent(8)` daily at 02:30 UTC: the 8-day window picks up Deep Recon results that finish after the verdict's day. Today is never loaded half-done. Playbook 04.3 backfills the last 95 days once, while `etl_log` has no successful load. The UI role and the app role (n8n) can read the schema; only `postgres` can run the load functions.

**Backup** — once a source partition is dropped, its facts exist only here and cannot be rebuilt: this schema must be in the PostgreSQL backup ([#63](https://github.com/lukaszFD/cyber-sentinel/issues/63)).

```sql
SELECT job, day, status, row_counts, error, finished_at FROM cyber_sentinel_dw.etl_log ORDER BY id DESC LIMIT 20;
SELECT day, queries, distinct_domains, distinct_clients FROM cyber_sentinel_dw.fact_dns_daily
 WHERE query_type = '*' ORDER BY day DESC LIMIT 14;
SELECT * FROM cyber_sentinel_dw.load_recent(8);            -- manual reload (as postgres)
```

## Roles

| Role | Access |
|---|---|
| `postgres` | Superuser; runs the deployment scripts and pg_cron jobs. |
| `dns_log_writer` | `dns_log_processor` only: INSERT on `cyber_sentinel.dns_queries`. Reads no table. |
| app role (`postgres_user`) | n8n: read/write in `cyber_sentinel` and `cyber_sentinel_ai`, read-only on the audit log; in `cyber_sentinel_sandbox` read, plus the check results (`claim_checks()`, `record_checks()`, and for link checks `claim_adhoc_scans()`, `record_adhoc_scan()`); read-only on `cyber_sentinel_dw`. |
| `sandbox_ingest` (`sandbox_db_user`) | EXECUTE on the ingest functions of `cyber_sentinel_sandbox`, no table privileges. `NOLOGIN` without a password since v2.7.0: `sandbox_log_processor`, its only user, left the stack (#168). |
| `ai_config_editor` | AI Config UI only: the configuration objects above, nothing from the data tables (read-only on `cyber_sentinel_sandbox` for the Sandbox page and on `cyber_sentinel_dw`; a link check only through `adhoc_scan_request()`). Reads `deep_recon`, the recon queue, the VirusTotal budget, the API call log and Failure Guard alerts; logs simulator calls through `api_claim()` / `api_call_finish()` only. Guard triggers stop it from breaking the pipeline (active prompts and prompt versions used by verdicts are read-only — `prompt_use_count()` gives the UI the count —, one prompt of each kind always active, malicious levels stay a contiguous top range). |

Passwords come from `vault.yml` and are copied to HashiCorp Vault. All accounts and keys of the stack: [Accounts and keys](identities.md).

## Backup and restore

`cs-pg-backup` (playbook 04.7) dumps the database and the roles every night at 01:00 to `/var/backups/cyber-sentinel/postgres` and keeps 7 days. Half an hour later the [backup of the VMs](platforms.md#backup-of-the-vms) copies the application VM, dumps included, to the encrypted disk. Without that disk the dumps are only on the host itself.

The dump is for one lost table, a failed update or a move to another machine. A broken VM comes back faster from the VM backup.

On the application host, as root:

```bash
cs-pg-backup list
cs-pg-backup test     # restores the newest dump into a throwaway container and compares the number of rows
```

**Restore** the whole database (everything written after the dump is lost):

```bash
cd /var/backups/cyber-sentinel/postgres/<backup>
docker stop n8n-server ai-config-ui          # and dns_log_processor, on the DNS host in the split layout
docker exec -i postgres_db psql -U postgres < roles.sql        # "already exists" is fine
docker exec -i postgres_db pg_restore -U postgres -d cyber_intelligence --clean --if-exists --exit-on-error < db.dump
docker start n8n-server ai-config-ui
```

One table: `pg_restore --data-only --table=<name>` into an empty table.

## Partitioning and Retention

`dns_queries`, `threat_indicators`, `network_events`, `cyber_sentinel_ai.api_call_log`, `cyber_sentinel_ai.egress_log` and the sandbox's `url_events` and `dns_queries` are partitioned by month (`<table>_pYYYYMM`) with a default partition catching anything outside the range. The list lives in `cyber_sentinel.partitioned_tables()`. Two pg_cron jobs run on the 1st of each month:

| Job | Time | Action |
|---|---|---|
| `evt_drop_old_partitions` | 02:00 | Drops partitions older than 3 months (same for all tables, so links between them stay complete) |
| `evt_add_future_partitions` | 03:00 | Creates partitions for the next 3 months |

A third job, `dw_load_recent` (daily 02:30 UTC), copies daily facts into `cyber_sentinel_dw` before they age out (see above).

```sql
SELECT * FROM cyber_sentinel.v_partition_info;
SELECT * FROM cyber_sentinel.partition_maintenance_log ORDER BY executed_at DESC LIMIT 20;
SELECT * FROM cron.job_run_details ORDER BY start_time DESC LIMIT 20;
```

## Sandbox tables

??? note "The old sandbox tables"

    The browser sandbox left the stack in v2.7.0; its history stays in `cyber_sentinel_sandbox`, created by `db_sandbox.sql`. Only the check results and `adhoc_scans` ([link checks](blocklists-and-links.md#check-a-link)) still change.

    | Object | Content | Retention |
    |---|---|---|
    | `url_events` | One row per mitmproxy record: all fields of `urls.jsonl`, headers and upstream TLS as `jsonb`, `is_navigation` | Monthly partitions, 3 months |
    | `dns_queries` | Sandbox Pi-hole queries and answers (`query`, `reply`, `cached`) | Monthly partitions, 3 months |
    | `observables` | Unique `host`, `ip`, `url`, `sha256`: first / last seen, count, status, verdict, urlscan state | Kept |
    | `observable_checks` | Every lookup: provider, outcome (`hit`, `no_hit`, `pending`, `error`), summary, report link, details | Kept |
    | `ingest_state` | Read position of each log | — |
    | `v_pending_checks` | Queue: never checked, seen again after `sandbox_recheck_days`, or a private scan waiting for its result | — |
    | `v_sessions` / `v_event_sessions` | Traffic split into sessions by a pause longer than `sandbox_session_gap_minutes` | — |
    | `v_latest_checks`, `v_urlscan_budget` | Latest result per provider; private scans used today | — |
