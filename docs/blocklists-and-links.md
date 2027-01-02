# Blocklists and Link Checks

Cyber Sentinel publishes its own blocklists for Pi-hole and can check a suspicious link for you without opening it.

## Own Blocklists

Domains that get through Pi-hole but should not — malicious ones the main workflow blocked or a sandbox check confirmed (the browser sandbox until v2.7.0), telemetry and tracking — are published as plain domain lists to the public repository **lukaszFD/sentinel-blocklists**. Pi-hole pulls them as adlists. The database is the source of truth; the files are generated from it.

```mermaid
flowchart TD
    Q[dns_queries] --> P{name matches a pattern,<br>queried ≥ blocklist_min_queries}
    P --> AI[Blocklist Candidates: Gemini in batches<br>telemetry / tracking / ads / functional / unknown]
    AI --> C[blocklist_entries 'candidate']
    C --> UI[AI Config UI: approve / reject]
    AI -- sure and harmless,<br>when switched on --> R
    B[pihole_block_log] --> M[malicious, approved,<br>expires after blocklist_malicious_ttl_days]
    SB[sandbox hits<br>v_blocklist_hits] --> M
    UI --> R[blocklist_render: 3 files]
    M --> R
    R --> D{equal to main?}
    D -- no --> PR[one commit on n8n/daily-update,<br>open or update the pull request]
    PR --> MG[manual merge] --> PH[Pi-hole gravity update]
```

??? note "Lists, candidates, review, protection and publishing"

    - **Lists** — `lists/malicious.txt`, `lists/tracking.txt`, `lists/telemetry.txt`: one domain per line, exact match, no IPs. Each file starts with a header (title, description, entry count) rendered by `blocklist_render()`; the malicious list's description names both sources, pipeline and browser sandbox.
    - **Candidates** — domains with a public IPv4 answer in the last `blocklist_lookback_days`, queried at least `blocklist_min_queries` times, whose name contains an active pattern (`blocklist_name_patterns`), not classified yet and not on any list. At most `blocklist_ai_daily_limit` per day, `blocklist_ai_batch_size` per request. No VirusTotal calls. Answers about domains that were not in the batch are dropped.
    - **Review** — telemetry and tracking at or above `blocklist_ai_min_confidence` wait for approval on the Blocklists page; an e-mail announces them. Rejected domains are kept and never proposed again. The page shows 200 rows per page (with a select-all box for the page). **Approve** on an expired or rejected entry whose expiry has passed gives it a new one of `blocklist_malicious_ttl_days` from now (on the expired tab the button is **Renew**); entries without an expiry keep none.
    - **Automatic approval** — with `blocklist_auto_approve_enabled = 1` (default 0) a new telemetry or tracking candidate with high confidence and low breakage risk is approved at once, by `auto-approve`. Not when a manual allow-list entry covers it or a person rejected it on any list. The database applies the rule, not the model. *approved → by: auto* on the Blocklists page shows these entries; **Remove selected** takes one back, and it is not proposed again. The merge on GitHub stays manual. Candidates that already wait are not touched.
    - **Malicious** — every Pi-hole auto-block is copied as approved; a new block extends the expiry. A rejected malicious domain stays rejected.
    - **Sandbox hits** — a host, URL or payload hash with a CTI hit in the [former browser sandbox](#checks-of-stored-data) puts its full host (FQDN, not the registered domain) on the malicious list as approved, source `sandbox`, expiry from the latest hit. Allow-listed hosts (Tranco top N, manual), IP literals and shared platforms themselves (`storage.googleapis.com`) never; a host already listed by another source is left as is. It reaches the pull request on the next daily run.
    - **Protection** — a domain covered by a manual allow-list entry is never published. Tranco entries and trusted infrastructure do not protect: telemetry usually sits on popular vendor domains.
    - **Publish** — the branch `n8n/daily-update` is rebuilt from `main` every run with the full generated files, so one pull request always shows the whole difference. A pull request left open after the lists became equal to `main` again is closed. The merge stays manual: a ruleset on `main` requires a pull request. `blocklist_publish_enabled = 0` (default) is a dry run — compared and logged only. Every run is logged in `blocklist_publish_log`; a new or updated pull request and errors are e-mailed.

## Check a link

AI Config UI → **Sandbox** → *Check a link* ([#171](https://github.com/lukaszFD/cyber-sentinel/issues/171)). For the "is this link bad?" case, without a browser:

1. Paste the link and press **Show what will be checked**. The link is cut down to `scheme://host/path` (`config/ai_config_ui/link_reduce.py`): parameters (`?…`), the fragment (`#…`), a login in the link (`user:pass@`) and the path from the first part that looks like a token or personal data (JWT, UUID, long hex / base64 or random strings, anything with `@`, `=` or `%`) are removed. Defanged links (`hxxp://`, `[.]`) are accepted; private addresses and local names (`.local`, `.prod`, …) are refused.
2. The page shows the reduced link and what was removed (names, never the values). Only the reduced link is stored — the database refuses anything with `?`, `#` or `@` — and only it leaves the stack. The original is never stored, logged or shown again.
3. **Send for checking**. Optionally tick a new **private** urlscan.io scan: urlscan.io's browser then opens the link (a one-time link is used up, a tracking link tells the sender). Without it only earlier scans by others are searched.

Within a minute or two the n8n workflow *Adhoc Link Scan* fills in the result:

| Source | What is sent | Hit | Suspicious |
|---|---|---|---|
| VirusTotal | URL id (SHA-256 of the reduced link) — **never submitted**; domain or IP | ≥ `adhoc_vt_hit_min` engines malicious | 1 engine or more |
| URLhaus | reduced link, host | the link is listed | other malware URLs on the host |
| ThreatFox | host | host is an IOC | — |
| urlscan.io | host (search, 30 days); the reduced link only for a private scan | a scan marked malicious | — |

The result says **"no known hits"**, never "safe": a fresh phishing page, or one that shows scanners a harmless page, is not detected. A hit offers a **Block** button that adds the host to the own malicious blocklist; nothing is blocked or e-mailed by itself. Nothing in Cyber Sentinel opens, fetches or resolves the link.

Limits: `adhoc_scan_daily_limit` (10 a UTC day), two VirusTotal requests per link from the main pipeline's budget (skipped when it runs low), one link per minute. Switch: `adhoc_scan_enabled`. Every request is in `api_call_log` with caller `adhoc`.

??? note "The workflow: Adhoc Link Scan"

    ```mermaid
    flowchart LR
        C[claim_adhoc_scans<br>one link] --> K[Vault: VirusTotal,<br>abuse.ch, urlscan.io keys]
        K --> P[Plan requests] --> H[CTI request]
        H --> E[Evaluate results] --> L[api_calls_record] --> R[record_adhoc_scan]
    ```

    - Only the reduced link (`scheme://host/path`), its SHA-256 or its host is sent; *Plan requests* skips a row that is not in that form.
    - VirusTotal `GET /urls/{sha256}` and `GET /domains/{host}` (or `/ip_addresses/`), only while the main pipeline's budget allows two calls (`vt_per_minute_limit`, reserve); never `POST /urls`.
    - URLhaus `url` + `host`, ThreatFox `search_ioc` (host), urlscan.io search (`page.domain`, 30 days).
    - A private urlscan.io scan only for rows the user ticked; the result is fetched by a later run after a minute (failed after 15 minutes). urlscan.io's own `task.visibility` is stored with it.
    - Provider text is shortened and stored as text; it is never passed to an AI. No e-mail, no blocking.
    - Calls are logged with caller `adhoc`; the error workflow is Failure Guard.

??? note "The table: adhoc_scans"

    | Column | Content |
    |---|---|
    | `url`, `host`, `url_sha256` | The reduced link only (CHECK: no `?`, `#`, `@`, spaces), its host, its VirusTotal URL id |
    | `removed` | Names of what was cut off, never the values |
    | `urlscan_scan_wanted`, `urlscan_state`, `urlscan_uuid` | Private urlscan.io scan when asked for |
    | `status` | `queued` → `running` → `done`, or `waiting` while the private scan runs |
    | `verdict`, `hit_providers`, `results` | `hit`, `suspicious`, `no_known_hits` or `error`; one entry per source |

    Functions: `adhoc_scan_request()` (AI Config UI, EXECUTE only: switch, daily limit), `claim_adhoc_scans()` and `record_adhoc_scan()` (n8n, SECURITY DEFINER — n8n has no UPDATE on the table). Report links are kept only for virustotal.com, urlscan.io and abuse.ch.

??? note "Settings"

    AI Config UI → Pipeline settings → *Sandbox checks*:

    | Key | Default | Meaning |
    |---|---|---|
    | `adhoc_scan_enabled` | 1 | Link checks on the Sandbox page on / off |
    | `adhoc_scan_daily_limit` | 10 | Link checks per UTC day |
    | `adhoc_vt_hit_min` | 3 | VirusTotal malicious engines for a hit (fewer = suspicious) |

## Checks of stored data

A browser sandbox was part of the stack from v2.5.0 to v2.6.x and left it in v2.7.0 ([#168](https://github.com/lukaszFD/cyber-sentinel/issues/168)). Its history stays in the schema `cyber_sentinel_sandbox`, and nothing adds to it now. The workflow *Sandbox Scan* still checks what is there; a host with a hit stays on the malicious list until it expires.

??? note "Lookups and settings of Sandbox Scan"

    | Observable | Lookups |
    |---|---|
    | host, IP | ThreatFox `search_ioc`, URLhaus `host` |
    | URL | URLhaus `url`; top-level pages also urlscan.io (search, else a private scan) |
    | SHA-256 | MalwareBazaar `get_info`, ThreatFox `search_hash` |

    - Allow-listed hosts and their URLs never reach the queue; downloaded payloads always do.
    - A private scan is fetched by a later run (after a minute); after 15 minutes without a result it is marked failed. At most `sandbox_urlscan_daily_limit` private scans per UTC day.
    - Every request is logged in `api_call_log` with caller `sandbox` (providers `abusech`, `urlscan`).
    - An observable is checked once; seen again after `sandbox_recheck_days`, it is checked again.
    - One e-mail per run for the observables that became a hit (`sandbox_alert_enabled`).

    | Key | Default | Meaning |
    |---|---|---|
    | `sandbox_scan_enabled` | 1 | Lookups on / off |
    | `sandbox_scan_batch_size` | 20 | Observables per run |
    | `sandbox_recheck_days` | 7 | Re-check an observable seen again after N days |
    | `sandbox_session_gap_minutes` | 30 | Pause that starts a new session |
    | `sandbox_urlscan_enabled` | 1 | urlscan.io for top-level pages |
    | `sandbox_urlscan_daily_limit` | 20 | Private scans per UTC day (free plan: 50) |
    | `sandbox_alert_enabled` | 1 | E-mail on new hits |
