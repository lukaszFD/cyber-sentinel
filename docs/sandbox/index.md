# Sandbox

The browser sandbox — ungoogled-chromium behind mitmproxy, its own Pi-hole and `sandbox_log_processor` — ran inside the stack from v2.5.0 to v2.6.x. It left the stack in v2.7.0 ([#168](https://github.com/lukaszFD/cyber-sentinel/issues/168)), together with Prometheus, node_exporter and Portainer.

## What stays

| Part | State |
|---|---|
| Schema `cyber_sentinel_sandbox` | Kept with its history: requests, DNS, observables and every CTI check ([Data & CTI](data.md)) |
| n8n *Sandbox Scan* | Kept: checks observables at abuse.ch and urlscan.io and e-mails new hits |
| AI Config UI → *Sandbox* | Kept: sessions, observables and checks from the history |
| Own blocklists | A host with a sandbox hit stays on the malicious list until it expires |
| Ingest role `sandbox_ingest` | Kept without login (`NOLOGIN`, no password) |
| Link checks | New in v2.7.0, see below |

Nothing writes new sandbox events into the stack now.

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

## Next

- **Sandboxes on their own machines** — dedicated VMs that report to Cyber Sentinel through one narrow interface, kept apart from the stack and the LAN.

Both are tracked in the epic [Browser sandbox — follow-ups](https://github.com/lukaszFD/cyber-sentinel/issues/49).
