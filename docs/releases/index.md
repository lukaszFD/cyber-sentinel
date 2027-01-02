# Releases

All versions are on [GitHub Releases](https://github.com/lukaszFD/cyber-sentinel/releases).

| Version | Type | Date | Focus |
|---|---|---|---|
| [v3.1.0](v3.1.0.md){ #v310 } | Stable | 1 January 2027 | n8n without API keys and behind a logging proxy, prompt tests, search of old DNS queries for new threats, unblock proposals, health alerts, nightly database dump, Vault 2.2.3 |
| [v3.0.0](v3.0.0.md){ #v300 } | Stable | 31 December 2026 | Separate virtual machines on Incus for DNS, the application, Vault and remote access; one code base for `amd64` and `arm64`; the machine and its VMs are built from this repository |
| [v2.7.0](v2.7.0.md){ #v270 } | Stable | 22 December 2026 | AI Config UI redesign (grouped menu, Overview, Pipeline settings as the path of a domain, Verdicts page, live setting checks), link checks on the Sandbox page, long-term facts in `cyber_sentinel_dw`, audit attribution and locked prompt versions, one `ai_model` setting; Prometheus, Portainer and the browser sandbox removed |
| [v2.6.2](v2.6.2.md){ #v262 } | Stable | 10 December 2026 | `ai_enabled` switch (rule-only verdicts without Gemini), image bumps (n8n 2.50.9, Trivy image alerts 1027 → 704), Python 3.13 in the self-built images, n8n Vault token renewed instead of re-minted and never printed, CI scanners and tests |
| [v2.6.1](v2.6.1.md){ #v261 } | Stable | 9 December 2026 | Idempotent deploy (Postgres no longer restarts on every run), pinned Postgres base image with a collation check, one e-mail per verdict from Deep Recon, Deep Recon domain age, `N8N_PROXY_HOPS`, animated architecture diagram |
| [v2.6.0](v2.6.0.md){ #v260 } | Stable | 8 December 2026 | Nginx TLS from each environment's HashiCorp Vault PKI with daily renewal, UAT environment, Blocklists review buttons fixed |
| [v2.5.1](v2.5.1.md){ #v251 } | Stable | 26 November 2026 | Healthcheck for `sandbox_log_processor`, malicious list header names the sandbox, Grafana removed, prod housekeeping after v2.5.0 |
| [v2.5.0](v2.5.0.md){ #v250 } | Stable | 20 November 2026 | Browser sandbox: isolated ungoogled-chromium behind mitmproxy and its own Pi-hole, data in `cyber_sentinel_sandbox`, abuse.ch / urlscan.io checks, Sandbox page; Firefox removed |
| [v2.4.0](v2.4.0.md){ #v240 } | Stable | 18 November 2026 | Pi-hole query log as the DNS source: real client IPs, cached and blocked answers, `passive_dns` removed, 3-month retention |
| [v2.3.0](v2.3.0.md){ #v230 } | Stable | 16 November 2026 | API call log and usage page, VirusTotal budget from the provider's counter, Failure Guard |
| [v2.2.0](v2.2.0.md){ #v220 } | Stable | 16 November 2026 | Own Pi-hole blocklists: AI classification, review, daily pull request to sentinel-blocklists |
| [v2.1.0](v2.1.0.md){ #v210 } | Stable | 26 October 2026 | VirusTotal budget, urlscan.io and Shodan context, Deep Recon |
| [v2.0.0](v2.0.0.md){ #v200 } | Stable | 7 October 2026 | PostgreSQL as the only database, AI agent pipeline, AI Config UI |
| [v1.0.3](v1.0.3.md){ #v103 } | Release | 5 September 2026 | Local inference on Hailo-10H (removed in v2.0.0) |
| [v1.0.2-rc1](v1.0.2-rc1.md){ #v102-rc1 } | Release candidate | 5 May 2026 | 1–5 threat scale, partitioning, unified Vault playbook |
| [v1.0.1](v1.0.1.md){ #v101 } | Release | — | Ansible deployment |
| [v1.0.0](v1.0.0.md){ #v100 } | Release | — | First version |
