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

Nothing writes new sandbox events into the stack now.

## Next

- **Ad-hoc link scan** — a link entered in the AI Config UI is checked by the CTI sources and gets a verdict, without a browser inside the stack.
- **Sandboxes on their own machines** — dedicated VMs that report to Cyber Sentinel through one narrow interface, kept apart from the stack and the LAN.

Both are tracked in the epic [Browser sandbox — follow-ups](https://github.com/lukaszFD/cyber-sentinel/issues/49).
