---
hide:
  - toc
---

# Architecture

Cyber Sentinel runs on `arm64` (Raspberry Pi 5) and `amd64` (x86) from the same code, either as one Docker Compose stack on one host or split into virtual machines ([Platforms and VMs](platforms.md)). Everything is deployed with Ansible. PostgreSQL is the only database.

![Cyber Sentinel — data flow and decision points](assets/cyber_sentinel_flow.svg){ width="900" }

The diagram plays by itself: data packets move along the arrows through the steps of each scenario. Pick a scenario to follow one flow, hover a box to see its connections, click it for the details. (Source: `tools/architecture/build_flow_svg.py`.)

## 1. DNS Capture

```text
client → pihole → unbound → internet
```

- **Pi-hole** filters ads and known-bad domains, holds the denylist that n8n writes to, and logs every query and answer to `pihole.log`. It answers LAN clients (`dns.listeningMode = ALL`, set by playbook 04.6), which reach it through the published port 53 with their own source IP.
- **Unbound** resolves recursively, without a third-party resolver, and checks DNSSEC signatures: a domain whose signature is wrong gets no answer (`SERVFAIL`). The key of the root zone comes with the image and is kept up to date in the volume `unbound_data`.
- **dns_log_processor** follows `pihole.log` and turns it into rows in `dns_queries`: the query with the real client IP, and its answer — forwarded (`reply`), from Pi-hole's cache (`cached`) or blocked (`blocked`). The Pi-hole API and `pihole-FTL.db` do not keep the answer IP, which the pipeline needs, so the log is the source.

## 2. Decision Pipeline (n8n)

A domain goes through five stages: threat intelligence, fixed rules, the AI agent, the stored verdict, and an e-mail or a block. Clean domains stop after the first VirusTotal check and cost no AI tokens. A second workflow, *Deep Recon*, looks again at high scores, and two daily ones build blocklists.

Every step, rule and limit: [AI Pipeline](ai-pipeline.md). What the AI may do: [AI Models and Limits](ai-models.md).

## 3. AI Configuration

The pipeline's behaviour lives in the `cyber_sentinel_ai` schema and is changed only through the **AI Config** web UI (`ai-config-ui`):

- settings — thresholds and switches used in the steps above,
- prompts — versioned, with diff; exactly one version is active,
- trusted infrastructure, manual allow-list and exclusions,
- threat level wording,
- simulator — runs live lookups and shows the score without touching the n8n queue,
- Deep Recon — results, re-queue and the versioned recon prompt,
- own blocklists — review queue, list contents, name patterns, the versioned classifier prompt and the publish log,
- VirusTotal calls used and left today.

The UI connects with its own least-privilege role; every change is written to `config_change_log`. Details: [AI Config UI integration](https://github.com/lukaszFD/cyber-sentinel/blob/main/config/ai_config_ui/INTEGRATION.md).

## 4. Platform

| Area | Components |
|------|------------|
| Secrets | HashiCorp Vault — API keys and credentials are read by n8n at runtime; nothing secret in the repo or the workflow |
| Data | PostgreSQL 16 + pgvector; high-volume tables partitioned with automatic retention ([Database](database.md)) |
| Access | Nginx with TLS in front of every web UI (certificates from the host's Vault PKI, renewed daily), UFW, Fail2Ban |
| Monitoring | None in the stack since v2.7.0 (Prometheus and node_exporter removed, #168); certificate expiry is written to `cs_tls.prom` on the host |
| Operations | Images pinned by digest in `group_vars/all/images.yml` |
