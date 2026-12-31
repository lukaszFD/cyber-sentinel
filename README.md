# Cyber Sentinel 🛡️

[![version](https://img.shields.io/static/v1?label=version&message=v3.0.0&color=ff9800&style=flat-square)](https://github.com/lukaszFD/cyber-sentinel/releases/tag/v3.0.0)
[![license](https://img.shields.io/github/license/lukaszFD/cyber-sentinel?style=flat-square&color=blue)](LICENSE)
[![last commit](https://img.shields.io/github/last-commit/lukaszFD/cyber-sentinel?style=flat-square&color=brightgreen)](https://github.com/lukaszFD/cyber-sentinel/commits/main)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/lukaszFD/cyber-sentinel/badge)](https://securityscorecards.dev/viewer/?uri=github.com/lukaszFD/cyber-sentinel)
[![Trivy](https://img.shields.io/github/actions/workflow/status/lukaszFD/cyber-sentinel/trivy.yml?branch=main&style=flat-square&logo=aquasec&logoColor=white&label=Trivy)](https://github.com/lukaszFD/cyber-sentinel/actions/workflows/trivy.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/lukaszFD/cyber-sentinel/codeql.yml?branch=main&style=flat-square&logo=github&label=CodeQL)](https://github.com/lukaszFD/cyber-sentinel/actions/workflows/codeql.yml)

**Cyber Sentinel** watches the DNS traffic of a home network. It looks up new domains that are not on the allow-list in threat-intelligence sources, asks an AI model for a verdict and blocks what turns out to be dangerous. Everything runs on your own hardware, from a Raspberry Pi to an x86 mini PC.

👉 **[Documentation](https://lukaszfd.github.io/cyber-sentinel/)** · **[Quick Start](https://lukaszfd.github.io/cyber-sentinel/deployment/)** · **[Try the admin panel with sample data](https://lukaszfd.github.io/cyber-sentinel/demo/ai-config/)** · **[Releases](https://lukaszfd.github.io/cyber-sentinel/releases/)**

## How it works

1. **Pi-hole and Unbound** answer the DNS queries of the network; the query log goes to PostgreSQL.
2. **n8n** checks new domains in VirusTotal, abuse.ch, urlscan.io and Shodan.
3. **Google Gemini** gives a verdict from 1 to 5, limited by fixed rules, and earlier cases help it decide.
4. Dangerous domains go to a **blocklist** that Pi-hole loads, and you get an e-mail. You review and tune it all in a web panel.

## Where it runs

Since v3.0.0 the parts can run in separate virtual machines on [Incus](https://linuxcontainers.org/incus/). This repository builds the machine, the VMs and the application.

```mermaid
flowchart LR
    net([Home network]) -->|DNS| dns
    away([Phone or laptop away from home]) -->|Tailscale| ts
    subgraph host["Incus host: Raspberry Pi 5 (arm64) or x86 mini PC (amd64)"]
        ts["<b>tailscale-gateway</b><br/>remote access"]
        dns["<b>dns-pihole-unbound</b><br/>Pi-hole, Unbound"]
        app["<b>cyber-sentinel-app</b><br/>n8n, PostgreSQL, web panel, Nginx"]
        vault["<b>hashicorp-vault</b><br/>secrets, reachable only inside the host"]
        ts --> dns
        ts --> app
        dns -->|query log| app
        app --> vault
    end
    host -->|every night| disk[("Second disk<br/>encrypted backup of the VMs")]
```

| | Split into VMs | Everything on one host |
|---|---|---|
| Runs on | Debian 13 with Incus, `amd64` or `arm64` | Debian with Docker, `amd64` or `arm64` |
| Step 1: the machine and its VMs | `INCUS_HOST=<host> infrastructure/deploy.sh` | not needed |
| Step 2: the application | `ansible-playbook 00_main.yml --limit <group>` | the same |

Preparation and details: [Quick Start](https://lukaszfd.github.io/cyber-sentinel/deployment/) and [Platforms and VMs](https://lukaszfd.github.io/cyber-sentinel/platforms/).

## Repository

| Folder | What is in it |
|---|---|
| [`infrastructure/`](infrastructure/README.md) | the Incus host and its VMs: OpenTofu, Ansible, Tailscale, HashiCorp Vault, nightly backup |
| [`ansible/`](ansible/) | deployment of the application, step by step in numbered playbooks |
| [`config/`](config/) | database schema, n8n workflows, web panel, Pi-hole and Unbound settings |
| [`docs/`](docs/) | source of the documentation site |

## Built with

![Incus](https://img.shields.io/badge/VMs-Incus-E95420?style=flat-square&logo=linuxcontainers&logoColor=white)
![OpenTofu](https://img.shields.io/badge/IaC-OpenTofu-FFDA18?style=flat-square&logo=opentofu&logoColor=black)
![Ansible](https://img.shields.io/badge/IaC-Ansible-EE0000?style=flat-square&logo=ansible&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)
![Debian](https://img.shields.io/badge/OS-Debian%2013-A81D33?style=flat-square&logo=debian&logoColor=white)
![Tailscale](https://img.shields.io/badge/Remote%20access-Tailscale-242424?style=flat-square&logo=tailscale&logoColor=white)
![HashiCorp Vault](https://img.shields.io/badge/Secrets-HashiCorp%20Vault-FFCA00?style=flat-square&logo=vault&logoColor=black)
![Nginx](https://img.shields.io/badge/Proxy-Nginx%20TLS-009639?style=flat-square&logo=nginx&logoColor=white)
![Pi-hole](https://img.shields.io/badge/DNS-Pi--hole-96060C?style=flat-square&logo=pihole&logoColor=white)
![Unbound](https://img.shields.io/badge/Resolver-Unbound-2E7D32?style=flat-square)
![n8n](https://img.shields.io/badge/Workflow-n8n-EA4B71?style=flat-square&logo=n8n&logoColor=white)
![Google Gemini](https://img.shields.io/badge/AI-Google%20Gemini-8E75B2?style=flat-square&logo=googlegemini&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL%2016-pgvector-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Python](https://img.shields.io/badge/Language-Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Architectures](https://img.shields.io/badge/arch-amd64%20%7C%20arm64-555555?style=flat-square)

## Related links

- **Blog:** [Cyber Security](https://lukaszfd.github.io/ICYB_PW/)
- **Security policy:** [supported versions and how to report a problem](https://lukaszfd.github.io/cyber-sentinel/security/)
- **License:** [LICENSE](LICENSE)

---
*Developed by Łukasz, focused on cyber security engineering.*
