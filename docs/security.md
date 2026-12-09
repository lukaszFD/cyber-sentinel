# Security Policy

## Supported Versions

Security fixes are provided only for the current major version:

| Version | Status |
|---------|--------|
| 2.x (2.0, 2.1, 2.2, 2.3, 2.4, 2.5) | ✅ Supported — latest: 2.5.0 |
| 1.x (including 1.0.2-rc1, 1.0.3) | ❌ Not supported — upgrade to 2.0 |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a security vulnerability within this project, please help us protect the network by reporting it responsibly.

### How to report

**Preferred:** Use GitHub's built-in **Private Vulnerability Reporting** — click the **"Report a vulnerability"** button on the [Security tab](https://github.com/lukaszFD/cyber-sentinel/security) of this repository. This keeps the report confidential and tracked within GitHub.

**Alternative:** Reach out directly via **LinkedIn private message**:

**Profile:** [linkedin](https://www.linkedin.com/in/lukaszfd84)

When sending a message, please start with the subject: **"SECURITY VULNERABILITY REPORT - CYBER SENTINEL"**.

### What to include

1. Type of issue (e.g., SQL injection, logic error, unauthorized access).
2. Full description of the vulnerability.
3. Potential impact of the vulnerability on the local environment.

### Our Commitment

If you report a vulnerability, I commit to the following:

1. **Acknowledgment**: I will acknowledge receipt within **48 hours**.
2. **Investigation**: I will provide a detailed response and a planned fix within **7–10 business days**.
## Automated scanning

Every pull request and the `main` branch are checked by GitHub workflows. Results are on the [Security tab](https://github.com/lukaszFD/cyber-sentinel/security/code-scanning).

| Workflow | What it checks | When |
|---|---|---|
| CodeQL | Python, JavaScript and the workflows themselves | PR, `main`, weekly |
| Trivy (`trivy.yml`) | the repository: dependencies, Dockerfiles, Ansible and compose misconfiguration | PR, `main`, weekly |
| Trivy image scan (`trivy-images.yml`) | the images that actually run: every `cs_images` entry of `images.yml` by digest, for `linux/arm64` like prod, plus the four images compose builds (`postgres_db`, `ai-config-ui`, `dns_log_processor`, `sandbox_log_processor`). Each image has its own code scanning category, `trivy-image/<name>`. Only HIGH and CRITICAL findings with a fix available are reported. | weekly, and on a change to `images.yml`, a Dockerfile or a requirements file |
| Dependency review | fails a PR that adds a dependency with a known HIGH or CRITICAL vulnerability, and comments a summary | PR |
| zizmor | security of the GitHub workflows: template injection, permissions, unpinned actions | PR (`.github/`), `main` |
| OpenSSF Scorecard | supply-chain posture | `main`, weekly |
| SQL migration test (`ci.yml`) | the schema scripts on a clean database and again on an existing one | every PR, `main` |
| Dependabot | version and security updates: pip (`config/ai_config_ui`, `ansible/tools`), the base images of the self-built services, GitHub Actions | weekly |

All actions are pinned by commit SHA, and every workflow is read-only by default, with write access granted per job. Container images used by the stack are pinned by digest in `ansible/group_vars/all/images.yml`. Dependabot does not read that file; Renovate is planned for it (#68).
