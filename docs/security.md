--8<-- "SECURITY.md"

## Automated scanning

Every pull request and the `main` branch are checked by GitHub workflows. Results are on the [Security tab](https://github.com/lukaszFD/cyber-sentinel/security/code-scanning).

| Workflow | What it checks | When |
|---|---|---|
| CodeQL | Python, JavaScript and the workflows themselves | PR, `main`, weekly |
| Trivy (`trivy.yml`) | the repository: dependencies, Dockerfiles, Ansible and compose misconfiguration | PR, `main`, weekly |
| Trivy image scan (`trivy-images.yml`) | the images that actually run: every `cs_images` entry of `images.yml` by digest, for `linux/arm64` like prod, plus the three images compose builds (`postgres_db`, `ai-config-ui`, `dns_log_processor`). Each image has its own code scanning category, `trivy-image/<name>`. Only HIGH and CRITICAL findings with a fix available are reported. | weekly, and on a change to `images.yml`, a Dockerfile or a requirements file |
| Dependency review | fails a PR that adds a dependency with a known HIGH or CRITICAL vulnerability, and comments a summary | PR |
| zizmor | security of the GitHub workflows: template injection, permissions, unpinned actions | PR (`.github/`), `main` |
| OpenSSF Scorecard | supply-chain posture | `main`, weekly |
| Lint (`lint.yml`) | [pre-commit](deployment.md#checks-before-a-commit): secrets, shell scripts, YAML and Dockerfiles block a PR; Ansible and SQL style are only reported | every PR, `main` |
| SQL migration test (`ci.yml`) | the schema scripts on a clean database and again on an existing one | every PR, `main` |
| Security alerts to issues | groups the open alerts into issues, one per image or per rule, and closes an issue when its alerts are gone | daily |
| Renovate (`renovate.json`) | newer stable versions of the images in `images.yml`, with the digest; the Trivy image scan runs on the pull request | weekly |
| Dependabot | version and security updates: pip (`config/ai_config_ui`, `ansible/tools`), the base images of the self-built services, GitHub Actions | weekly |

All actions are pinned by commit SHA, and every workflow is read-only by default, with write access granted per job. Container images used by the stack are pinned by digest in `ansible/group_vars/all/images.yml`. Dependabot does not read that file, Renovate does. Nothing is merged automatically.

Two parts need a one-time step by the owner of the repository: installing the [Renovate app](https://github.com/apps/renovate) for it, and, for Dependabot and secret scanning alerts in the issues, a fine-grained token in the secret `SECURITY_ALERTS_TOKEN` (read access to these two kinds of alerts, this repository only). Without the token only code scanning alerts become issues.

A deploy has its own gate: [checks before a deploy](deployment.md#checks-before-a-deploy).
