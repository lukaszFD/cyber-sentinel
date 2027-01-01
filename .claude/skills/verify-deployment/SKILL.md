---
name: verify-deployment
description: Check a Cyber Sentinel deployment and record the evidence. Use after every deploy to dev or prod, before saying "works", "deployed" or "done", when the user asks "czy działa", and for the results table of a pull request or release.
---

# Verify a deployment

No claim without evidence. Everything here only reads.

1. Run the general check:

   ```bash
   ansible/tools/verify_deployment.sh dev --log <output of the ansible run>
   ```

   For **prod** give the command to the user (YubiKey) and work with what they paste or with the report file.
2. Run the acceptance test of each component the change touched:

   | Changed | Test in `ansible/tools/` |
   |---|---|
   | `config/postgres/*.sql` | `test_sql_migration.py`, and the test of the feature |
   | `config/n8n/workflows/`, prompts | the test of the feature; skill `prompt-change` for a prompt |
   | `config/ai_config_ui/` | `test_ui_*.sh`, one after another |
   | `images.yml` | `test_image_pins.sh`; Vault: `test_vault_version.sh dev --renew` |
   | Nginx, certificates, Vault | `test_tls_pki.sh`, `test_n8n_vault_token.sh` |
   | DNS | `test_dnssec.sh` |
   | `infrastructure/` | `infrastructure/tests/test_infrastructure.yml` |

   Never run two tests at once that import n8n workflows or change settings.
3. Read every line that is not PASS:
   - **FAIL**: find the cause. Do not raise a limit to make it pass.
   - **NOT RUN**: say why, and what stays unknown because of it. It is never a PASS.
4. Deploy again and check that nothing changes (idempotency).

## Report

The script writes `.tmp/verification/<date>-<environment>.md` with status, commit and evidence. The folder is git-ignored, because the repository is public. `reviewed_by` is filled in by the user, never by Claude.

What goes into the pull request (`## Tested`) or the release notes is the short version: one row per environment, with the numbers. The script replaces addresses, MACs and tokens; still read it for names of household devices and visited domains before pasting.

Status: **PASS** = every check passed. **PARTIAL** = none failed, but one was not run. **FAIL** = at least one failed; the change is not ready.
