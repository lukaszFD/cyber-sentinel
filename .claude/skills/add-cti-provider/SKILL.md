---
name: add-cti-provider
description: Add a new threat-intelligence source (API or feed) to Cyber Sentinel end to end — Vault secret, Postgres settings and provider row, n8n workflow, AI prompt, AI Config UI, docs. Use when the user wants to integrate a new CTI provider or enrichment source (like Shodan InternetDB, urlscan.io, ThreatFox, URLhaus, RDAP, crt.sh).
---

# Add a CTI provider

Reference implementation: PR #28 (`306c111`, Shodan InternetDB + urlscan.io search). Read its diff for the touched files before starting:

```bash
git show 306c111 --stat
```

## 0. Decide first (grill if unclear)

Start from the GitHub issue (or create it: `type:feature`, `area:n8n`, milestone, parent epic) and work on a branch `YYYYMMDD_<english_name>` (e.g. `20261126_shodan_host`).


Run `grill-me` style questions for anything not stated:
- Main workflow (per observable) or a separate workflow (like *Deep Recon*)?
- **Context only, or does it change the score?** Default is context only (VirusTotal decides; others confirm or add context). If the user wants it in the score, the change to `compute_threat_score()` is part of this task — show the rule change and its effect on existing verdicts before writing it.
- API key needed? Free-tier quota (per day / per minute)? What happens when it runs out?
- Which observables: every one, or only above the VirusTotal gate (`vt_gate_min_malicious`)?

## 1. Secret (skip if no key)

- `ansible/host_vars/*/vault.yml.example` (every host) and the vault example in `docs/secrets-and-tls.md`: add `vault_<provider>_api_key: ''` with a comment on what it is for. The user adds the real value to every `host_vars/<host>/vault.yml`.
- `ansible/06_1_initialize_provision_vault.yml`: n8n never gets the key, `egress` adds it: a path `<provider>/api-key` in `n8n_key_paths` (Vault then holds the placeholder), the host in `KEYS` of `config/egress/rules.py`, `EGRESS_KEY_<PROVIDER>` in the compose file and `ansible/templates/env.j2`, and the variable in `required_vars_app` of `01_setup_secrets.yml`.
- Never write the real key anywhere in the repo, an issue or a PR. To use a key in a one-off check, read it inside an Ansible task with `no_log: true` and print only the result.

## 2. Database (`config/postgres/`)

Follow the `db-schema-change` skill. Typically:
- `db_deployment.sql`: provider row in `cyber_sentinel.dic_source_providers` (`ON CONFLICT (name) DO NOTHING`).
- `db_ai_pipeline.sql`: a new `SECTION 7x` with:
  - **every** switch and limit as an `ai_settings` row (`<provider>_enabled`, days, daily limit, …) — no constants in the workflow;
  - storage for the results if they are kept (column or table, idempotent);
  - a new prompt version in `prompt_templates` (`is_active = FALSE`) that describes `evidence.<provider>`, its `no_data` status, and how much weight it carries.
- Bump `Version:` in the file header and list the new section.

## 3. n8n workflow (`config/n8n/workflows/`)

- Small change (parameters, one HTTP node, prompt text): edit the exported JSON directly. Keep node IDs/positions consistent; credentials stay as references, never inline.
- n8n has no direct internet: add the host with its methods and path to the seed of `egress_rules` in `db_ai_pipeline.sql` (04.3), and to `PROVIDERS` in `config/egress/rules.py`, with the same name as in `api_call_log` (04.1, 04.2). Without it the request ends in HTTP 403 `egress denied`.
- New branch or several nodes: describe the nodes (type, inputs, outputs, error handling) and let the user build them in the UI and export; then review the export.
- Either way check: reads the key from Vault, respects the `ai_settings` switch, handles timeout / rate-limit / empty result as `status: "no_data"` or `"error"` without failing the run, and the result is added to the agent's `evidence` and the e-mail.

## 4. AI Config UI (`config/ai_config_ui/app.py`)

Add each new `ai_settings` key to the settings dict, in the existing style: `min`, `max`, `integer`, `stage`, `switch` (for 0/1), plain-language `label`, `what`, `raise`, `lower`. Mention quota and whether it changes the score. Update `INTEGRATION.md` if the integration contract changed.

## 5. Docs

`docs/ai-pipeline.md` (what the source adds and when it is called), `docs/database.md` (new settings/tables), `docs/architecture.md` and `docs/assets/cyber_sentinel_flow.svg` if the flow changed. Release notes are done by `release-docs`.

## 6. Test on dev

> **⚠️ NOTHING IS "READY", "DONE" OR "WORKING" UNTIL ITS TESTS HAVE PASSED ON DEV (`vm-zima`) — ALWAYS.** Local-only, CI-only or "the code looks right" is NOT ready. If dev cannot be tested (the ZimaBoard is off, no YubiKey), the change is NOT READY: say so and why.

- **Report every deploy/test with a results table:** one row for dev (plus prod, GitHub CI, local when they apply) — tested yes/no, what ran (test, playbooks, commit), baseline result, after result. An environment that was not tested still gets its row with the reason.


- Reliable test first (CLAUDE.md → *Testing*): define a reproducible check with a concrete pass/fail criterion, run it on the old version as a baseline (it must fail or show the gap), then on dev after the change; both results go into the PR's `## Tested` section. Deploy only a committed tree without foreign changes. Typical test: a known-bad and a known-clean indicator through the workflow — the provider's `evidence.<provider>` row/status before (absent) and after (present, `no_data` handled), with e-mail alerts and auto-block off on dev for the run.
- Claude may run on dev: `cd ansible && ansible-playbook -i hosts.ini 04_3_db_postgres.yml --limit vm-zima` (plus `06_1_…`, `04_5_ai_config_editor.yml`, `04_6_post_config.yml` as needed). Dev is the ZimaBoard: SSH needs the user's YubiKey, like prod (`ssh-add -l` must list the PIV key; if not, ask the user to run `yk`). The n8n workflows on dev are unpublished, so that dev and prod do not both send e-mails and use up the API quotas: publish one only for the test and unpublish it afterwards.
- Run the SQL twice to prove idempotency (see `db-schema-change`), and time any new view over `dns_queries` on prod data (read-only).
- On dev the new prompt version may be activated for testing; on prod it stays an inactive draft.
- Prod (`rpi5-prod`): never run. Give the user the exact commands.

## Done when

Issue linked (`Closes #N`), secret provisioned, settings in DB and UI, workflow handles all failure modes, prompt draft written, docs updated, the baseline and after test results on dev recorded in the PR, and the list of manual steps (n8n import/publish, prompt activation, vault.yml value) is written down for the release notes.
