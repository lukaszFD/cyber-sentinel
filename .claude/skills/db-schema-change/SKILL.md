---
name: db-schema-change
description: Change the Cyber Sentinel PostgreSQL schema or seed data (tables, views, functions, ai_settings, prompt versions, partitioning) in an idempotent, upgrade-safe way and test it on the dev database. Use for any edit under config/postgres/ or SQL in .db/.
---

# Database schema change

## Files and order

Rendered by Ansible (Jinja2: `{{ postgres_user }}`, `{{ ai_config_db_user }}`, `{{ sandbox_db_user }}`) and run on `cyber_intelligence`:

Playbook `04_3_db_postgres.yml`, in this order:

1. `db_deployment.sql` — schema `cyber_sentinel` (CTI tables, dictionaries, views). Then `db_dns_log_role.sql` — the login of `dns_log_processor`.
2. `db_partitioning_retention.sql` — partitions + pg_cron retention; every partitioned table is listed in `partitioned_tables()`.
3. `db_ai_pipeline.sql` — schema `cyber_sentinel_ai` (settings, prompts, queue, budget, Deep Recon).
4. `db_blocklists.sql` — own blocklists (entries, AI queue, render, publish log).
5. `db_sandbox.sql` — schema `cyber_sentinel_sandbox` (sandbox events, observables, checks; ingest role without login).

Playbook `04_5_ai_config_editor.yml`: `db_ai_config_editor.sql` — AI Config UI role, grants, change log. **Run 04.5 after every 04.3**: 04.3 re-grants table privileges that 04.5 narrows again.

Put the change in the file that owns the object. In `db_ai_pipeline.sql` add a new numbered `SECTION` instead of scattering edits. A later file may read objects of an earlier one; a reference the other way (e.g. `db_blocklists.sql` reading the sandbox schema) must be inside PL/pgSQL guarded by `to_regclass(...) IS NOT NULL`.

## Rules

- **Idempotent, always.** `CREATE … IF NOT EXISTS`, `CREATE OR REPLACE` for views/functions, `ALTER TABLE … ADD COLUMN IF NOT EXISTS`, `INSERT … ON CONFLICT DO NOTHING` (or `WHERE NOT EXISTS`). Role creation inside `DO $$ … IF NOT EXISTS (pg_roles) …`.
- **No data loss on upgrade.** No `DROP TABLE`, no destructive `ALTER TYPE` on existing installs. If something must go, ask the user and write the upgrade step into the release notes.
- Partitioned tables: the partition key must be in the PK at `CREATE TABLE` time — see the comment in `db_deployment.sql`.
- Settings are data: new switch/limit = `ai_settings` row with a description, plus the matching entry in `config/ai_config_ui/app.py`.
- Prompts: new version = new row with `is_active = FALSE`; never edit or deactivate the active one in SQL (unique index allows one active).
- Do not break the views or the n8n queries; grep `config/n8n/workflows/` and `config/ai_config_ui/` for any column you rename.
- Grants: n8n role and `ai_config_db_user` need explicit grants on new objects.
- Bump `Version:` in the file header and describe the new section there.
- **Performance at prod volume.** `dns_queries` holds ~750k rows a week on prod, dev only a few thousand — a view that is instant on dev can take a minute on prod. When a view groups raw rows and then filters with a function (`is_allowlisted()`, `blocklist_is_protected()`, `NOT EXISTS`), write the grouping CTE `AS MATERIALIZED`: otherwise the planner pushes the filter below `GROUP BY` and runs it per raw row (v2.5.0: 51 s → 4 s). The UI role has `statement_timeout = 15s`; the n8n queue runs every minute.
- Functions with side effects (`claim_*`, `record_*`, `*_sync_*`) are tested inside `BEGIN … ROLLBACK`, never called bare on a shared database.

## Test on dev

> **⚠️ NOTHING IS "READY", "DONE" OR "WORKING" UNTIL ITS TESTS HAVE PASSED ON DEV (`vm-zima`) — ALWAYS.** Local-only, CI-only or "the code looks right" is NOT ready. If dev cannot be tested (the ZimaBoard is off, no YubiKey), the change is NOT READY: say so and why.

- **Report every deploy/test with a results table:** one row for dev (plus prod, GitHub CI, local when they apply) — tested yes/no, what ran (test, playbooks, commit), baseline result, after result. An environment that was not tested still gets its row with the reason.


Database access (or `ssh hunter@<host> 'docker exec -i postgres_db sh -c "psql -U \$POSTGRES_USER -d cyber_intelligence -X"' < file.sql`):
- **Dev:** full. Tunnel with `.db/mac/pg_tunnel.sh dev` (on Linux `.db/linux/pg_tunnel.sh dev`) (run in background; it goes to `zima_app`, the VM with Postgres, and needs the YubiKey in the agent — if `ssh-add -l` does not list it, ask the user to run `yk`) and use `psql -h localhost -p 5432 -d cyber_intelligence`. Or deploy with `cd ansible && ansible-playbook -i hosts.ini 04_3_db_postgres.yml --limit vm-zima`. Dev is not restored from a backup: take a `pg_dump` before a test that changes or deletes existing rows, and ask before wiping the database.
- **Prod:** read-only. Only `SELECT` (e.g. `.db/db_inventory_check.sql`) through `.db/mac/pg_tunnel.sh prod` (Mac: localhost:5433; Linux: 5432). No DDL, no DML, no deploy. Timing a changed view on prod data is allowed: run the new query text as a plain `SELECT` (`\timing`, `EXPLAIN ANALYZE`) before shipping it.

Checks (CLAUDE.md → *Testing*: define them before the change, run them on the old schema as a baseline, then on dev; results in the PR's `## Tested`):
0. Baseline: the query/check that shows the gap on the current schema (missing object, wrong result, slow plan) — saved, so the same text is re-run after.
1. Run the playbook (or the rendered scripts) **twice** on dev; the second run must succeed with no changes or errors. CI does the same on every PR (`SQL migration test`, `ansible/tools/test_sql_migration.py`: clean DB, then re-run). A new Jinja2 variable in the SQL must be added to its `TEST_VARS`, or the render fails.
2. Run `.db/db_inventory_check.sql` and compare object counts with before.
3. Exercise the change: query the new view/function, call `setting('<key>')`, confirm grants by connecting as the app role (and as `ai_config_editor` with its 15 s timeout for anything the UI reads).
4. Views over `dns_queries` / `url_events`: time the query on prod data (read-only, see above).
5. If verdict logic changed, `.db/reset_ai_verdicts.sql` can re-queue on dev — never on prod.

## Done when

SQL is idempotent (proved by two runs), baseline and after results on dev in the PR, header version bumped, UI/n8n consumers updated, `docs/database.md` updated, and the upgrade commands for prod are ready for `release-docs`.
