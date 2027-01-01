# .db — database helpers

Postgres (`postgres_db`, `10.10.10.9:5432`) has no published port. These scripts open an SSH tunnel through the host, so a local client can reach it on `localhost`. Dev (`zima_app`) and prod (`rpi5_app`) both authenticate with the YubiKey. The addresses come from `ansible/host_vars/<host>/local.yml`.

| Folder | For | YubiKey PKCS#11 module |
|---|---|---|
| `linux/` | Linux Mint workstation | `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` |
| `mac/` | Mac mini | `/opt/homebrew/lib/opensc-pkcs11.so` (or the key already in ssh-agent via `yk`) |

```bash
.db/mac/db_dev.sh       # dev  -> localhost:5432
.db/mac/db_prod.sh      # prod -> localhost:5433 on Mac (5432 on Linux), SELECT only
```

Connection: database `cyber_intelligence`, user `hunter` (`postgres_user`, the app role n8n uses), password `vault_postgres_password` from `ansible/host_vars/<zima_app|rpi5_app>/vault.yml`. The superuser is `postgres` with `vault_postgres_root_password` — use it only on dev, when the app role is not enough.

**pgAdmin (Mac):** Tools → Import/Export Servers → Import → `.db/mac/pgadmin-servers.json`. This adds DEV (5432) and PROD (5433, red, read-only) under the *Cyber Sentinel* group. Start the matching tunnel before connecting.

SQL (shared): `db_inventory_check.sql` (inventory, safe on prod), `reset_ai_verdicts.sql` (re-queues AI verdicts, dev only).

Prompt evaluation (read-only, safe on prod; with a tunnel open: `psql -X -h localhost -p 5433 -U hunter -d cyber_intelligence -f .db/<file>`):

| File | Answers |
|---|---|
| `eval_prompt_versions.sql` | per prompt version: number of verdicts, AI errors, how often the AI raised or lowered the rule score, distribution of the final score |
| `eval_recon_vs_ai.sql` | how often Deep Recon confirms or contradicts the main AI verdict, and which verdicts it contradicts |
