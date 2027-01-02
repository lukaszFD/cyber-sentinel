# Technical decisions

Why the stack is built the way it is. Each page is one architecture decision record (ADR): the situation, what was decided, what follows from it and what else was considered.

An accepted record is not rewritten. When a decision changes, a new record replaces it, and the old one only gets the status "Superseded by".

| No. | Decision | Status | Decided |
|---|---|---|---|
| [0001](0001-plain-sql-instead-of-liquibase.md) | Plain SQL files instead of Liquibase | Accepted | 2026-09-07 |
| [0002](0002-queue-in-the-database.md) | A queue in the database instead of webhooks | Accepted | 2026-10-02 |
| [0003](0003-no-langfuse-for-now.md) | No Langfuse for now | Accepted | 2026-12-11 |
| [0004](0004-separate-vms-on-incus.md) | Separate VMs on Incus | Accepted | 2026-12-31 |
| [0005](0005-engram-hands-in-its-findings.md) | Sentinel Engram hands in its findings | Accepted | 2027-01-01 |
