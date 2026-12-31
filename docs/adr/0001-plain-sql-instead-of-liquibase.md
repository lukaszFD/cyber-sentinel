# 0001: Plain SQL files instead of Liquibase

**Status:** Accepted · **Decided:** 2026-09-07, with the move from MySQL to PostgreSQL · **Recorded:** 2026-12-31

## Context

The first database was MySQL. Schema versions with Liquibase were built on a separate branch and worked only with that schema. The move to PostgreSQL brought partitions, `pg_cron` jobs, functions and role grants, and the Liquibase work was never adapted.

## Decision

The schema stays in plain SQL files under `config/postgres/`, run by Ansible in a fixed order. Every file can run again on a database that already has data: `CREATE … IF NOT EXISTS`, `CREATE OR REPLACE`, `ADD COLUMN IF NOT EXISTS`, `ON CONFLICT DO NOTHING`.

## Consequences

- A new installation and an upgrade are the same command, and a second run changes nothing.
- There is no Java, no change log table and no extra tool to keep up to date.
- Nobody writes a rollback for us. A change that removes or rewrites data needs its own upgrade step in the release notes, and a backup first.
- The rule only holds when it is tested, so CI starts with an empty database and runs all files twice.

## Alternatives

- **Liquibase:** ordered changes with rollbacks, but a second description of the same schema and one more dependency for a single database.
- **Numbered migrations without a tool:** simple, but the current shape of a table is then spread over many files.
