# 0002: A queue in the database instead of webhooks

**Status:** Accepted · **Decided:** 2026-10-02, the claim with a budget added on 2026-10-26 · **Recorded:** 2026-12-31

## Context

Domains come in bursts, one page can cause dozens of DNS queries. The free VirusTotal key allows 4 calls a minute and 500 a day. A webhook would start one n8n run for each domain, and a run that fails or meets a used-up limit would lose it.

## Decision

The log processor only writes DNS queries to PostgreSQL. A view lists what still needs a verdict, and the n8n workflow, started by a schedule every minute, asks the function `claim_next_observable()` for one item. The function checks the budget and marks the item as taken in one step, under a lock.

## Consequences

- Nothing is lost when n8n, the internet or an API is down. The work waits in the table.
- Two runs at the same time cannot take the same domain or go over the limit.
- The order and the limits are data, so they can be changed in the panel.
- A verdict comes minutes after the visit, not at once. The pipeline informs and blocks the next visit, it does not stop the first one.
- Deep Recon and the blocklist check use the same pattern.

## Alternatives

- **Webhook for each domain:** faster, but no memory of failed work and no control of the limits.
- **A message broker (RabbitMQ, Redis):** made for this, but one more service on a small machine for a few items a minute.
