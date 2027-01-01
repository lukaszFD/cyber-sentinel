---
name: adr
description: Write an architecture decision record in docs/adr when a design decision is made or replaced — a new service or tool, a dropped one, a change of where data lives or who may access it. Use when the user decides between alternatives, asks "why did we do it this way", or wants a decision written down.
---

# Architecture decision record

One decision = one page `docs/adr/NNNN-<short-title>.md`, next free number.

## When

- Yes: a service or tool added or dropped, a new place for data or secrets, a border between machines or roles, a rule that later work must follow.
- No: a bug fix, a setting, a version bump, a choice that one commit can turn back.

## How

1. Read `docs/adr/index.md`. If the topic has a record, the new one replaces it.
2. Take the reasons from the issue, the PR and what the user said. Do not make up reasons or numbers: ask once when the real reason is unknown.
3. Write the page, at most one screen, in plain English (B1):

   ```markdown
   # NNNN: <decision in a few words>

   **Status:** Accepted · **Decided:** YYYY-MM-DD · **Recorded:** YYYY-MM-DD

   ## Context
   ## Decision
   ## Consequences
   ## Alternatives
   ```

   *Consequences* names the drawbacks too. *Alternatives* says in one line each why it lost.
4. Add a row to `docs/adr/index.md` and a line to `nav` in `mkdocs.yml`.
5. An accepted record is never rewritten. When it is replaced, only its status changes to `Superseded by [NNNN](NNNN-….md)`.
6. Build the docs in strict mode. The page is public: no addresses, host names, rules of the firewall or details of an open weakness.
