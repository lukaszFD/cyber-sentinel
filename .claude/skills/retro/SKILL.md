---
name: retro
description: After a Cyber Sentinel task is closed, find what Claude did wrong or had to repeat and propose rules for CLAUDE.md or a skill. Use when the user says "retro" or "wyciągnij wnioski", or offer it once after a large task. Never writes anything the user has not accepted.
---

# Retro

1. Take one closed task. Read its issue, pull request with review comments, commits and this conversation.
2. List what cost time: a correction by the user, a step done twice, a test that passed although the thing was broken, a wrong assumption, a failed deploy. Each with its evidence (commit, comment, output). No evidence, no item.
3. Look for the cause and check whether a rule for it exists. A rule that exists and was not followed needs a better place or a check, not a second rule.
4. Propose at most **five** items, the most expensive first:

   | What happened | Evidence | Proposal | Where |
   |---|---|---|---|

   Prefer in this order: a test or lint that catches it, a change of a skill, a line in `CLAUDE.md`. `CLAUDE.md` is read in every session, so a line there must pay for itself.
5. Ask the user to accept, change or drop **each** item. Write only the accepted ones, in their own commit, and delete the rule they replace.

Nothing found is a valid result. Do not praise, and do not blame the user.
