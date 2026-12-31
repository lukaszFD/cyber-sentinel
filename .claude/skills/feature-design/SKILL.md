---
name: feature-design
description: Write a short design for a larger Cyber Sentinel feature before any code, and have it questioned with grill-me. Use for a new service, data source, schema or workflow, for anything that touches several components, or when the user asks for a plan or design. Not for a fix or a single setting.
---

# Feature design

The design lives in the GitHub issue, so it has a history and one place. No design files in the repository; a decision that later work must follow becomes a record in `docs/adr/` (skill `adr`).

1. Read the issue and the code it touches. Write down what the code already decides.
2. Draft the design in `.tmp/design/<issue>.md` (git-ignored), at most two screens:

   ```markdown
   ## Design

   **Status:** draft

   - **Problem and goal**: what is different for the user afterwards
   - **Scope / not in scope**
   - **Components**: which VM, playbook, workflow, table, page
   - **Data**: tables, size at prod volume, retention, personal data
   - **Threats**: one line per STRIDE item that applies; the others left out
   - **Cost and limits**: Gemini and VirusTotal calls a day, memory on the Raspberry Pi
   - **Test**: the check that fails today and passes afterwards
   - **Rollback**
   - **Open questions**
   ```

3. Run `grill-me` on the open questions. Add its result as **Decisions from review**, one line each: decision and reason.
4. Show the design to the user. Only the user makes it `approved`; until then no code. Then put it into the issue text below the goal.
5. When the work shows that the design was wrong, change the design first and say what changed.

The issue is public: no addresses, device names, visited domains, or details of an open weakness.
