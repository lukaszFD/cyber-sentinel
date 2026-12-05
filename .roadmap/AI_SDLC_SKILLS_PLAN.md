# AI SDLC — skills plan for Cyber Sentinel

Input document for creating Claude Code skills in `.claude/skills/`.
Status: draft, to be analysed and refined before implementation.

## Goal

Every stage of a feature leaves a versioned file that the next stage builds on:

```
design.md → (grill-me) → approved → tasks.md → code + tests → patch handover
→ deploy dev → verification report → deploy prod → verification report → retro
```

One feature slug (e.g. `deep-recon-shodan`) links design, tasks, commits, tests and verification reports.

## Global rules (all skills)

- Claude never commits or pushes. Łukasz reviews and commits.
- No refactoring without explicit permission. Issues are reported as observations first.
- No claim like "works", "deployed" or "fixed" without evidence (see `verify-deployment`).
- The repo is public. Files written by skills contain no IPs, MACs, secrets, tokens or real household DNS queries.
- Nothing from these skills goes into `docs/` (MkDocs would publish it).
- Replies in Polish. Files, code comments and skill content in English.
- Concise, human-written content. No padding, no marketing language.

## Folder layout (open decision)

**Option A — one folder per feature (proposed)**

```
features/<slug>/
  design.md
  tasks.md
  verification/
    2026-12-05_dev_vm.md
    2026-12-06_rpi5-prod.md
docs/adr/NNNN-<title>.md
```

**Option B — split by type**

```
design/<slug>.md
verification/<YYYY>/<YYYY-MM-DD>_<slug>_<host>.md
docs/adr/NNNN-<title>.md
```

Option A keeps the whole trail of a feature in one place. Option B is easier to browse by type.

---

## Skills by SDLC phase

Priority: **P1** = build first, **P2** = next, **P3** = later.

### 1. Plan & design

#### `feature-design` (P1)
- **Trigger:** a new feature, a bigger change, "zaprojektuj", "design".
- **Output:** `design.md` with status `draft` → `approved` (only Łukasz sets `approved`).
- **Rule:** no implementation code until the design is `approved`.
- **design.md sections:**
  1. Problem and goal
  2. Scope / non-goals
  3. Affected components (DB, n8n workflows, compose, Ansible, ai-config-ui, Vault, nginx)
  4. Data model changes (SQL files, partitions, FKs)
  5. Short STRIDE (only threats that apply)
  6. Cost / limits: Gemini quota, VirusTotal 500/day, RAM on the Pi
  7. Test plan (refers to `test-plan`)
  8. Verification plan: which checks prove it works on dev and prod
  9. Rollback
  10. Open questions
- **Front matter:** `feature`, `status`, `created`, `approved_by`, `approved_on`, `related_adr`.

#### `grill-me` (P1)
- **Trigger:** a design in `draft`, "grill me", "przesłuchaj design".
- **Action:** asks hard questions one by one: gaps, edge cases, failure modes, cost, security, interaction with existing workflows. Doesn't propose solutions until asked.
- **Output:** answers appended to `design.md` under "Decisions from review".

#### `adr` (P2)
- **Trigger:** an architectural choice made in a design or chat (e.g. status queue instead of webhooks, removing passive_dns).
- **Output:** `docs/adr/NNNN-<title>.md` with Context / Decision / Consequences / Alternatives.
- **Rule:** an ADR is never edited after acceptance. A new decision supersedes it with a new ADR.

### 2. Implementation

#### `implementation-plan` (P2)
- **Trigger:** design `approved`.
- **Output:** `tasks.md`, small steps in order. Each step has the files it touches and the test or check that proves it.
- **Rule:** one step = one reviewable patch.

#### `patch-handover` (P1)
- **Trigger:** end of every code change.
- **Output:**
  - git patch file(s), numbered when there is more than one
  - zip of the changed files as fallback
  - install steps: download to `~/Pobrane`, then `git apply --check` and `git apply` in `~/IdeaProjects/cyber-sentinel`
  - after that: which playbooks to run (in order), what to import into n8n, what to set in AI Config UI
- **Rules:** hand over only files reworked in this step. Files with incidental edits wait for their own step. Never push.

#### Convention skills (P2)
- **`sql-migration`:** numbered SQL files, idempotent (`IF NOT EXISTS`), partitions declared at `CREATE TABLE`, FKs only where the target isn't partitioned, rollback SQL noted.
- **`n8n-workflow-change`:** workflow JSON in the repo, no credentials in JSON, check `versionId` and node names, import steps, and keep deterministic logic in Code nodes testable.
- **`ansible-task`:** task names follow `[NN.S.T]`, playbooks work on both Linux and macOS controllers, no IPs in the repo (ansible-vault).

### 3. Testing

#### `test-plan` (P2)
- **Trigger:** design approved, or a code change without tests.
- **Scope:**
  - **unit:** `dns_log_processor` parsing with `pihole.log` fixtures, ai-config-ui validation (pytest, mocked DB), scoring logic (vitest), pgTAP
  - **integration:** compose test stack (postgres+pgvector, ai-config-ui, n8n, Vault `-dev`), queue row → workflow → status → `threat_indicators`
  - **smoke:** test domain through the full pipeline on `dev_vm`
- **Rule:** don't chase coverage %. Test what can break.

#### `llm-eval` / `prompt-change` (P2)
- **Trigger:** any change to a prompt, scoring policy or Gemini model.
- **Checks:**
  - JSON schema contract (score 1–5, EN + PL text, rationale present)
  - golden set of ~30 domains with expected score ranges
  - comparison with the previous prompt version
- **Output:** results table in `features/<slug>/` (or with the verification report).
- **Link:** the prompt-evaluation / Langfuse idea.

### 4. Review

#### `security-review` / Definition of Done (P2)
- **Trigger:** before handover, or "review".
- **Checklist:**
  - matches the approved design
  - gitleaks clean, no secrets or IPs
  - images pinned by digest, Trivy has no new exploitable CVEs
  - tests added or updated
  - docs updated where needed
  - rollback known
- **Output:** checklist with PASS/FAIL in the reply. Issues are listed, not fixed automatically.

### 5. Release & deploy

#### `deploy-plan` (P3)
- **Trigger:** feature ready for deployment.
- **Flow:** dev deploy → `verify-deployment` → `--check --diff` against prod → prod deploy (Łukasz, YubiKey) → `verify-deployment`.
- **Output:** exact command list per host, plus rollback commands.

#### `release-notes` (P3)
- **Trigger:** preparing a release.
- **Output:** SemVer suggestion, CHANGELOG entry and the text for the GitHub Release (published manually), linking verification reports.

### 6. Verification

#### `verify-deployment` (P1)
- **Trigger:** after a deploy to `dev_vm` / `rpi5-prod` and after tests. Must run before saying something works.
- **Rules:**
  - every PASS needs a command and its trimmed output
  - a check that couldn't run is `NOT RUN` with a reason, never guessed
  - checks are read-only: no restarts or fixes while verifying
  - scope = baseline + components touched by the diff
  - prod commands that need the YubiKey: Claude prepares them, Łukasz runs them and pastes the output
- **Status:**
  - `PASS`: all checks pass
  - `FAIL`: any check fails
  - `PARTIAL`: nothing fails, but at least one check is NOT RUN
- **Check catalog** (separate `checks.md` in the skill; container names to fill in):

  | Area | Check | Expected |
  |---|---|---|
  | Baseline | Ansible recap | `failed=0 unreachable=0` |
  | Baseline | `docker ps` | all up, `(healthy)` where defined |
  | Baseline | exited / restarting containers | none unexpected |
  | Baseline | `RestartCount` | 0 or stable |
  | Baseline | logs last 10 min (`error\|fatal\|panic`) | nothing new |
  | Baseline | `docker compose images` | matches compose digests |
  | Baseline | `df -h /`, `free -m` | disk < 85% |
  | Tests | test command summary line | e.g. `42 passed` |
  | Postgres | `pg_isready`, new objects exist, current partition, rows in last 10 min | ok |
  | DNS smoke | `dig` test domain → `dns_queries` → queue final status → `threat_indicators` | full path |
  | n8n | `/healthz`, active workflows, error executions since deploy | 200, listed, 0 |
  | ai-config-ui | HTTP via nginx, config round-trip to DB | 200/302, same value |
  | Vault | `vault status` | `Sealed false` (never read secrets) |
  | Nginx/TLS | `curl -sI`, cert end date | 200/302, > 14 days |
  | Pi-hole/Unbound | status, resolve, block test, Unbound query | ok, `0.0.0.0` for blocked |
  | LLM | last analysis output | valid JSON, score 1–5, no 429 |

- **Reply block** (in Polish, at the end of every reply after a deploy or tests):

  ```
  ### Weryfikacja — <feature> @ <short-sha> na <host>
  Status: PASS | PARTIAL | FAIL
  | Check | Wynik | Dowód |
  |---|---|---|
  Raport: <path to report>
  Niezweryfikowane: <list or "brak">
  ```

  If the status isn't PASS, the reply opens with what is broken or missing.

#### `verification-report` (P1)
- **Trigger:** after `verify-deployment`.
- **Output:** one Markdown file per verification run (path depends on the layout decision).
- **Front matter:** `feature`, `date`, `commit`, `tag`, `branch`, `host`, `status`, `verified_by: claude`, `reviewed_by`, `reviewed_on`, `supersedes`, `related` (design / ADR / issue).
- **Body:** summary table → one section per check (command, trimmed output up to ~20 lines, expected, result) → not run + reasons → open issues → rollback notes.
- **Versioning:**
  - a committed report is never edited; a re-run gets a new file (`_r2`) with `supersedes`
  - a row is added to the index `README.md`, newest first
- **Review:** Claude writes with `reviewed_by: ""`. Łukasz reviews, fills it in and commits. Suggested message: `docs(verification): <feature> on <host> — <STATUS>`.
- **Redaction:** before saving, replace IPs/MACs with host aliases, strip tokens, keys, cookies and secret values, and keep only the test domain. If gitleaks is available, run `gitleaks detect --no-git --source <dir>`.

### 7. Operate & learn

#### `incident-runbook` / `postmortem` (P3)
- **Trigger:** a prod failure.
- **Output:** timeline, impact, root cause, fix and follow-ups. No blame, facts only.

#### `docs-update` (P3)
- **Trigger:** a feature has been verified on prod.
- **Output:** a concise MkDocs update. Avoid over-linking and leave out internal details.

#### `retro` / `lessons-learned` (P2)
- **Trigger:** a feature is closed.
- **Output:** a short list of what Claude did wrong or what had to be repeated, proposed as additions to CLAUDE.md or skills. Łukasz accepts them before anything is written.

---

## CLAUDE.md snippet (proposal)

```markdown
## Definition of Done
A change is done only when:
1. design.md is approved (for features),
2. tests pass,
3. it is deployed and verified with `verify-deployment`,
4. a verification report exists and was reviewed by Łukasz.
Never claim something works without a verification report.
Never commit or push.
```

## Open decisions

1. Folder layout: Option A (`features/<slug>/`) or Option B (split by type).
2. Should verification reports be committed for every dev deploy, or only for prod and selected dev runs?
3. Real container names for `checks.md`.
4. Test domain for the DNS smoke test, and a known-blocked domain for the block test.
5. Where `llm-eval` results live: in the feature folder or a separate `evals/` directory.

## Suggested build order

1. `feature-design` + `grill-me`
2. `patch-handover`
3. `verify-deployment` + `verification-report`
4. `test-plan`, `llm-eval`, `security-review`
5. convention skills, `implementation-plan`, `adr`, `retro`
6. `deploy-plan`, `release-notes`, `docs-update`, `incident-runbook`
