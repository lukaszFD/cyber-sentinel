Closes #

## What
<!-- What changed and why; name the real settings, tables, workflows, playbooks. -->

## Definition of Done
- [ ] Test defined **before** the change; the **baseline fails** on the old version (dev and UAT)
- [ ] After the change the test **passes on dev AND UAT** — nothing is ready before that
- [ ] Re-deploy is idempotent (second run: no changes, no restarts)
- [ ] CI green (SQL migration test, CodeQL, Trivy, dependency review)
- [ ] SQL idempotent (re-run on an existing install, no data loss)
- [ ] Images pinned in `images.yml` (amd64 + arm64)
- [ ] No secrets in workflow JSON, `env.j2` or the repo; n8n workflows exported
- [ ] `docs/` updated; `docs/releases/vX.Y.Z.md` entry (with an upgrade step if needed)

## Tested
| Environment | Tested | What ran (test / playbooks, commit) | Baseline | After |
|---|---|---|---|---|
| dev | | | | |
| UAT | | | | |
| prod | | | | |
| GitHub CI | | | | |

<!-- An environment that was not tested keeps its row: "not tested — <reason>". Steps that could not be tested are named as open. -->
