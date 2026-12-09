#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #56 (issue forms, PR template,
# security policy)
# ============================================================
#   ansible/tools/test_repo_templates.sh <git-ref> [api]
#
# Static checks read the files at <git-ref>. With `api`, it also asks GitHub
# what the DEFAULT branch offers (issue forms and the PR template only show
# up there, i.e. after the merge). Needs git, gh and python3 with PyYAML
# (e.g. PATH=~/ansible_mac_venv/bin:$PATH). Nothing is changed.
#
# Checks (exit code = number of failed checks)
#   T1  issue forms feature.yml, bug.yml, epic.yml parse, have name +
#       description + body, every input has an id, labels exist in the repo
#   T2  config.yml: blank issues off, a contact link to private
#       vulnerability reporting
#   T3  PR template: "Closes #", Definition of Done with tests passing on
#       dev AND UAT, CI green, and a results table per environment
#   T4  security policy names the latest release as supported
#   T5  (api) the default branch has the 3 issue forms + config.yml
#       (contents API) and GitHub lists the PR template (GraphQL
#       pullRequestTemplates, community profile). GraphQL issueTemplates and
#       the community profile only count Markdown templates, never YAML
#       issue forms — that the forms render is checked by hand on
#       /issues/new/choose (needs a login).
#
# Baseline (main before #56): T1, T2, T3, T4 FAIL (and T5 with api).
# ============================================================
set -uo pipefail
python3 -c 'import yaml' 2>/dev/null || PATH="$HOME/ansible_mac_venv/bin:$PATH"   # PyYAML (Mac venv)
python3 -c 'import yaml' 2>/dev/null || { echo "need python3 with PyYAML" >&2; exit 99; }

ref="${1:-HEAD}"; api="${2:-}"
repo=$(gh repo view --json nameWithOwner -q .nameWithOwner)
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
show() { git show "$ref:$1" 2>/dev/null; }
labels=$(gh label list --limit 200 --json name -q '.[].name')

echo "== #56 repo templates test — ref $ref ($(git rev-parse --short "$ref")) — $(date '+%Y-%m-%d %H:%M:%S')"

# T1 issue forms
t1=""
for f in feature bug epic; do
  c=$(show ".github/ISSUE_TEMPLATE/$f.yml")
  [ -z "$c" ] && { t1="$t1 $f.yml=missing"; continue; }
  r=$(printf '%s' "$c" | LABELS="$labels" python3 -c '
import os,sys,yaml
d=yaml.safe_load(sys.stdin); labels=set(os.environ["LABELS"].split("\n")); errs=[]
for k in ("name","description","body"):
    if not d.get(k): errs.append("no "+k)
for el in d.get("body") or []:
    if el.get("type")!="markdown" and not el.get("id"): errs.append("input without id")
for l in d.get("labels") or []:
    if l not in labels: errs.append("unknown label "+l)
print("ok" if not errs else ";".join(errs))' 2>&1)
  [ "$r" = ok ] || t1="$t1 $f.yml=($r)"
done
ok T1 "$([ -z "$t1" ] && echo 1)" "issue forms feature/bug/epic:${t1:- valid, labels exist}"

# T2 config.yml
r=$(show .github/ISSUE_TEMPLATE/config.yml | python3 -c '
import sys,yaml
d=yaml.safe_load(sys.stdin) or {}
links=[l.get("url","") for l in d.get("contact_links") or []]
print("ok" if d.get("blank_issues_enabled") is False and any("security/advisories/new" in u for u in links) else "blank_issues_enabled=%s links=%s" % (d.get("blank_issues_enabled"), links))' 2>/dev/null || echo missing)
ok T2 "$([ "$r" = ok ] && echo 1)" "config.yml: ${r/ok/blank issues off, security contact link}"

# T3 PR template
pr=$(show .github/pull_request_template.md)
miss=""
for pat in 'Closes #' 'dev \*\*and\*\* UAT|dev and UAT|dev AND UAT' 'CI' '\| *dev *\|' '\| *UAT *\|' 'Baseline'; do
  printf '%s' "$pr" | grep -qE "$pat" || miss="$miss [$pat]"
done
ok T3 "$([ -n "$pr" ] && [ -z "$miss" ] && echo 1)" "PR template:$( [ -z "$pr" ] && echo ' missing' || echo "${miss:- Closes, DoD dev+UAT, CI, results table}")"

# T4 security policy = latest release
latest=$(gh release view --json tagName -q .tagName 2>/dev/null | sed 's/^v//')
pol=$(show docs/security.md)
ok T4 "$(printf '%s' "$pol" | grep -q "latest: $latest" && echo 1)" "security policy names latest release $latest: $(printf '%s' "$pol" | grep -oE 'latest: [0-9.]+' | head -1)"

# T5 default branch, via the API
if [ "$api" = api ]; then
  forms=$(gh api "repos/$repo/contents/.github/ISSUE_TEMPLATE" -q '[.[].name | select(test("\\.ya?ml$")) | select(. != "config.yml")] | length' 2>/dev/null || echo 0)
  conf=$(gh api "repos/$repo/contents/.github/ISSUE_TEMPLATE/config.yml" -q .name 2>/dev/null || echo missing)
  prt=$(gh api graphql -f query="{repository(owner:\"${repo%/*}\",name:\"${repo#*/}\"){pullRequestTemplates{filename}}}" -q '.data.repository.pullRequestTemplates|length')
  cp=$(gh api "repos/$repo/community/profile" -q '.files.pull_request_template != null')
  ok T5 "$([ "${forms:-0}" -ge 3 ] && [ "$conf" = config.yml ] && [ "${prt:-0}" -ge 1 ] && [ "$cp" = true ] && echo 1)" "default branch: $forms issue forms + $conf, $prt PR template(s), community profile PR template: $cp"
fi

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
