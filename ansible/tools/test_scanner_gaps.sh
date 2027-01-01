#!/usr/bin/env bash
# ============================================================
# Cyber Sentinel — acceptance test for #61 (gaps in the GitHub scanners)
# ============================================================
# Run from the repo root on the control machine (needs git, gh, python3 with
# PyYAML — falls back to ~/ansible_mac_venv/bin/python, or set PY=…):
#
#   ansible/tools/test_scanner_gaps.sh <git-ref> [<scan-ref>]
#     <git-ref>   where the static checks read the files (origin/main, HEAD)
#     <scan-ref>  code scanning ref for S7/S8: a branch (main) or a PR merge
#                 ref (refs/pull/123/merge); default: the branch of <git-ref>
#
# Nothing is changed.
#
# Checks (exit code = number of failed checks)
#   S1  every `uses:` in .github/workflows is pinned to a 40-hex commit SHA
#   S2  every workflow has a top-level `permissions:` block granting no write
#       (write scopes only on jobs that need them)
#   S3  Dependabot watches every directory with a Dockerfile or a
#       requirements*.txt (incl. ansible/tools) (pip/docker `directories:`), labels exist in the repo
#   S4  a workflow scans the RUNNING images: one trivy image job per
#       cs_images.* entry and per locally built image (matrix from images.yml)
#   S5  dependency review runs on pull requests (fails on high/critical)
#   S6  zizmor audits the workflows and uploads SARIF to code scanning
#   S7  (API) code scanning has Trivy image analyses for the branch, one
#       category per image (`trivy-image/<name>`)
#   S8  (API) zizmor analysis exists for the branch, 0 open high alerts from it
#   S9  (API) 0 open zizmor alerts of ANY severity on the scan ref — each one
#       opens a review thread on the PR and blocks the merge
#
# Baseline (main before #61): S1–S8 FAIL. After: all PASS.
# ============================================================
set -uo pipefail
PY="${PY:-python3}"
"$PY" -c 'import yaml' 2>/dev/null || PY="$HOME/ansible_mac_venv/bin/python"
"$PY" -c 'import yaml' 2>/dev/null || { echo "need python3 with PyYAML (set PY=...)" >&2; exit 99; }

ref="${1:-HEAD}"
branch="${2:-$(git rev-parse --abbrev-ref "$ref" 2>/dev/null | sed 's#^origin/##')}"
case "$branch" in refs/*) scanref="$branch" ;; *) scanref="refs/heads/$branch" ;; esac
repo=$(gh repo view --json nameWithOwner -q .nameWithOwner)
failed=0
ok() { if [ "$2" = 1 ]; then echo "$1 PASS  $3"; else echo "$1 FAIL  $3"; failed=$((failed+1)); fi; }
show() { git show "$ref:$1" 2>/dev/null; }

echo "== #61 scanner gaps test — ref $ref ($(git rev-parse --short "$ref")), branch $branch — $(date '+%Y-%m-%d %H:%M:%S')"

wfs=$(git ls-tree --name-only "$ref" .github/workflows/ | grep -E '\.ya?ml$')

# S1 pinned actions
unpinned=$(for w in $wfs; do show "$w" | grep -nE '^\s*-?\s*uses:' | grep -vE 'uses:\s*\./' \
           | grep -vE '@[0-9a-f]{40}(\s|$)' | sed "s#^#$(basename "$w"):#"; done)
n=$(echo "$unpinned" | grep -c . || true)
ok S1 "$([ "$n" -eq 0 ] && echo 1)" "unpinned actions: $n$( [ "$n" -gt 0 ] && echo " — $(echo "$unpinned" | head -4 | tr '\n' ';' | tr -s ' ')")"

# S2 top-level permissions without write
bad=""
for w in $wfs; do
  r=$(show "$w" | "$PY" -c '
import sys,yaml
d=yaml.safe_load(sys.stdin) or {}
p=d.get("permissions", None)
if p is None: print("missing")
elif isinstance(p,str): print("ok" if p in ("read-all","{}") else p)
elif isinstance(p,dict): print("ok" if all(v in ("read","none") for v in p.values()) else "write:"+",".join(k for k,v in p.items() if v=="write"))
else: print("ok")' 2>/dev/null || echo "parse-error")
  [ "$r" = ok ] || bad="$bad $(basename "$w")=$r"
done
ok S2 "$([ -z "$bad" ] && echo 1)" "top-level permissions:${bad:- all read-only}"

# S3 Dependabot coverage + labels
want=$(git ls-tree -r --name-only "$ref" | grep -E '(^|/)(Dockerfile[^/]*|requirements[^/]*\.txt)$' \
       | "$PY" -c '
import sys,os
for p in sys.stdin.read().split():
    eco="docker" if os.path.basename(p).startswith("Dockerfile") else "pip"
    print(eco, "/"+os.path.dirname(p) if os.path.dirname(p) else "/")' | sort -u)
have=$(show .github/dependabot.yml | "$PY" -c '
import sys,yaml
d=yaml.safe_load(sys.stdin) or {}
for u in d.get("updates",[]):
    for dr in (u.get("directories") or [u.get("directory")]):
        if dr: print(u["package-ecosystem"], dr.rstrip("/") or "/")
    for l in u.get("labels",[]): print("LABEL", l)' 2>/dev/null)
missing=$(comm -23 <(echo "$want") <(echo "$have" | grep -v '^LABEL' | sort -u))
labels=$(gh label list --limit 200 --json name -q '.[].name')
badlab=$(echo "$have" | awk '/^LABEL/{print $2}' | sort -u | while read -r l; do echo "$labels" | grep -xF "$l" >/dev/null || echo "$l"; done | tr '\n' ' ')
ok S3 "$([ -z "$missing" ] && [ -z "$badlab" ] && echo 1)" "Dependabot: $(echo "$want" | grep -c .) manifest dirs, missing: $(echo "$missing" | grep -c . || true)$( [ -n "$missing" ] && echo " ($(echo "$missing" | tr '\n' ';'))"); unknown labels: ${badlab:-none}"

# S4 image scan workflow
img=$(for w in $wfs; do show "$w" | grep -E 'scan-type:\s*.?image' >/dev/null && show "$w" | grep 'images.yml' >/dev/null && echo "$(basename "$w")"; done | head -1)
ok S4 "$([ -n "$img" ] && echo 1)" "image scan of images.yml: ${img:-no workflow}"

# S5 dependency review
dr=$(for w in $wfs; do show "$w" | grep 'actions/dependency-review-action@' >/dev/null && show "$w" | grep -E 'fail-on-severity:\s*high' >/dev/null && basename "$w"; done | head -1)
ok S5 "$([ -n "$dr" ] && echo 1)" "dependency review (fail on high): ${dr:-none}"

# S6 zizmor
zz=$(for w in $wfs; do show "$w" | grep 'zizmor' >/dev/null && basename "$w"; done | head -1)
ok S6 "$([ -n "$zz" ] && echo 1)" "zizmor workflow: ${zz:-none}"

# S7 / S8 code scanning analyses for the branch
an=$(gh api "repos/$repo/code-scanning/analyses?ref=$scanref&per_page=100" 2>/dev/null || echo '[]')
cats=$(echo "$an" | "$PY" -c 'import sys,json; print("\n".join(sorted({a["category"] for a in json.load(sys.stdin) if a["category"].startswith("trivy-image/")})))')
# one category per cs_images entry + one per locally built image (compose build:)
nimg=$(( $(show ansible/group_vars/all/images.yml | sed -n '/^cs_images:/,/^[a-z]/p' | grep -cE '^\s+[a-z0-9_]+:\s+"[^"]+@sha256:') \
       + $(show docker/docker-compose-cyber-sentinel.yml | grep -cE '^\s+build:') ))
ncat=$(echo "$cats" | grep -c . || true)
ok S7 "$([ "$ncat" -gt 0 ] && [ "$ncat" -ge "$nimg" ] && echo 1)" "Trivy image analyses on $scanref: $ncat categories, want $nimg (cs_images + built images)"

zan=$(echo "$an" | "$PY" -c 'import sys,json; print(sum(1 for a in json.load(sys.stdin) if a["tool"]["name"].lower()=="zizmor"))')
zhigh=$(gh api "repos/$repo/code-scanning/alerts?ref=$scanref&tool_name=zizmor&state=open&per_page=100" 2>/dev/null \
        | "$PY" -c 'import sys,json; print(sum(1 for a in json.load(sys.stdin) if (a["rule"].get("security_severity_level") or a["rule"].get("severity"))in("high","critical","error")))' 2>/dev/null || echo "?")
ok S8 "$([ "$zan" -gt 0 ] && [ "$zhigh" = 0 ] && echo 1)" "zizmor analyses on $scanref: $zan, open high alerts: $zhigh"

zall=$(gh api "repos/$repo/code-scanning/alerts?ref=$scanref&tool_name=zizmor&state=open&per_page=100" 2>/dev/null \
        | "$PY" -c 'import sys,json; a=json.load(sys.stdin); print(len(a)); [print("     ", x["rule"]["id"], x["most_recent_instance"]["location"]["path"]) for x in a]' 2>/dev/null || echo "?")
ok S9 "$([ "$(echo "$zall" | head -1)" = 0 ] && echo 1)" "open zizmor alerts (any severity) on $scanref: $zall"

echo "$( [ $failed -eq 0 ] && echo PASS || echo FAIL ): $failed failed check(s)"
exit $failed
