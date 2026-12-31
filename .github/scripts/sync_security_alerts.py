#!/usr/bin/env python3
# ============================================================
# Cyber Sentinel — open security alerts become issues (#62)
# ============================================================
# Run every day by .github/workflows/security-alerts-to-issues.yml.
#
#   one issue per scanned image (an old image has dozens of CVEs and one fix:
#   a newer image), otherwise one issue per tool + rule
#   the hidden line  <!-- alert-sync: <key> -->  finds the issue again
#
# An issue is updated only when its text changes, closed with a comment when
# its last alert is gone, and opened again when one comes back. An issue
# somebody closed by hand while alerts are open is opened again, too: dismiss
# the alert in the Security tab instead.
#
# Code scanning is read with the workflow's own token. Dependabot and secret
# scanning need ALERTS_TOKEN (secret SECURITY_ALERTS_TOKEN); without it they
# are left out, and their issues are left alone. A secret is never read into
# an issue: only its type and the link to the alert.
#
#   GITHUB_REPOSITORY=owner/repo .github/scripts/sync_security_alerts.py --dry-run
# ============================================================
import argparse
import json
import os
import re
import subprocess
from pathlib import Path

MARK = re.compile(r"^<!-- alert-sync: ([^<>]+) -->\s*\Z", re.M)    # the last line, so an issue that only mentions it does not count
LEVELS = ["critical", "high", "medium", "low"]
PRIO = {"critical": "prio:high", "high": "prio:high", "medium": "prio:med", "low": "prio:low"}
# Categories trivy-images.yml builds itself; the others come from images.yml.
BUILT = {"postgres_db", "ai-config-ui", "dns_log_processor"}
MAX_LINES = 60


def gh(path, method="GET", token=None, **fields):
    env = {**os.environ, **({"GH_TOKEN": token} if token else {})}
    cmd = ["gh", "api", path, "--method", method]
    if method == "GET":
        cmd += ["--paginate", "--slurp"]
    else:
        cmd += ["--input", "-"]
    r = subprocess.run(cmd, input=None if method == "GET" else json.dumps(fields), capture_output=True, text=True, env=env, check=False)
    if r.returncode:
        raise RuntimeError(f"{method} {path.split('?')[0]}: {r.stderr.strip()[:200]}")
    data = json.loads(r.stdout or "null")
    return [x for page in data for x in page] if method == "GET" else data


def level(value):
    value = (value or "").lower()
    return value if value in LEVELS else {"error": "high", "warning": "medium", "moderate": "medium"}.get(value, "low")


def clean(text):
    """One line of plain text: alert texts come from outside."""
    return re.sub(r"[`<>|\[\]@#]", "", " ".join(str(text or "").split()))[:160]


def area(path):
    for start, name in (("config/n8n", "area:n8n"), ("config/postgres", "area:sql"), ("config/ai_config_ui", "area:ui"),
                        ("config/dns", "area:dns"), ("ansible", "area:ansible"), ("infrastructure", "area:ansible")):
        if (path or "").startswith(start):
            return name
    return "area:ci"


def images_in_use(text):
    block = re.search(r"^cs_images:\n(.*?)(?=^\S|\Z)", text, re.S | re.M)
    return BUILT | set(re.findall(r'^\s+([a-z0-9_]+):\s+"', block.group(1) if block else "", re.M))


def group(code, dependabot, secrets, images):
    """{key: {title, area, level, lines}}"""
    out = {}

    def add(key, title, where, lvl, line):
        g = out.setdefault(key, {"title": title, "area": where, "level": "low", "lines": set()})
        g["level"] = min(g["level"], lvl, key=LEVELS.index)
        g["lines"].add((LEVELS.index(lvl), line))

    for a in code:
        rule, inst = a["rule"], a.get("most_recent_instance") or {}
        tool, cat = a["tool"]["name"], inst.get("category") or ""
        path = (inst.get("location") or {}).get("path") or ""
        lvl = level(rule.get("security_severity_level") or rule.get("severity"))
        what = clean(rule.get("description") or rule["id"])
        if cat.startswith("trivy-image/"):
            name = cat.split("/", 1)[1]
            if name in images:      # GitHub keeps the alerts of images that are gone
                add(f"{tool}:{cat}", f"image {name}: known vulnerabilities with a fix", "area:ansible", lvl,
                    f"[{clean(rule['id'])}]({a['html_url']}) {lvl}: {what}")
            continue
        add(f"{tool}:{rule['id']}", f"{tool}: {what}", area(path), lvl, f"[{clean(path) or 'repository'}]({a['html_url']}) {lvl}")
    for a in dependabot or []:
        adv, dep = a["security_advisory"], a["dependency"]
        lvl, path = level(adv.get("severity")), dep.get("manifest_path") or ""
        pkg = clean(dep["package"]["name"])
        add(f"Dependabot:{dep['package']['ecosystem']}/{pkg}", f"dependency {pkg}: known vulnerabilities", area(path), lvl,
            f"[{clean(adv['ghsa_id'])}]({a['html_url']}) {lvl}: {clean(adv.get('summary'))} ({clean(path)})")
    for a in secrets or []:
        kind = clean(a.get("secret_type_display_name") or a["secret_type"])
        add(f"Secret scanning:{a['secret_type']}", f"secret in the repository: {kind}", "area:ci", "critical", f"[alert {a['number']}]({a['html_url']})")
    return out


def body(key, g):
    lines = [t for _, t in sorted(g["lines"])]
    more = f"\n- … and {len(lines) - MAX_LINES} more in the Security tab" if len(lines) > MAX_LINES else ""
    if ":trivy-image/" in key:
        fix = "Fixed by a newer image: Renovate or Dependabot proposes it, then dev, test, prod."
    elif key.startswith("Dependabot:"):
        fix = "Dependabot opens a pull request with the fix when there is one."
    elif key.startswith("Secret scanning:"):
        fix = "Revoke the secret first; removing it from the files is not enough."
    else:
        fix = "Fix the finding, or dismiss the alert with a reason. For CodeQL the alert page can suggest a patch."
    return (f"{len(lines)} open alert(s), highest severity: **{g['level']}**.\n\n- " + "\n- ".join(lines[:MAX_LINES]) + more
            + f"\n\n{fix} Nothing is merged automatically.\n\nThis issue is kept up to date by `security-alerts-to-issues.yml` and closes "
            f"itself when the alerts are gone.\n\n<!-- alert-sync: {key} -->\n")


def plan(groups, issues, skipped):
    """[(action, issue or None, key)] with the smallest set of changes."""
    known, todo = {}, []
    for i in issues:
        m = MARK.search(i.get("body") or "")
        if m and "pull_request" not in i:
            known.setdefault(m.group(1), i)
    for key, g in sorted(groups.items()):
        issue = known.get(key)
        if not issue:
            todo.append(("create", None, key))
        elif issue["state"] == "closed":
            todo.append(("reopen", issue, key))
        elif (issue.get("body") or "").replace("\r\n", "\n").strip() != body(key, g).strip():
            todo.append(("update", issue, key))
    for key, issue in sorted(known.items()):
        if key not in groups and issue["state"] == "open" and not key.startswith(tuple(skipped)):
            todo.append(("close", issue, key))
    return todo


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dry-run", action="store_true")
    dry = p.parse_args().dry_run
    repo = "repos/" + os.environ["GITHUB_REPOSITORY"]
    extra = os.environ.get("ALERTS_TOKEN") or None
    code = gh(f"{repo}/code-scanning/alerts?state=open&per_page=100")
    dependabot = secrets = None
    skipped = ["Dependabot:", "Secret scanning:"]
    if extra:
        dependabot = gh(f"{repo}/dependabot/alerts?state=open&per_page=100", token=extra)
        secrets = gh(f"{repo}/secret-scanning/alerts?state=open&hide_secret=true&per_page=100", token=extra)
        skipped = []
    else:
        print("::notice::SECURITY_ALERTS_TOKEN is not set: Dependabot and secret scanning alerts are left out.")
    groups = group(code, dependabot, secrets, images_in_use(Path("ansible/group_vars/all/images.yml").read_text()))
    issues = gh(f"{repo}/issues?labels=type:security&state=all&per_page=100")
    todo = plan(groups, issues, skipped)
    print(f"{len(code)} code scanning alerts, {len(groups)} groups, {len(todo)} change(s)")
    for action, issue, key in todo:
        g = groups.get(key)
        print(f"  {action:7}{'#' + str(issue['number']) if issue else '':6} {key}" + (f" ({g['level']}, {len(g['lines'])})" if g else ""))
        if dry:
            continue
        if action == "close":
            gh(f"{repo}/issues/{issue['number']}/comments", "POST", body="All alerts of this issue are fixed or dismissed.")
            gh(f"{repo}/issues/{issue['number']}", "PATCH", state="closed", state_reason="completed")
        elif action == "create":
            gh(f"{repo}/issues", "POST", title=f"security: {g['title']}"[:120], body=body(key, g), labels=["type:security", g["area"], PRIO[g["level"]]])
        else:
            if action == "reopen":
                gh(f"{repo}/issues/{issue['number']}/comments", "POST", body="Alerts are open again.")
            gh(f"{repo}/issues/{issue['number']}", "PATCH", body=body(key, g), state="open")


if __name__ == "__main__":
    main()
