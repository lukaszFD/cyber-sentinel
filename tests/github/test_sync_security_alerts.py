"""Security alerts -> issues (#62): grouping, no duplicates, close and reopen, no secret in an issue."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("sync", Path(__file__).resolve().parents[2] / ".github/scripts/sync_security_alerts.py")
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)

IMAGES = sync.images_in_use('cs_images:\n  n8n:    "a:1@sha256:x"\n  vault:  "b:1@sha256:y"\n\ncs_base_images:\n  other: "c"\n')


def alert(rule, category="/language:python", path="config/dns/x.py", severity="high", tool="CodeQL", n=1):
    return {"rule": {"id": rule, "description": f"about {rule}", "security_severity_level": severity}, "tool": {"name": tool},
            "html_url": f"https://github.com/o/r/security/code-scanning/{n}",
            "most_recent_instance": {"category": category, "location": {"path": path}}}


def issue(key, groups, state="open", number=5):
    return {"number": number, "state": state, "body": sync.body(key, groups[key])}


def test_one_issue_per_rule_and_per_image():
    g = sync.group([alert("r1", n=1), alert("r1", path="config/dns/y.py", n=2), alert("r2", n=3),
                    alert("CVE-1", "trivy-image/n8n", tool="Trivy"), alert("CVE-2", "trivy-image/n8n", severity="critical", tool="Trivy")], None, None, IMAGES)
    assert set(g) == {"CodeQL:r1", "CodeQL:r2", "Trivy:trivy-image/n8n"}
    assert len(g["CodeQL:r1"]["lines"]) == 2
    assert g["CodeQL:r1"]["area"] == "area:dns"
    assert g["Trivy:trivy-image/n8n"]["level"] == "critical"


def test_images_that_are_gone_are_left_out():
    assert sync.group([alert("CVE-1", "trivy-image/prometheus", tool="Trivy")], None, None, IMAGES) == {}
    assert "postgres_db" in IMAGES and "other" not in IMAGES


def test_rerun_changes_nothing():
    g = sync.group([alert("r1")], None, None, IMAGES)
    assert sync.plan(g, [], []) == [("create", None, "CodeQL:r1")]
    assert sync.plan(g, [issue("CodeQL:r1", g)], []) == []


def test_update_close_reopen():
    g = sync.group([alert("r1")], None, None, IMAGES)
    more = sync.group([alert("r1"), alert("r1", path="b.py", n=2)], None, None, IMAGES)
    assert [t[0] for t in sync.plan(more, [issue("CodeQL:r1", g)], [])] == ["update"]
    assert [t[0] for t in sync.plan({}, [issue("CodeQL:r1", g)], [])] == ["close"]
    assert sync.plan({}, [issue("CodeQL:r1", g, "closed")], []) == []
    assert [t[0] for t in sync.plan(g, [issue("CodeQL:r1", g, "closed")], [])] == ["reopen"]


def test_other_issues_are_left_alone():
    assert sync.plan({}, [{"number": 1, "state": "open", "body": "written by hand"}, {"number": 2, "state": "open", "body": None},
                          {"number": 62, "state": "open", "body": "a hidden marker `<!-- alert-sync: <tool>:<rule> -->` makes\nreruns update"},
                          {"number": 63, "state": "open", "body": "<!-- alert-sync: CodeQL:r1 -->\nquoted, text goes on"}], []) == []


def test_without_the_token_dependabot_issues_stay():
    dep = [{"security_advisory": {"ghsa_id": "GHSA-1", "severity": "moderate", "summary": "s"}, "html_url": "u",
            "dependency": {"manifest_path": "tests/requirements.txt", "package": {"name": "pytest", "ecosystem": "pip"}}}]
    g = sync.group([], dep, None, IMAGES)
    assert g["Dependabot:pip/pytest"]["level"] == "medium"
    assert sync.plan({}, [issue("Dependabot:pip/pytest", g)], ["Dependabot:", "Secret scanning:"]) == []


def test_a_secret_never_reaches_the_issue():
    s = [{"number": 7, "secret_type": "github_pat", "secret_type_display_name": "GitHub token", "secret": "ghp_SECRETVALUE", "html_url": "u"}]
    g = sync.group([], None, s, IMAGES)
    assert "SECRETVALUE" not in sync.body("Secret scanning:github_pat", g["Secret scanning:github_pat"])


def test_text_from_an_alert_cannot_add_a_marker_or_a_mention():
    text = sync.clean("<!-- alert-sync: CodeQL:other --> @someone [x](http://e)")
    assert "<" not in text and "@" not in text and "[" not in text
