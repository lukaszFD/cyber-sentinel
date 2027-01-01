"""The exported n8n workflows (#206): no secrets, no test data, every host in
the allow-list of the egress proxy, every file imported by playbook 04.6."""
import glob
import json
import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(ROOT, "tests/egress"))
from seed import seed_rules  # noqa: E402

HOSTS = {host for host, _, _ in seed_rules()}

FILES = sorted(glob.glob(os.path.join(ROOT, "config/n8n/workflows/*.json")))
# Only written into e-mails and requests as text, never called.
LINKS = {"threatfox.abuse.ch", "bazaar.abuse.ch", "github.com", "lukaszfd.github.io"}
INTERNAL = {"localhost", "pihole"}
SECRET_NAME = re.compile(r"key|token|auth|secret|password|cookie|sid$", re.I)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", re.I)


def problems(w):
    """What must not be in an exported workflow, as a list of sentences."""
    found = []
    if w.get("pinData"):
        found.append("pinned test data")
    if w.get("active"):
        found.append("active: publishing is done by hand in n8n")
    names = {n["name"] for n in w["nodes"]}
    if len(names) != len(w["nodes"]) or len({n["id"] for n in w["nodes"]}) != len(w["nodes"]):
        found.append("two nodes with one name or id")
    for source, kinds in w["connections"].items():
        for t in (t for outs in kinds.values() for out in outs for t in out or []):
            if source not in names or t["node"] not in names:
                found.append(f"connection {source} -> {t['node']} leads nowhere")

    def walk(node, value, name=""):
        if isinstance(value, dict):
            if isinstance(value.get("name"), str) and "value" in value:
                walk(node, value["value"], value["name"])
            for k, v in value.items():
                if not (k == "value" and "name" in value):
                    walk(node, v, k)
        elif isinstance(value, list):
            for v in value:
                walk(node, v, name)
        elif isinstance(value, str):
            if SECRET_NAME.search(name) and value and "{{" not in value and re.search(r"\d", value) and len(value) >= 12:
                found.append(f"{node}: {name} is a fixed value")
            if name in ("toEmail", "fromEmail", "ccEmail", "bccEmail") and EMAIL.search(value):
                found.append(f"{node}: fixed e-mail address")

    for n in w["nodes"]:
        for kind, ref in (n.get("credentials") or {}).items():
            if set(ref) - {"id", "name"}:
                found.append(f"{n['name']}: credential {kind} holds more than id and name")
        walk(n["name"], n.get("parameters", {}))
        for host in re.findall(r"https?://([a-z0-9.-]+)", json.dumps(n.get("parameters", {}))):
            if n["type"] != "n8n-nodes-base.stickyNote" and host not in HOSTS and host not in LINKS | INTERNAL:
                found.append(f"{n['name']}: {host} is not in egress_rules (db_ai_pipeline.sql)")
    return found


@pytest.mark.parametrize("path", FILES, ids=os.path.basename)
def test_workflow_file(path):
    with open(path) as f:
        assert problems(json.load(f)) == []


def test_every_file_is_imported():
    with open(os.path.join(ROOT, "ansible/04_6_post_config.yml")) as f:
        playbook = f.read()
    missing = [os.path.basename(p) for p in FILES if os.path.basename(p) not in playbook]
    assert FILES and missing == []


def _workflow(**node):
    return {"nodes": [{"id": "1", "name": "A", "type": "n8n-nodes-base.httpRequest", "parameters": {}, **node}], "connections": {}}


@pytest.mark.parametrize("workflow,expected", [
    (_workflow(parameters={"headerParameters": {"parameters": [{"name": "x-apikey", "value": "0123456789abcdef0123"}]}}), "x-apikey is a fixed value"),
    (_workflow(parameters={"token": "abc123abc123abc"}), "token is a fixed value"),
    (_workflow(credentials={"postgres": {"id": "1", "name": "db", "data": "x"}}), "more than id and name"),
    (_workflow(parameters={"toEmail": "someone@example.org"}), "fixed e-mail address"),
    (_workflow(parameters={"url": "https://new-source.example/api"}), "new-source.example is not in"),
    ({**_workflow(), "pinData": {"A": [{}]}}, "pinned test data"),
    ({**_workflow(), "connections": {"A": {"main": [[{"node": "B"}]]}}}, "leads nowhere"),
])
def test_finds(workflow, expected):
    assert any(expected in p for p in problems(workflow))
