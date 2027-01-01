"""The workflow for the n8n template library (#153): up to date, only nodes n8n
supports, nothing that belongs to this installation, notes as n8n asks for."""
import json
import os
import re
import sys

from test_workflows import ROOT, problems

sys.path.insert(0, os.path.join(ROOT, "tools/n8n_library"))
import build as library  # noqa: E402

with open(library.SOURCE, encoding="utf-8") as _f:
    SOURCE = json.load(_f)
with open(library.TARGET, encoding="utf-8") as _f:
    TEXT = _f.read()
W = json.loads(TEXT)
NODES = {n["name"]: n for n in W["nodes"]}


def test_up_to_date():
    assert library.build(SOURCE) == W


def test_same_rules_as_our_workflows():
    # pi.hole is the example address in "Configuration"
    assert problems(json.loads(TEXT.replace("http://pi.hole", "http://pihole"))) == []


def test_only_supported_nodes():
    assert {n["type"] for n in W["nodes"] if not n["type"].startswith(("n8n-nodes-base.", "@n8n/n8n-nodes-langchain."))} == set()


def test_nothing_of_this_installation():
    assert not re.search(r"vault|playbook|FailureGuard|instanceId|egress|http://pihole", TEXT, re.I)
    assert not any("credentials" in n for n in W["nodes"])


def test_every_named_node_exists():
    used = set(re.findall(r"\$\('([^']+)'\)", TEXT)) | set(re.findall(r"(?:http|ran)\([^)]*?'([A-Z][^']+)'", json.dumps(NODES["Collect API calls"])))
    assert used - set(NODES) == set()


def test_every_node_is_reached():
    seen, todo = set(), ["Schedule Trigger"]
    back = {}
    for source, kinds in W["connections"].items():
        for kind, outs in kinds.items():
            for t in (t for out in outs for t in out or []):
                (back.setdefault(t["node"], []) if kind != "main" else back.setdefault(source, [])).append(source if kind != "main" else t["node"])
    while todo:
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            todo += back.get(n, [])
    assert {n for n, v in NODES.items() if not v["type"].endswith("stickyNote")} == seen


def test_notes():
    notes = [n["parameters"] for n in W["nodes"] if n["type"].endswith("stickyNote")]
    overview = [p["content"] for p in notes if "color" not in p]
    assert len(overview) == 1 and all(h in overview[0] for h in ("### How it works", "### Setup", "### Customization"))
    assert 100 <= len(overview[0].split()) <= 300
    assert all(len(p["content"].split()) < 50 for p in notes if "color" in p)
