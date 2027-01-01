"""The hosts the workflows need: the seed of egress_rules in db_ai_pipeline.sql."""
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))


def seed_rules():
    with open(os.path.join(ROOT, "config/postgres/db_ai_pipeline.sql")) as f:
        block = re.search(r"-- egress_rules: begin\n(.*?)-- egress_rules: end", f.read(), re.S)[1]
    rows = re.findall(r"^\s*\('([^']+)',\s*'\{([^}]+)\}',\s*'\{([^}]+)\}',\s*'[^']+'\)", block, re.M)
    assert rows and len(rows) == len(block.strip().splitlines()), "a line of the seed was not understood"
    return [(host, methods.split(","), paths.split(",")) for host, methods, paths in rows]
