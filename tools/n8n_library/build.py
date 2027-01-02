#!/usr/bin/env python3
"""Builds the version of the main workflow for the n8n template library (#153).

  tools/n8n_library/build.py           write config/n8n/library/<file>
  tools/n8n_library/build.py --check   exit 1 when that file is out of date

The library takes only nodes n8n supports, so the community HashiCorp Vault
nodes are left out: API keys come from n8n credentials, the three values a
user has to change from the node "Configuration". Everything else is the
workflow we run. Every replaced text must be there exactly once: a change of
the main workflow that this script does not know stops it.
"""
import json
import os
import sys
import uuid

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
SOURCE = os.path.join(ROOT, "config/n8n/workflows/Automated Domain & IP Reputation Guard.json")
TARGET = os.path.join(ROOT, "config/n8n/library/Score DNS threats.json")
NAME = "Score DNS threats with VirusTotal, abuse.ch, urlscan.io and Gemini and block them in Pi-hole"
VAULT = "n8n-nodes-hashi-vault.hashiCorpVault"

OVERVIEW = """### How it works
This workflow helps people who run Pi-hole at home or in a small office find out which of the domains their devices ask for are dangerous.

Every minute it takes one new domain and its IP address from PostgreSQL. VirusTotal and Shodan InternetDB check the address. Only when enough engines flag it, or a list of bad domains has the domain, are ThreatFox, URLhaus and urlscan.io asked. SQL rules compute a score from 1 to 5. Gemini then reviews the evidence, compares it with earlier verdicts in a vector store and writes a summary in English and Polish. The verdict is stored, a high score is sent by e-mail and the domain is blocked in Pi-hole.

### Setup
1. Install the Cyber Sentinel database (PostgreSQL with pgvector): [instructions](https://lukaszfd.github.io/cyber-sentinel/). The workflow needs its tables and functions, and DNS queries in `dns_queries`.
2. Set the e-mail addresses and the Pi-hole address in **Configuration**.
3. Add credentials: Postgres, Google Gemini, SMTP, VirusTotal, urlscan.io, *Header Auth* named `Auth-Key` for abuse.ch, and *Custom Auth* for **Pi-hole login**: `{"body": {"password": "<app password>"}}`.
4. Run it once by hand before you publish it.

### Customization
Limits, thresholds and switches are rows in `ai_settings`: for example `email_min_score`, or `pihole_block_enabled = 0` to only report. Free API plans are enough."""

# node -> how it signs in instead of reading Vault
GENERIC = {"authentication": "genericCredentialType"}
PREDEFINED = {"authentication": "predefinedCredentialType"}
AUTH = {
    "VirusTotal IP Scan": {**PREDEFINED, "nodeCredentialType": "virusTotalApi"},
    "VirusTotal domain report": {**PREDEFINED, "nodeCredentialType": "virusTotalApi"},
    "urlscan.io search": {**PREDEFINED, "nodeCredentialType": "urlScanIoApi"},
    "urlscan.io search by IP": {**PREDEFINED, "nodeCredentialType": "urlScanIoApi"},
    "Abuse.CH_ThreatFox request": {**GENERIC, "genericAuthType": "httpHeaderAuth"},
    "Abuse.CH_URLHaus request": {**GENERIC, "genericAuthType": "httpHeaderAuth"},
}
CONFIG = "$('Configuration').first().json"


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise SystemExit(f"expected once, found {text.count(old)} times: {old[:80]}")
    return text.replace(old, new)


def build(workflow):
    w = json.loads(json.dumps(workflow))
    nodes = {n["name"]: n for n in w["nodes"]}
    links = w["connections"]

    # Vault nodes out: whoever led to one leads to what came after it
    for name in [n for n, v in nodes.items() if v["type"] == VAULT]:
        after = links.pop(name)["main"][0]
        for outs in links.values():
            for out in outs.get("main", []):
                for i, t in enumerate(out or []):
                    if t["node"] == name:
                        out[i:i + 1] = [dict(a) for a in after]
        del nodes[name]

    for name, auth in AUTH.items():
        p = nodes[name]["parameters"]
        header = p.pop("headerParameters")["parameters"]
        if len(header) != 1 or ".data.token" not in header[0]["value"]:
            raise SystemExit(f"{name}: expected one header with the key")
        del p["sendHeaders"]
        p.update(auth)

    nodes["Configuration"] = {
        "parameters": {"assignments": {"assignments": [
            {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, k)), "name": k, "value": v, "type": "string"}
            for k, v in (("alert_from", "sender@example.com"), ("alert_to", "you@example.com"), ("pihole_url", "http://pi.hole"))]},
            "options": {}},
        "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, "configuration.library")),
        "name": "Configuration", "type": "n8n-nodes-base.set", "typeVersion": 3.4, "position": [240, 100]}
    links["Configuration"] = links["Schedule Trigger"]
    links["Schedule Trigger"] = {"main": [[{"node": "Configuration", "type": "main", "index": 0}]]}

    nodes["Send an Email"]["parameters"].update(fromEmail=f"={{{{ {CONFIG}.alert_from }}}}", toEmail=f"={{{{ {CONFIG}.alert_to }}}}")

    for name in ("Pi-hole login", "Pi-hole add to denylist", "Pi-hole logout"):
        p = nodes[name]["parameters"]
        p["url"] = "=" + replace_once(p["url"], "http://pihole/", f"{{{{ {CONFIG}.pihole_url }}}}/")
    # The password is added to the body by the credential.
    nodes["Pi-hole login"]["parameters"].update(GENERIC, genericAuthType="httpCustomAuth", jsonBody="{}")

    p = nodes["Evaluate Pi-hole result"]["parameters"]
    code = replace_once(p["jsCode"], "const vault = $('Pi-hole API password').item.json;\n", "")
    code = replace_once(code, "//   error            Vault secret missing, login failed, Pi-hole down, ...", "//   error            login failed, Pi-hole down, ...")
    start, end = code.index("if (vault.error"), code.index("} else if (login.error)")
    code = code[:start] + code[end + len("} else "):]
    p["jsCode"] = replace_once(code, " - application password changed? Re-run 06.1 with -e pihole_api_rotate=true.", " - check the password in the credential of \"Pi-hole login\".")

    p = nodes["Log Pi-hole block"]["parameters"]
    p["query"] = replace_once(p["query"], " (read by the AI config UI)", "")

    nodes["Sticky Note11"]["parameters"] = {"content": OVERVIEW, "height": 960, "width": 640}
    nodes["Sticky Note6"]["parameters"]["content"] = "## Pick one new domain\n\nOne per run, only while the VirusTotal budget allows it"
    nodes["Sticky Note7"]["parameters"]["content"] = "## Collect evidence\n\nVirusTotal and Shodan for every address. ThreatFox, URLhaus and urlscan.io only when enough engines flag it"
    nodes["Sticky Note9"]["parameters"]["content"] = "## Review by Gemini\n\nThe rules give the score, the model may adjust it and has to say why"
    nodes["Sticky Note8"]["parameters"]["content"] = "## Store the verdict\n\nRaw answers, verdict and audit in PostgreSQL" + "\n" * 14
    nodes["Sticky Note12"]["parameters"]["content"] = "## React\n\nAlert by e-mail, block in Pi-hole, count the API calls"

    for n in nodes.values():
        n.pop("credentials", None)
        n.pop("webhookId", None)
    return {"name": NAME, "nodes": list(nodes.values()), "connections": links, "pinData": {}, "active": False,
            "settings": {k: v for k, v in w["settings"].items() if k != "errorWorkflow"}}


def main():
    with open(SOURCE, encoding="utf-8") as f:
        source = json.load(f)
    text = json.dumps(build(source[0] if isinstance(source, list) else source), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        with open(TARGET, encoding="utf-8") as f:
            sys.exit(f.read() != text and "out of date: run tools/n8n_library/build.py")
    with open(TARGET, "w", encoding="utf-8") as f:
        f.write(text)
    print(os.path.relpath(TARGET, ROOT))


if __name__ == "__main__":
    main()
