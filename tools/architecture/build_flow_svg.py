#!/usr/bin/env python3
"""Build docs/assets/cyber_sentinel_flow.svg — the architecture diagram.

Single source of the diagram: nodes, edges and the animated scenarios are
defined here; the SVG gets stable IDs (n-<node>, e-<edge>), links, hover
titles and the scenarios as JSON in <metadata id="cs-flow-data">.
docs/assets/js/architecture.js inlines the SVG on the Architecture page and
animates it; without JavaScript the page shows the same SVG as an image.

Usage:  python3 tools/architecture/build_flow_svg.py   (from the repo root)
Then:   python3 tools/architecture/check_flow.py        (after mkdocs build)
Standard library only.
"""
import json
import os
from xml.sax.saxutils import escape

OUT = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "assets", "cyber_sentinel_flow.svg")
W, H = 1640, 940

BG, CARD, BAND, TEXT, MUTED, LINE = "#0d1117", "#151b23", "#10161d", "#e6edf3", "#8b949e", "#30363d"
C = {
    "dns": "#3fb950", "pipe": "#ea4b71", "ai": "#a371f7", "cfg": "#d29922",
    "api": "#4f7cf0", "db": "#8b949e", "sbx": "#f0883e", "plat": "#39c5cf", "ext": "#8b949e",
}

# ---------------------------------------------------------------- bands
BANDS = [
    # x, y, w, h, colour, label, label x, label y, anchor
    (24, 48, 1592, 128, "dns", "DNS CAPTURE & BLOCKING", 40, 70, "start"),
    (590, 186, 1026, 64, "api", "", 0, 0, "start"),
    (270, 262, 1036, 262, "pipe", "n8n · Reputation Guard · every minute", 330, 284, "start"),
    (1316, 262, 300, 262, "pipe", "n8n · scheduled", 1330, 284, "start"),
    (24, 556, 1592, 150, "db", "POSTGRESQL 16 + PGVECTOR", 72, 578, "start"),
    (24, 722, 880, 200, "sbx", "BROWSER SANDBOX", 40, 744, "start"),
    (916, 722, 700, 200, "plat", "PLATFORM", 930, 744, "start"),
]
FREE_LABELS = [
    (580, 222, "api", "EXTERNAL APIs →", "end"),
]

# ---------------------------------------------------------------- nodes
# id: (x, y, w, h, colour, [lines], href, tooltip)
P = "../"  # pages are siblings of /architecture/
N = {
    "client": (40, 92, 140, 62, "dns", ["Client", "any LAN device"], "#1-dns-capture",
               "Any device in the LAN: Pi-hole is its DNS server."),
    "pihole": (220, 92, 150, 62, "dns", ["Pi-hole", "filter · denylist · log"], "#1-dns-capture",
               "Pi-hole: filters ads and known-bad domains, holds the denylist n8n writes to, logs every query and answer (pihole.log)."),
    "unbound": (410, 92, 150, 62, "dns", ["Unbound", "recursive resolver"], "#1-dns-capture",
                "Unbound resolves recursively, without a third-party resolver."),
    "internet": (600, 92, 130, 62, "ext", ["Internet", "authoritative DNS"], "#1-dns-capture",
                 "The authoritative name servers on the internet."),
    "github": (1330, 92, 270, 62, "ext", ["GitHub · sentinel-blocklists", "own lists · PR merged by hand"],
               P + "n8n/#own-blocklists",
               "Public repository lukaszFD/sentinel-blocklists: malicious, tracking and telemetry lists generated from the database."),
    "vt": (650, 196, 140, 40, "api", ["VirusTotal"], P + "n8n/#virustotal-budget",
           "VirusTotal: IP reputation, the gate of the pipeline (500 calls/day, 4/min)."),
    "enrich": (810, 196, 300, 40, "api", ["Shodan · ThreatFox · URLhaus · urlscan.io"], P + "n8n/#steps",
               "Enrichment: Shodan InternetDB for every IP; above the gate ThreatFox, URLhaus and earlier urlscan.io scans."),
    "gemini": (1130, 196, 170, 40, "api", ["Gemini"], P + "n8n/#ai-agent", "Google Gemini: the AI agent's model."),
    "recon": (1330, 196, 270, 40, "api", ["RDAP · crt.sh · urlscan.io"], P + "n8n/#deep-recon",
              "Deep Recon context: domain registration (RDAP), certificate history (crt.sh), the page as urlscan.io sees it."),
    "logproc": (40, 290, 210, 60, "dns", ["dns_log_processor", "pihole.log → dns_queries"], "#1-dns-capture",
                "dns_log_processor follows pihole.log and writes every query and its answer, with the real client IP, to dns_queries."),
    "aiui": (90, 392, 160, 110, "cfg", ["AI Config UI", "settings · prompts", "allow-lists · review", "simulator · audit"],
             "#3-ai-configuration",
             "AI Config UI (ai-config-ui): thresholds, versioned prompts, allow-lists, blocklist review, simulator; every change audited."),
    "s1": (330, 300, 140, 80, "pipe", ["1  Load config", "settings · prompt", "threat scale"], P + "n8n/#steps",
           "Step 1: all thresholds, the active prompt and the threat scale are read from the database. Nothing hard-coded."),
    "s2": (490, 300, 140, 80, "pipe", ["2  Pick work", "next observable", "VT budget check"], P + "n8n/#steps",
           "Step 2: claim_next_observable() takes the next domain + IP pair and enforces the VirusTotal budget."),
    "s3": (650, 300, 140, 80, "pipe", ["3  VT gate", "≥ vt_gate_min_", "malicious ?"], P + "n8n/#steps",
           "Step 3: VirusTotal checks the IP. Below vt_gate_min_malicious the observable is closed as clean."),
    "s4": (810, 300, 140, 80, "pipe", ["4  Enrich", "Shodan · CTI feeds", "urlscan.io"], P + "n8n/#steps",
           "Step 4: Shodan InternetDB, ThreatFox, URLhaus and earlier urlscan.io scans."),
    "s5": (970, 300, 140, 80, "pipe", ["5  Rule score", "compute_threat_", "score() · 1–5"], P + "n8n/#rule-score",
           "Step 5: compute_threat_score() in PostgreSQL gives a 1–5 score from fixed, auditable rules."),
    "s6": (1130, 300, 170, 80, "ai", ["6  AI agent", "Gemini · guardrails", "± ai_max_deviation"], P + "n8n/#ai-agent",
           "Step 6: the Gemini agent reviews the evidence and the rule score; tool historical_verdicts (pgvector); fixed JSON output."),
    "clean": (650, 420, 140, 80, "ext", ["Closed as clean", "no AI · no tokens"], P + "n8n/#steps",
              "Below the gate: closed as clean without further API calls or AI tokens."),
    "block": (810, 420, 140, 80, "pipe", ["8  Pi-hole block", "VT ≥ threshold", "not trusted infra"], P + "n8n/#actions",
              "Automatic Pi-hole denylist entry when VirusTotal detections reach pihole_block_min_vt_malicious and the IP is not trusted infrastructure. Logged."),
    "email": (970, 420, 120, 80, "pipe", ["8  E-mail", "score ≥", "email_min_score"], P + "n8n/#actions",
              "E-mail alert for scores ≥ email_min_score."),
    "s7": (1130, 420, 170, 80, "pipe", ["7  Verdict + audit", "rationale EN + PL", "what the AI changed"], P + "n8n/#steps",
           "Step 7: raw CTI (JSONB), the verdict and an audit of what the agent changed and why; the verdict is embedded into vector memory."),
    "dr": (1330, 300, 270, 80, "pipe", ["Deep Recon · hourly", "verdicts ≥ recon_min_score", "AI analyst · no auto-change"],
           P + "n8n/#deep-recon",
           "Deep Recon re-assesses high verdicts with RDAP, crt.sh and urlscan.io; an AI analyst may propose a score, stored in deep_recon."),
    "bl": (1330, 420, 270, 80, "pipe", ["Blocklists · daily", "Gemini candidates → review", "publish → pull request"],
           P + "n8n/#own-blocklists",
           "Blocklist Candidates (Gemini classifies telemetry/tracking names) and Blocklist Publish (one pull request in sentinel-blocklists)."),
    "dnsq": (40, 590, 210, 80, "db", ["dns_queries", "partitioned", "3-month retention"], P + "database/",
             "dns_queries: every query and answer, partitioned with automatic retention."),
    "aicfg": (270, 590, 190, 80, "cfg", ["AI configuration", "settings · prompts", "allow-lists"], P + "database/",
              "Schema cyber_sentinel_ai: settings, versioned prompts, allow-lists, change log."),
    "data": (480, 590, 636, 80, "db", ["pipeline data", "queue · verdicts · audit · raw CTI (JSONB) · api_call_log"],
             P + "database/",
             "Queue (v_pending_observables), verdicts, audit, raw CTI payloads and the API call log."),
    "mem": (1130, 590, 170, 80, "ai", ["vector memory", "embedded verdicts", "pgvector"], P + "database/",
            "pgvector: embedded past verdicts, searched by the agent's historical_verdicts tool."),
    "rdb": (1330, 590, 270, 80, "db", ["deep_recon · blocklists", "results · entries", "publish log"], P + "database/",
            "Deep Recon results, blocklist entries (candidate, approved, malicious) and the publish log."),
    "you": (40, 760, 120, 56, "sbx", ["You", "sandbox.<suffix>"], P + "sandbox/usage/",
            "You open a suspicious link in the sandbox browser, through Nginx (sandbox.<suffix>)."),
    "chrome": (190, 760, 170, 56, "sbx", ["sandbox-browser", "ungoogled-chromium"], P + "sandbox/#containers",
               "Isolated ungoogled-chromium on an internal network without a route out."),
    "mitm": (390, 760, 150, 56, "sbx", ["mitmproxy", "the only way out"], P + "sandbox/#tls-interception",
             "mitmproxy: the sandbox's only egress; logs every URL, status and upstream TLS."),
    "inet2": (570, 760, 120, 56, "ext", ["Internet"], P + "sandbox/#networks", "The internet, reached only through mitmproxy."),
    "sbph": (190, 846, 170, 56, "sbx", ["sandbox-pihole", "no adlists · logs DNS"], P + "sandbox/#containers",
             "The sandbox's own Pi-hole without adlists: everything resolves, everything is logged."),
    "sblog": (390, 846, 150, 56, "sbx", ["sandbox_log_", "processor"], P + "sandbox/data/#ingestion",
              "sandbox_log_processor stores hosts, IPs, URLs and payload hashes."),
    "sbdb": (570, 846, 150, 56, "sbx", ["cyber_sentinel_", "sandbox (db)"], P + "sandbox/data/",
             "Database cyber_sentinel_sandbox, kept apart from dns_queries."),
    "scan": (750, 846, 140, 56, "pipe", ["Sandbox Scan", "n8n · CTI checks"], P + "n8n/#sandbox-scan",
             "n8n Sandbox Scan: ThreatFox, URLhaus, MalwareBazaar, urlscan.io; new hits are e-mailed."),
    "vault": (930, 760, 190, 56, "plat", ["HashiCorp Vault", "secrets (KV) · PKI CA"], P + "deployment/#secrets",
              "HashiCorp Vault: API keys and credentials for n8n (read-only token) and the per-environment CA (pki, pki_int)."),
    "pki": (1150, 760, 170, 56, "plat", ["cs-pki-renew", "daily · AppRole"], P + "deployment/#tls-certificates",
            "Daily cron job: renews a certificate < 30 days before expiry, nginx -t, reload."),
    "nginx": (1350, 760, 250, 56, "plat", ["Nginx · TLS proxy", "*.<suffix> · certs from Vault PKI"],
              P + "deployment/#tls-certificates", "Nginx terminates TLS for every web UI."),
    "prom": (930, 846, 190, 56, "plat", ["Prometheus", "node_exporter · cs_tls"], "#4-platform",
             "Prometheus + node_exporter: host metrics and the cs_tls certificate metrics."),
    "uis": (1150, 846, 450, 56, "plat", ["Web UIs", "n8n · AI Config · Pi-hole · Portainer · Vault · Sandbox"],
            P + "deployment/#after-deployment", "Every web UI is reached through Nginx over HTTPS."),
}

# ---------------------------------------------------------------- edges
# id: (from, to, colour, path, dashed, both_ends, label, label_xy)
E = {
    "client-pihole": ("client", "pihole", "dns", "M180 123 H216", False, False, "", None),
    "pihole-unbound": ("pihole", "unbound", "dns", "M370 123 H406", False, False, "", None),
    "unbound-internet": ("unbound", "internet", "dns", "M560 123 H596", False, False, "", None),
    "github-pihole": ("github", "pihole", "dns", "M1465 92 V64 H300 V88", True, False, "adlists → gravity", (880, 59)),
    "pihole-logproc": ("pihole", "logproc", "dns", "M240 154 V286", True, False, "pihole.log", (248, 222)),
    "logproc-dnsq": ("logproc", "dnsq", "dns", "M60 350 V586", False, False, "", None),
    "dnsq-data": ("dnsq", "data", "db", "M145 670 V690 H560 V674", False, False, "v_pending_observables", (360, 685)),
    "aicfg-s1": ("aicfg", "s1", "cfg", "M400 590 V384", False, False, "", None),
    "data-s2": ("data", "s2", "db", "M560 590 V384", False, False, "", None),
    "s1-s2": ("s1", "s2", "pipe", "M470 340 H486", False, False, "", None),
    "s2-s3": ("s2", "s3", "pipe", "M630 340 H646", False, False, "", None),
    "s3-s4": ("s3", "s4", "pipe", "M790 340 H806", False, False, "yes", (798, 296)),
    "s4-s5": ("s4", "s5", "pipe", "M950 340 H966", False, False, "", None),
    "s5-s6": ("s5", "s6", "pipe", "M1110 340 H1126", False, False, "", None),
    "s3-vt": ("s3", "vt", "api", "M720 300 V240", True, True, "", None),
    "s4-enrich": ("s4", "enrich", "api", "M880 300 V240", True, True, "", None),
    "s6-gemini": ("s6", "gemini", "api", "M1215 300 V240", True, True, "", None),
    "s3-clean": ("s3", "clean", "pipe", "M720 380 V416", False, False, "no", (728, 402)),
    "clean-data": ("clean", "data", "db", "M720 500 V586", False, False, "", None),
    "s6-s7": ("s6", "s7", "pipe", "M1215 380 V416", False, False, "", None),
    "s6-mem": ("s6", "mem", "ai", "M1300 340 H1309 V630 H1304", True, True, "", None),
    "s7-email": ("s7", "email", "pipe", "M1130 445 H1094", False, False, "", None),
    "s7-block": ("s7", "block", "pipe", "M1140 500 V514 H880 V504", False, False, "", None),
    "s7-data": ("s7", "data", "db", "M1130 485 H1110 V586", False, False, "", None),
    "s7-mem": ("s7", "mem", "ai", "M1215 500 V586", False, False, "embedding", (1222, 552)),
    "block-pihole": ("block", "pihole", "pipe", "M830 500 V530 H310 V158", False, False, "add to denylist", (650, 545)),
    "aiui-aicfg": ("aiui", "aicfg", "cfg", "M250 447 H290 V586", False, False, "", None),
    "dr-recon": ("dr", "recon", "api", "M1465 300 V240", True, True, "", None),
    "dr-rdb": ("dr", "rdb", "db", "M1600 340 H1612 V630 H1604", True, False, "", None),
    "bl-rdb": ("bl", "rdb", "db", "M1465 500 V586", False, False, "", None),
    "bl-github": ("bl", "github", "pipe", "M1600 460 H1626 V123 H1604", False, False, "pull request", (1634, 300)),
    "you-chrome": ("you", "chrome", "sbx", "M160 788 H186", False, False, "", None),
    "chrome-mitm": ("chrome", "mitm", "sbx", "M360 788 H386", False, False, "", None),
    "mitm-inet": ("mitm", "inet2", "sbx", "M540 788 H566", False, False, "", None),
    "chrome-sbph": ("chrome", "sbph", "sbx", "M275 816 V842", True, False, "DNS", (282, 834)),
    "mitm-sblog": ("mitm", "sblog", "sbx", "M465 816 V842", True, False, "", None),
    "sbph-sblog": ("sbph", "sblog", "sbx", "M360 874 H386", True, False, "", None),
    "sblog-sbdb": ("sblog", "sbdb", "sbx", "M540 874 H566", False, False, "", None),
    "sbdb-scan": ("sbdb", "scan", "sbx", "M720 874 H746", False, False, "", None),
    "scan-rdb": ("scan", "rdb", "sbx", "M820 846 V714 H1465 V674", True, False, "sandbox hits → malicious list", (1300, 709)),
    "vault-n8n": ("vault", "s7", "plat", "M1110 760 V740 H1122 V528", True, False, "secrets", (1128, 736)),
    "vault-pki": ("vault", "pki", "plat", "M1120 788 H1146", False, True, "", None),
    "pki-nginx": ("pki", "nginx", "plat", "M1320 788 H1346", False, False, "", None),
    "nginx-uis": ("nginx", "uis", "plat", "M1475 816 V842", False, False, "", None),
    "pki-prom": ("pki", "prom", "plat", "M1235 816 V830 H1025 V842", True, False, "cs_tls.prom", (1130, 823)),
}

# ---------------------------------------------------------------- scenarios
def st(edges, nodes, caption, reverse=()):
    return {"edges": edges, "nodes": nodes, "caption": caption, "reverse": list(reverse)}

SCENARIOS = [
    {"id": "dns", "title": "DNS query", "steps": [
        st(["client-pihole"], ["client", "pihole"], "A device asks Pi-hole for a domain."),
        st(["pihole-unbound", "unbound-internet"], ["pihole", "unbound", "internet"],
           "Not blocked: Unbound resolves it recursively, straight from the authoritative servers."),
        st(["pihole-logproc"], ["pihole", "logproc"], "Pi-hole writes the query and its answer to pihole.log."),
        st(["logproc-dnsq"], ["logproc", "dnsq"],
           "dns_log_processor turns the log into rows in dns_queries — with the real client IP."),
        st(["dnsq-data"], ["dnsq", "data"],
           "New domain + IP pairs become observables in the queue (v_pending_observables)."),
    ]},
    {"id": "malicious", "title": "Malicious domain", "steps": [
        st(["aicfg-s1"], ["aicfg", "s1"], "Every minute n8n loads the settings, the active prompt and the threat scale."),
        st(["data-s2", "s1-s2"], ["data", "s1", "s2"],
           "It claims the next observable from the queue — only while the VirusTotal budget allows."),
        st(["s2-s3", "s3-vt"], ["s3", "vt"], "VirusTotal checks the IP: detections reach the gate → continue."),
        st(["s3-s4", "s4-enrich"], ["s4", "enrich"],
           "Enrichment: Shodan InternetDB, ThreatFox, URLhaus and earlier urlscan.io scans."),
        st(["s4-s5"], ["s5"], "compute_threat_score() in PostgreSQL gives a 1–5 score from fixed rules."),
        st(["s5-s6", "s6-gemini", "s6-mem"], ["s6", "gemini", "mem"],
           "The Gemini agent reviews evidence and rule score, looks up similar past verdicts and may move the score by at most ai_max_deviation."),
        st(["s6-s7", "s7-data", "s7-mem"], ["s7", "data", "mem"],
           "Verdict, raw CTI and an audit of what the agent changed are stored; the verdict is embedded into vector memory."),
        st(["s7-email", "s7-block", "block-pihole"], ["email", "block", "pihole"],
           "Score ≥ email_min_score → e-mail. VirusTotal ≥ block threshold and not trusted infrastructure → Pi-hole denylist."),
        st(["client-pihole"], ["client", "pihole"], "The next time any device asks for that domain, Pi-hole blocks it."),
    ]},
    {"id": "clean", "title": "Clean domain", "steps": [
        st(["data-s2", "s1-s2"], ["data", "s1", "s2"], "The next observable is claimed from the queue."),
        st(["s2-s3", "s3-vt"], ["s3", "vt"], "VirusTotal: below vt_gate_min_malicious."),
        st(["s3-clean", "clean-data"], ["clean", "data"],
           "Closed as clean — no further API calls, no AI tokens, not checked again for cache_ttl_days."),
    ]},
    {"id": "recon", "title": "Deep Recon", "steps": [
        st(["dr-rdb"], ["dr", "rdb", "data"], "Every hour Deep Recon takes verdicts scored ≥ recon_min_score.",
           reverse=["dr-rdb"]),
        st(["dr-recon"], ["dr", "recon"],
           "Context the main workflow does not collect: RDAP registration, crt.sh certificate history, the page as urlscan.io sees it."),
        st([], ["dr"], "An AI analyst without tools says whether this confirms the verdict and may propose a score within recon_max_deviation."),
        st(["dr-rdb"], ["dr", "rdb"],
           "The result is stored in deep_recon. Verdicts are never changed automatically — an e-mail when the proposed score differs."),
    ]},
    {"id": "blocklists", "title": "Own blocklists", "steps": [
        st(["bl-rdb"], ["bl", "rdb", "dnsq"],
           "Daily: queried domains whose names look like telemetry or tracking are classified by Gemini (candidates).",
           reverse=["bl-rdb"]),
        st([], ["aiui", "rdb"],
           "You approve or reject the candidates in the AI Config UI; Pi-hole auto-blocks and sandbox hits join the malicious list."),
        st(["bl-github"], ["bl", "github"],
           "Blocklist Publish renders three lists and opens one pull request in sentinel-blocklists — merged by hand."),
        st(["github-pihole"], ["github", "pihole"],
           "Pi-hole pulls the lists as adlists (gravity) and blocks those domains for the whole LAN."),
    ]},
    {"id": "sandbox", "title": "Browser sandbox", "steps": [
        st(["you-chrome"], ["you", "chrome"],
           "You open a suspicious link in the sandbox browser (sandbox.<suffix>, through Nginx)."),
        st(["chrome-sbph"], ["chrome", "sbph"],
           "DNS goes to the sandbox's own Pi-hole: no adlists, everything resolves, everything is logged."),
        st(["chrome-mitm", "mitm-inet"], ["mitm", "inet2"],
           "All traffic leaves through mitmproxy — the only way out; every URL, status and TLS detail is logged."),
        st(["mitm-sblog", "sbph-sblog", "sblog-sbdb"], ["sblog", "sbdb"],
           "sandbox_log_processor stores hosts, IPs, URLs and payload hashes in cyber_sentinel_sandbox."),
        st(["sbdb-scan"], ["scan"],
           "Sandbox Scan checks them against ThreatFox, URLhaus, MalwareBazaar and urlscan.io; new hits are e-mailed."),
        st(["scan-rdb"], ["rdb"], "A confirmed host goes on the malicious list — and from there to every Pi-hole."),
    ]},
    {"id": "platform", "title": "Config, secrets & TLS", "steps": [
        st(["aiui-aicfg"], ["aiui", "aicfg"],
           "You change thresholds and prompts in the AI Config UI; every change is audited."),
        st(["aicfg-s1"], ["aicfg", "s1"], "n8n reads them at the start of every run — nothing is hard-coded in the workflow."),
        st(["vault-n8n"], ["vault"], "API keys and credentials come from HashiCorp Vault at runtime (read-only token)."),
        st(["vault-pki", "pki-nginx"], ["vault", "pki", "nginx"],
           "Daily, cs-pki-renew gets a 90-day certificate from Vault PKI when < 30 days are left and reloads Nginx."),
        st(["nginx-uis"], ["nginx", "uis"],
           "Every web UI is served over HTTPS by Nginx, with certificates from the environment's own CA."),
        st(["pki-prom"], ["pki", "prom"], "Expiry dates and the last renewal go to Prometheus (cs_tls metrics)."),
    ]},
]


# ---------------------------------------------------------------- rendering
def fit(text, size, width, weight):
    """Shrink a font size until the text fits the box (rough width estimate)."""
    k = 0.60 if weight >= 600 else 0.54
    while size > 9 and len(text) * size * k > width - 14:
        size -= 0.5
    return size


def node_svg(nid, x, y, w, h, col, lines, href, tip):
    colour = C[col]
    stroke = colour if col != "ext" else LINE
    title_size = 14 if h >= 60 else 13
    sub_size = 11.5
    n = len(lines)
    line_h = [title_size + 4] + [sub_size + 4] * (n - 1)
    total = sum(line_h)
    cy = y + (h - total) / 2
    out = [f'<a href="{escape(href)}" class="cs-link">',
           f'<g id="n-{nid}" class="cs-node" data-node="{nid}">',
           f"<title>{escape(tip)}</title>",
           f'<rect class="cs-box" x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{CARD}" '
           f'stroke="{stroke}" stroke-width="1.5"/>']
    for i, text in enumerate(lines):
        bold = i == 0
        size = fit(text, title_size if bold else sub_size, w, 600 if bold else 400)
        cy += line_h[i]
        out.append(f'<text x="{x + w / 2:.1f}" y="{cy - 4:.1f}" font-size="{size}" '
                   f'fill="{TEXT if bold else MUTED}" font-weight="{600 if bold else 400}" '
                   f'text-anchor="middle">{escape(text)}</text>')
    out.append("</g></a>")
    return "".join(out)


def edge_svg(eid, frm, to, col, d, dashed, both, label, lxy):
    colour = C[col]
    mk = col
    dash = ' stroke-dasharray="6 4"' if dashed else ""
    start = f' marker-start="url(#s-{mk})"' if both else ""
    out = [f'<g id="e-{eid}" class="cs-edge" data-from="{frm}" data-to="{to}" data-color="{colour}">',
           f'<path class="cs-line" d="{d}" fill="none" stroke="{colour}" stroke-width="2"{dash}'
           f'{start} marker-end="url(#a-{mk})"/>']
    if label:
        x, y = lxy
        anchor = "middle" if eid not in ("pihole-logproc", "s3-clean", "s7-mem", "chrome-sbph",
                                         "vault-n8n") else "start"
        rot = ""
        if eid == "bl-github":  # runs along the vertical line on the right edge
            anchor, rot = "middle", f' transform="rotate(-90 {x} {y})"'
        out.append(f'<text class="cs-elabel" x="{x}" y="{y}" font-size="11.5" fill="{colour}" '
                   f'text-anchor="{anchor}"{rot}>{escape(label)}</text>')
    out.append("</g>")
    return "".join(out)


def build():
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
             f'font-family="Inter, DejaVu Sans, sans-serif" class="cs-flow-svg" role="img" '
             f'aria-labelledby="cs-flow-title">',
             '<title id="cs-flow-title">Cyber Sentinel — data flow and decision points</title>',
             "<defs>"]
    for name, colour in C.items():
        parts.append(f'<marker id="a-{name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                     f'orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{colour}"/></marker>')
        parts.append(f'<marker id="s-{name}" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" '
                     f'orient="auto"><path d="M10,0 L0,5 L10,10 z" fill="{colour}"/></marker>')
    parts.append("</defs>")
    data = {"scenarios": SCENARIOS,
            "nodes": {k: {"tip": v[7]} for k, v in N.items()},
            "edges": {k: {"from": v[0], "to": v[1], "color": C[v[2]], "both": v[5]} for k, v in E.items()}}
    parts.append(f'<metadata id="cs-flow-data">{escape(json.dumps(data, ensure_ascii=False))}</metadata>')
    parts.append(f'<rect width="{W}" height="{H}" fill="{BG}"/>')
    parts.append(f'<text x="40" y="34" font-size="20" fill="{TEXT}" font-weight="700">'
                 f"Cyber Sentinel — data flow and decision points</text>")
    for x, y, w, h, col, label, lx, ly, anchor in BANDS:
        parts.append(f'<rect class="cs-band" x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{BAND}" '
                     f'stroke="{LINE}" stroke-width="1.5"/>')
        if label:
            parts.append(f'<text x="{lx}" y="{ly}" font-size="13" fill="{C[col]}" font-weight="700" '
                         f'text-anchor="{anchor}">{escape(label)}</text>')
    for x, y, col, label, anchor in FREE_LABELS:
        parts.append(f'<text x="{x}" y="{y}" font-size="13" fill="{C[col]}" font-weight="700" '
                     f'text-anchor="{anchor}">{escape(label)}</text>')
    parts.append('<g class="cs-edges">')
    for eid, e in E.items():
        parts.append(edge_svg(eid, *e))
    parts.append("</g>")
    parts.append('<g class="cs-nodes">')
    for nid, n in N.items():
        parts.append(node_svg(nid, *n))
    parts.append("</g>")
    parts.append('<g class="cs-tokens"></g>')
    parts.append("</svg>\n")
    return "".join(parts)


def validate():
    for eid, (frm, to, *_rest) in E.items():
        assert frm in N and to in N, f"edge {eid}: unknown node"
    for sc in SCENARIOS:
        for s in sc["steps"]:
            for e in s["edges"] + s["reverse"]:
                assert e in E, f"scenario {sc['id']}: unknown edge {e}"
            for n in s["nodes"]:
                assert n in N, f"scenario {sc['id']}: unknown node {n}"


if __name__ == "__main__":
    validate()
    svg = build()
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(svg)
    print(f"written {os.path.normpath(OUT)}: {len(N)} nodes, {len(E)} edges, "
          f"{len(SCENARIOS)} scenarios, {len(svg)} bytes")
