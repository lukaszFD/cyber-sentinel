"""
Cyber Sentinel — AI config editor.

Small server-rendered web UI for the data that drives the n8n AI pipeline
(schema cyber_sentinel_ai): pipeline/scoring settings, versioned AI Agent
prompt, trusted infrastructure, manual domain allow-list + exclusions, the
threat-scale wording, the Deep Recon results and prompt, and the own
blocklists (review queue, name patterns, classifier prompt). Connects to
Postgres as a dedicated least-privilege role (see
config/postgres/db_ai_config_editor.sql) — never as postgres or as the n8n
app role.

Every write transaction sets `cyber_sentinel_ai.actor` to the logged-in UI
user, so the audit trigger records who changed what.

Configuration (environment):
    AI_UI_SECRET_KEY        Flask session key, >= 32 chars (required)
    AI_UI_USERS             JSON object {"user": "password-or-werkzeug-hash"}
    AI_UI_DB_HOST / AI_UI_DB_PORT / AI_UI_DB_NAME
    AI_UI_DB_USER / AI_UI_DB_PASSWORD
    AI_UI_COOKIE_SECURE     "true" (default) / "false" for local http testing
    AI_UI_SESSION_HOURS     session lifetime, default 8
    AI_UI_VT_API_KEY        VirusTotal key for live simulator lookups (optional)
    AI_UI_ABUSE_API_KEY     abuse.ch key for live ThreatFox / URLhaus (optional)
    AI_UI_RESOLVER          DNS server for live lookups, default 10.10.10.2 (Unbound)
    AI_UI_VT_MIN_INTERVAL / AI_UI_VT_DAILY_LIMIT / AI_UI_LIVE_CACHE_SECONDS
                            live-lookup quota guard, see live_lookup.py
"""

import difflib
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from datetime import timedelta
from decimal import Decimal, InvalidOperation
from functools import wraps
from urllib.parse import urlparse

import psycopg
from psycopg.rows import dict_row

import link_reduce
from psycopg.types.json import Jsonb
from flask import (Flask, abort, flash, jsonify, redirect, render_template, request,
                   session, url_for)
from flask import g as flask_g
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

import live_lookup

log = logging.getLogger("ai-config-ui")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


# ============================================================
# Configuration
# ============================================================

def _env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        raise RuntimeError(f"Environment variable {name} is required")
    return value


def _load_users():
    raw = _env("AI_UI_USERS", required=True)
    try:
        users = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("AI_UI_USERS must be a JSON object {\"user\": \"password\"}") from exc
    if not isinstance(users, dict) or not users:
        raise RuntimeError("AI_UI_USERS must contain at least one user")
    for name, secret in users.items():
        if not isinstance(secret, str) or len(secret) < 12:
            raise RuntimeError(f"AI_UI_USERS: password for '{name}' must be a string of >= 12 characters")
    return users


SECRET_KEY = _env("AI_UI_SECRET_KEY", required=True)
if len(SECRET_KEY) < 32:
    raise RuntimeError("AI_UI_SECRET_KEY must be at least 32 characters")

USERS = _load_users()

DB_PARAMS = {
    "host": _env("AI_UI_DB_HOST", "postgres_db"),
    "port": int(_env("AI_UI_DB_PORT", "5432")),
    "dbname": _env("AI_UI_DB_NAME", "cyber_intelligence"),
    "user": _env("AI_UI_DB_USER", required=True),
    "password": _env("AI_UI_DB_PASSWORD", required=True),
    "connect_timeout": 5,
    "application_name": "ai-config-ui",
    # Queries use unqualified names; pin the path here instead of relying on
    # the role-level setting alone.
    "options": "-c search_path=cyber_sentinel_ai,cyber_sentinel",
}

app = Flask(__name__)
# One proxy hop: nginx-proxy. Only trusted for X-Forwarded-For/-Proto.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_NAME="ai_cfg_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=_env("AI_UI_COOKIE_SECURE", "true").lower() != "false",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=int(_env("AI_UI_SESSION_HOURS", "8"))),
    MAX_CONTENT_LENGTH=512 * 1024,
)


# ============================================================
# Domain rules (kept in one place, used by validation + templates)
# ============================================================

KNOWN_PLACEHOLDERS = {"THREAT_SCALE", "MAX_DEVIATION"}
REQUIRED_PLACEHOLDERS = ["[[THREAT_SCALE]]", "[[MAX_DEVIATION]]"]
PLACEHOLDER_RE = re.compile(r"\[\[([A-Za-z0-9_]+)\]\]")
VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,20}$")
# Same pattern sp_sync_domain_allowlist() uses for staged Tranco rows.
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

# Business description of every ai_settings key, shown on the Settings page.
# The page shows "label" + "what" + the two effects only — no table, column
# or function names. "stage" ties each key to a step of PIPELINE_STEPS.
# Keys not listed here (added later in db_ai_pipeline.sql) only have to
# be numeric. Every key currently in db_ai_pipeline.sql is cast to INT by
# its consumers, so all known keys are integer-only.
# "switch": True renders an On/Off selector instead of a number field.
# "text": True marks a text setting (ai_settings.text_value, e.g. ai_model):
# a text field checked against "pattern" instead of a number.
SETTING_HELP = {
    "allowlist_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 1, "switch": True,
        "label": "Skip popular and trusted domains",
        "what": "Well-known websites (the most visited sites worldwide plus the domains you added on the "
                "Allow-list page) are not checked at all. This keeps the free daily lookup budget for "
                "domains nobody has vouched for.",
        "raise": "On — popular sites such as google.com or wp.pl are never checked. The lookup budget lasts "
                 "for unknown domains and big sites stop producing false alarms.",
        "lower": "Off — every domain your network visits is checked. The daily budget runs out much sooner "
                 "and large sites with a few unreliable detections can trigger alerts.",
    },
    "cache_ttl_days": {
        "min": 1, "max": 365, "integer": True, "stage": 1,
        "label": "Re-check a domain after (days)",
        "what": "How long a verdict stays valid. A domain already checked is not checked again during this "
                "period. Only domains visited within the same period are picked up.",
        "raise": "Fewer repeat checks and a smaller share of the daily lookup budget — but a site that turns "
                 "malicious after a clean verdict is noticed later.",
        "lower": "Verdicts stay fresher, at the cost of more lookups. Very short periods can use up the daily "
                 "budget on a busy network.",
    },
    "vt_daily_limit": {
        "min": 1, "max": 100000, "integer": True, "stage": 2,
        "label": "Antivirus checks per day",
        "what": "Your VirusTotal daily quota (free account: 500). Every check uses one. When they are used up, "
                "checking stops until the quota resets at 02:00 (summer) / 01:00 (winter) Polish time.",
        "raise": "Only with a paid VirusTotal plan — above your real quota the checks fail.",
        "lower": "Leaves part of the quota for other use, e.g. the live lookups in the Simulator.",
    },
    "vt_per_minute_limit": {
        "min": 1, "max": 1000, "integer": True, "stage": 2,
        "label": "Antivirus checks per minute",
        "what": "How many checks may start within one minute (free account: 4). The workflow runs every minute "
                "and checks one domain per run, so with the default schedule this only matters when runs overlap "
                "or when the schedule is set to run more often.",
        "raise": "A backlog is cleared faster, if the schedule runs often enough. Above your plan's limit "
                 "VirusTotal refuses checks.",
        "lower": "Slower and steadier use of the quota.",
    },
    "vt_reserve_per_hour": {
        "min": 0, "max": 100, "integer": True, "stage": 2,
        "label": "Keep for later (checks per remaining hour)",
        "what": "When there is a backlog, checks run as fast as the per-minute limit allows, but this many "
                "checks per hour left until the quota resets are kept back for domains your devices visit "
                "later. Example: 5 at 18:00 keeps 40 checks for the 8 hours until 02:00.",
        "raise": "More checks stay free for the evening and night — a big backlog is cleared more slowly.",
        "lower": "0 — the whole quota is spent as soon as there is work; domains visited late in the day may "
                 "wait until the next day.",
    },
    "vt_gate_min_malicious": {
        "min": 0, "max": 100, "integer": True, "stage": 2,
        "label": "Deep analysis from (antivirus detections)",
        "what": "How many antivirus engines must flag a domain before it gets the full treatment: a check "
                "against two additional threat databases, an AI-written explanation and an e-mail. Domains "
                "below this number get a quick automatic verdict only.",
        "raise": "Only clearly suspicious domains get deep analysis — lower AI cost, fewer e-mails. Threats that "
                 "few engines recognise yet are judged on the quick check alone.",
        "lower": "More domains get deep analysis and an e-mail. Higher AI cost and more noise from domains that "
                 "only one or two engines flag.",
    },
    "vt_domain_lookup_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 2, "switch": True,
        "label": "Ask the antivirus engines about the domain too",
        "what": "The first check is about the server. When it is flagged, VirusTotal is asked about the domain "
                "itself as well: on a server shared by many sites the detections often belong to a neighbour. "
                "One more check from the daily quota for every domain that goes to deep analysis.",
        "raise": "On — a clean site on a flagged shared server is only watched (score 2), and a domain that is "
                 "flagged itself is recognised even when its server is not.",
        "lower": "Off — the score rests on the server's detections alone.",
    },
    "shodan_internetdb_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 2, "switch": True,
        "label": "Check what runs on the server (Shodan)",
        "what": "Every domain's IP is looked up in Shodan's free database: open ports, server software, known "
                "vulnerabilities and how many other websites share the server. Free and without a daily limit; "
                "the data is refreshed weekly. It helps the AI analyst — e.g. a detection on a server shared by "
                "hundreds of sites may belong to a neighbour — and is shown in the alert e-mail. It does not "
                "change the score.",
        "raise": "On — the AI analyst and the e-mail see what runs on the server.",
        "lower": "Off — no Shodan lookups.",
    },
    "urlscan_search_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 2, "switch": True,
        "label": "Look up earlier page scans (urlscan.io)",
        "what": "During deep analysis, the system also asks urlscan.io whether anyone scanned the domain's web "
                "page recently: page title, final address, server and whether urlscan.io found it malicious. "
                "Nothing is visited — only existing scans are read. The result helps the AI analyst and is "
                "shown in the alert e-mail; it does not change the score.",
        "raise": "On — the AI analyst and the e-mail see what the page looked like when it was scanned.",
        "lower": "Off — no urlscan.io lookups in the main check.",
    },
    "urlscan_search_days": {
        "min": 1, "max": 365, "integer": True, "stage": 2,
        "label": "Use page scans not older than (days)",
        "what": "Earlier urlscan.io scans older than this are ignored during deep analysis.",
        "raise": "Older scans count too — more domains have some page information, but it may be out of date.",
        "lower": "Only fresh scans count — the information is current, but fewer domains have any.",
    },
    "vt_low_max": {
        "min": 0, "max": 100, "integer": True, "stage": 3,
        "label": "Low-risk ceiling (antivirus detections)",
        "what": "Up to this many antivirus detections a domain is treated as low risk: it is only watched "
                "(score 2, Monitor), nobody needs to act.",
        "raise": "More domains are only watched instead of being sent for manual review.",
        "lower": "Fewer detections are enough to ask for a manual review (score 3).",
    },
    "vt_medium_max": {
        "min": 0, "max": 100, "integer": True, "stage": 3,
        "label": "Malicious from (antivirus detections, above this number)",
        "what": "Above this many antivirus detections a domain is considered malicious (score 4, Block). "
                "Between the low-risk ceiling and this number it needs manual review (score 3).",
        "raise": "More engines must agree before a domain is called malicious — fewer false alarms, later reaction.",
        "lower": "A domain is called malicious with fewer engines agreeing — faster reaction, more false alarms.",
    },
    "vt_big_player_noise_max": {
        "min": 0, "max": 100, "integer": True, "stage": 3,
        "label": "Tolerated detections for trusted providers",
        "what": "Large providers listed under Allow-list → Trusted infrastructure (Google, Microsoft, Cloudflare, ...) always "
                "collect a few false detections because millions of sites share their servers. Up to this "
                "many detections are ignored for them.",
        "raise": "Trusted providers stay clean even with more detections.",
        "lower": "Even one or two detections on a trusted provider count. Their score still stays at 2 "
                 "(Monitor) unless a known malware family is identified.",
    },
    "eval_daily_limit": {
        "min": 0, "max": 500, "integer": True, "stage": 4,
        "label": "Prompt tests: questions in 24 hours",
        "what": "How many questions the Prompt tests page may ask Gemini in 24 hours. The free plan allows 500 "
                "requests a day for all AI steps together, also those of another environment with the same key. "
                "A bigger test continues the next day. 0 stops prompt tests.",
        "raise": "Prompt tests finish sooner, but less is left for real verdicts.",
        "lower": "More of the free limit stays for real verdicts; a test takes longer.",
    },
    "shared_ip_min_sites": {
        "min": 2, "max": 100, "integer": True, "stage": 3,
        "label": "A server counts as shared from (other sites)",
        "what": "When urlscan.io has seen at least this many other websites on the same server, detections of the "
                "server alone do not raise a clean domain above score 2. Platforms that give away subdomains "
                "(the exclusions on the Allow-list page) always count as shared.",
        "raise": "Fewer servers count as shared — more manual reviews of sites that only share a server.",
        "lower": "A server with a few sites is enough — a small group of malicious sites on one server could be "
                 "taken for neighbours.",
    },
    "tf_active_days": {
        "min": 1, "max": 3650, "integer": True, "stage": 3,
        "label": "Threat report counts as current for (days)",
        "what": "A report in the malware-infrastructure database (ThreatFox) counts as an active threat when it "
                "was seen within this many days. An active report is the strongest signal and the only way to "
                "the highest score, 5 (Critical).",
        "raise": "Older reports still count as active — more Critical verdicts.",
        "lower": "Only very recent reports count; older ones only raise the score moderately.",
    },
    "tf_active_vt_min": {
        "min": 0, "max": 100, "integer": True, "stage": 3,
        "label": "Critical alert needs (antivirus detections)",
        "what": "A Critical verdict (score 5, Block + Alert) needs an active threat report AND either at least "
                "this many antivirus detections or a named malware family.",
        "raise": "Critical needs stronger antivirus confirmation (a named malware family still qualifies).",
        "lower": "An active threat report becomes Critical with weaker antivirus support.",
    },
    "ai_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 4, "switch": True,
        "label": "Use the AI for suspicious domains",
        "what": "Domains that pass the VirusTotal check are sent to the AI (Google Gemini) with their evidence, and "
                "it may correct the rule score. Off: the score comes from the rules only and nothing is sent to "
                "Gemini; verdicts, e-mails and Pi-hole blocking keep working. The kill switch of the AI inventory.",
        "raise": "On — the AI reviews suspicious domains (domain names leave the house, see AI Inventory).",
        "lower": "Off — rule-based verdicts only; no data goes to Gemini.",
    },
    "ai_model": {
        "text": True, "pattern": r"^gemini-[a-z0-9][a-z0-9.\-]{0,58}$", "stage": 4,
        "label": "AI model (Google Gemini)",
        "what": "The Gemini model that answers in every AI step: the AI analyst here, Deep Recon and the "
                "blocklist classifier. The same name is recorded with each verdict, so the history always shows "
                "which model gave it. Use a model id from Google AI Studio, e.g. gemini-3.1-flash-lite.",
        "raise": "A larger model (e.g. a Pro one) — more careful answers, slower, uses more of the paid or free quota.",
        "lower": "A smaller model (e.g. a Flash-Lite one) — faster and cheaper, simpler explanations.",
    },
    "ai_max_deviation": {
        "min": 0, "max": 4, "integer": True, "stage": 4,
        "label": "How far the AI may change the score (points)",
        "what": "The score comes from fixed rules. The AI explains it and may correct it by at most this many "
                "points, only when the evidence clearly justifies it (for example: only adware, only "
                "unreliable engines, a security researcher's sinkhole).",
        "raise": "The AI can overrule the rules more — more judgement, less predictable results.",
        "lower": "0 — the AI only explains; the final score always equals the rule score.",
    },
    "email_min_score": {
        "min": 1, "max": 5, "integer": True, "stage": 5,
        "label": "E-mail alerts from score",
        "what": "Domains that went through deep analysis and reached at least this score are reported by "
                "e-mail. Domains with a quick verdict only are never e-mailed.",
        "raise": "4 — only Malicious and Critical; 5 — only Critical. Fewer e-mails.",
        "lower": "3 — also domains that need a manual review. More e-mails.",
    },
    "pihole_block_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 6, "switch": True,
        "label": "Block malicious domains automatically",
        "what": "Domains with enough antivirus detections are added to the Pi-hole block list right after "
                "the check, so no device in the network can reach them any more. Domains of trusted "
                "providers are never blocked. Every block is listed at the bottom of this section.",
        "raise": "On — the network is protected within minutes of the first visit, without waiting for you.",
        "lower": "Off — nothing is blocked automatically; you decide based on the e-mails.",
    },
    "pihole_block_min_vt_malicious": {
        "min": 1, "max": 100, "integer": True, "stage": 6,
        "label": "Block from (antivirus detections)",
        "what": "How many antivirus engines must flag a domain before it is blocked automatically. Blocking "
                "works on the domain name; to unblock, remove it in Pi-hole (Domains → Denylist) or let "
                "the AI propose it.",
        "raise": "Only domains many engines agree on are blocked — fewer sites blocked by mistake.",
        "lower": "Blocking starts earlier — more protection, but a legitimate site may be blocked now and then.",
    },
    "pihole_block_min_score": {
        "min": 1, "max": 5, "integer": True, "stage": 6,
        "label": "Block only from (final score)",
        "what": "The final score, after the AI had its say, must be at least this high as well. A domain with "
                "enough detections that the AI judged harmless stays reachable and is listed as 'kept'.",
        "raise": "Only domains with a high final score are blocked — fewer mistakes, less automatic protection.",
        "lower": "1 — the antivirus detections alone decide, whatever the AI says.",
    },
    "unblock_review_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 6, "switch": True,
        "label": "Propose domains to unblock",
        "what": "A domain that was blocked automatically some time ago is checked again. When nothing speaks "
                "against it any more, the AI may propose to unblock it. You decide on the page Unblock proposals; "
                "nothing is unblocked without your click.",
        "raise": "On — wrong or outdated blocks come to light by themselves.",
        "lower": "Off — a blocked domain stays blocked until you remove it in Pi-hole.",
    },
    "unblock_daily_limit": {
        "min": 1, "max": 50, "integer": True, "stage": 6,
        "label": "Blocked domains checked again per day",
        "what": "At most this many a UTC day, the longest blocked first. Each one costs two VirusTotal requests "
                "from the main pipeline's daily budget and at most one question to the AI.",
        "raise": "Old blocks are reviewed faster; less VirusTotal budget left for your network's domains.",
        "lower": "Keeps the budget for the main pipeline.",
    },
    "unblock_min_age_days": {
        "min": 1, "max": 365, "integer": True, "stage": 6,
        "label": "Check again after (days blocked)",
        "what": "A domain is checked again only when it was blocked at least this many days ago.",
        "raise": "Fresh threats have more time to be recognised by other sources.",
        "lower": "Wrong blocks are found sooner.",
    },
    "unblock_keep_days": {
        "min": 7, "max": 365, "integer": True, "stage": 6,
        "label": "Do not ask again for (days)",
        "what": "After you or the AI decided to keep a domain blocked, it is not proposed again for this long.",
        "raise": "Fewer repeated questions about the same domain.",
        "lower": "A changed situation is noticed sooner.",
    },
    "recon_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 7, "switch": True,
        "label": "Take a second look at high-scored domains",
        "what": "Once an hour, a domain that received a high score gets a second look with information the first "
                "check does not collect: when the domain was registered, its certificate history, and what its "
                "web page shows (urlscan.io opens it from its own servers — never from your network). An AI "
                "analyst then says whether this confirms the score and may propose a different one. Nothing is "
                "changed or blocked automatically; results are on the Deep recon page.",
        "raise": "On — every high-scored domain gets a second opinion within about an hour.",
        "lower": "Off — no second look; the Deep recon page stops filling up.",
    },
    "recon_min_score": {
        "min": 1, "max": 5, "integer": True, "stage": 7,
        "label": "Second look from score",
        "what": "Domains whose final score reached at least this value get the second look.",
        "raise": "4 — only malicious and critical domains. Fewer page scans, the daily limit lasts longer.",
        "lower": "3 — also domains that need a manual review, where extra context helps most to decide.",
    },
    "recon_max_deviation": {
        "min": 0, "max": 4, "integer": True, "stage": 7,
        "label": "How far the second look may move the score (points)",
        "what": "The AI analyst may propose a score at most this many points away from the verdict. The verdict "
                "itself is not changed — the proposal is shown on the Deep recon page and e-mailed.",
        "raise": "The second look can disagree more strongly, e.g. turn a 3 into a 5 when the page is a clear "
                 "phishing site.",
        "lower": "0 — the analyst only confirms or contradicts; it never proposes another score and no e-mail "
                 "is sent.",
    },
    "recon_email_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 7, "switch": True,
        "label": "E-mail when the second look changes the score",
        "what": "An e-mail with the old and the proposed score, the reason, the page and the domain history is "
                "sent when the AI analyst proposes a higher score than the verdict (a lower one only with the "
                "switch below).",
        "raise": "On — you hear about every disagreement.",
        "lower": "Off — check the Deep recon page yourself.",
    },
    "recon_email_on_downgrade": {
        "min": 0, "max": 1, "integer": True, "stage": 7, "switch": True,
        "label": "Also e-mail when the second look lowers the score",
        "what": "The alert e-mail for the verdict has already gone out. When the second look only lowers the "
                "score (e.g. 3 to 2), that second e-mail is mostly noise, so by default a lower score is shown "
                "on the Deep recon page only. A higher score is always e-mailed (when e-mails for the second "
                "look are on).",
        "raise": "On — an e-mail for every lowered score too (two e-mails for many verdicts).",
        "lower": "Off — one e-mail per verdict unless the second look raises the score.",
    },
    "recon_lookback_days": {
        "min": 1, "max": 90, "integer": True, "stage": 7,
        "label": "Only verdicts from the last (days)",
        "what": "Older verdicts are not queued. Keeps the first run after switching this on (or after lowering "
                "the score threshold) from going through months of history.",
        "raise": "Older verdicts get a second look too — more history, more of the daily limit used at once.",
        "lower": "Only recent verdicts get a second look.",
    },
    "recon_reuse_days": {
        "min": 0, "max": 90, "integer": True, "stage": 7,
        "label": "Reuse an existing page scan for (days)",
        "what": "When urlscan.io already has a scan of the domain younger than this, it is used instead of "
                "a new one, and the domain gets no second look again during this period.",
        "raise": "Fewer new scans — but a page that changed in the meantime is described as it was.",
        "lower": "0 — always a new scan; uses more of the daily limit.",
    },
    "recon_daily_limit": {
        "min": 0, "max": 1000, "integer": True, "stage": 7,
        "label": "New page scans per day (at most)",
        "what": "When this many new page scans were made today, the second look pauses until midnight. Reused "
                "scans do not count. The urlscan.io free plan allows 1000 unlisted or 50 private scans per day.",
        "raise": "More domains get a second look on busy days.",
        "lower": "Keeps the urlscan.io quota free for other use; the queue waits for the next day sooner.",
    },
    "recon_private_scans": {
        "min": 0, "max": 1, "integer": True, "stage": 7, "switch": True,
        "label": "Private page scans",
        "what": "Unlisted scans are not shown in urlscan.io's public feed, but urlscan.io and its security "
                "partners can still see them. Private scans are visible only to your account. The free plan "
                "allows 50 private scans per day.",
        "raise": "On — private scans. Keep the daily limit at 50 or lower.",
        "lower": "Off — unlisted scans (up to 1000 per day on the free plan).",
    },
    "blocklist_publish_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 8, "switch": True,
        "label": "Publish the lists to GitHub",
        "what": "Once a day the lists are compared with the sentinel-blocklists repository. When they differ, one "
                "pull request is opened or updated; you merge it on GitHub and Pi-hole picks the change up on its "
                "next list update. The publish log on the Blocklists page shows every run.",
        "raise": "On — a pull request appears whenever the lists change. Keep it off on the dev server.",
        "lower": "Off — dry run: nothing is sent to GitHub, the log still shows what would change.",
    },
    "blocklist_malicious_ttl_days": {
        "min": 1, "max": 3650, "integer": True, "stage": 8,
        "label": "Keep malicious domains on the list for (days)",
        "what": "A domain that Pi-hole blocked automatically stays on the public malicious list this long after its "
                "last block. Every new block starts the period again.",
        "raise": "Old threats stay blocked longer, also on the backup Pi-hole.",
        "lower": "The list stays short and current; a domain that returns is listed again after its next detection.",
    },
    "blocklist_ai_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 8, "switch": True,
        "label": "Look for telemetry and tracking with AI",
        "what": "Once a day, domains your devices reached whose name looks like telemetry or tracking (see Name "
                "patterns on the Blocklists page) are shown to the AI, without any antivirus lookups. Likely "
                "telemetry and tracking domains wait for your approval; nothing is blocked before that.",
        "raise": "On — new candidates appear on the Blocklists page and you get an e-mail about them.",
        "lower": "Off — only the malicious list and domains you add yourself are published.",
    },
    "blocklist_auto_approve_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 8, "switch": True,
        "label": "Approve obvious telemetry and tracking automatically",
        "what": "New candidates with high confidence and low breakage risk go on the list without a click. Allow-listed "
                "domains and domains you rejected before never do. The pull request on GitHub still waits for you.",
        "raise": "On — you only see the candidates that need a decision. Automatic approvals are on the Blocklists page "
                 "under approved, by: auto; Remove takes one back for good.",
        "lower": "Off — every candidate waits for your approval.",
    },
    "blocklist_ai_daily_limit": {
        "min": 1, "max": 2000, "integer": True, "stage": 8,
        "label": "Domains checked by AI per day (at most)",
        "what": "Caps the AI work per day. Domains that do not fit wait for the next day, most queried first.",
        "raise": "A backlog is cleared faster; more AI requests per day.",
        "lower": "Fewer AI requests; new domains take longer to be proposed.",
    },
    "blocklist_ai_batch_size": {
        "min": 1, "max": 100, "integer": True, "stage": 8,
        "label": "Domains per AI request",
        "what": "How many domains the AI looks at in one request.",
        "raise": "Fewer requests (helps with the free plan's per-minute limit); a failed request delays more domains.",
        "lower": "More, smaller requests; a failure affects fewer domains.",
    },
    "blocklist_lookback_days": {
        "min": 1, "max": 90, "integer": True, "stage": 8,
        "label": "Consider domains from the last (days)",
        "what": "Only domains your devices reached within this period are considered.",
        "raise": "Rarely used domains are found too.",
        "lower": "Only current traffic counts.",
    },
    "blocklist_min_queries": {
        "min": 1, "max": 100000, "integer": True, "stage": 8,
        "label": "Queried at least (times)",
        "what": "Telemetry calls home again and again; a domain asked for only once or twice is skipped. Answers "
                "Pi-hole serves from its cache are not counted, so real numbers are higher.",
        "raise": "Only the chattiest domains are checked — fewer AI requests.",
        "lower": "Occasional domains are checked too.",
    },
    "blocklist_ai_min_confidence": {
        "min": 1, "max": 3, "integer": True, "stage": 8,
        "label": "Propose from AI confidence (1 low · 2 medium · 3 high)",
        "what": "AI answers below this confidence are kept for reference but not proposed for review.",
        "raise": "3 — only well-known telemetry and tracking endpoints reach the review queue.",
        "lower": "1 — every guess is proposed; more to review.",
    },
    "api_alert_threshold_pct": {
        "min": 0, "max": 100, "integer": True, "stage": 9,
        "label": "E-mail when a daily limit is used up to (%)",
        "what": "Once a day per service, an e-mail tells you that this share of its daily limit is used. "
                "VirusTotal counts what the service itself reports too, so calls from the dev setup or manual "
                "tests are included. The services and their use are on the API usage page.",
        "raise": "Fewer, later warnings — maybe only when the limit is nearly gone.",
        "lower": "Earlier warnings. 0 turns usage e-mails off.",
    },
    "api_daily_limit_gemini": {
        "min": 0, "max": 100000, "integer": True, "stage": 9,
        "label": "Gemini requests per day (limit for the warning)",
        "what": "Your Gemini plan's daily request limit. It only draws the line on the API usage page and "
                "triggers the warning e-mail — Gemini calls are never stopped by it. 0 = no limit known.",
        "raise": "Use the real limit of your Gemini plan so the warning comes at the right time.",
        "lower": "0 — no warning for Gemini.",
    },
    "api_daily_limit_urlscan": {
        "min": 0, "max": 100000, "integer": True, "stage": 9,
        "label": "urlscan.io requests per day (limit for the warning)",
        "what": "urlscan.io searches and scans per day (main workflow and deep recon). Only for the warning and "
                "the API usage page; deep recon has its own scan limit in step 7.",
        "raise": "Matches a bigger urlscan.io plan.",
        "lower": "0 — no warning for urlscan.io.",
    },
    "api_daily_limit_shodan": {
        "min": 0, "max": 100000, "integer": True, "stage": 9,
        "label": "Shodan requests per day (limit for the warning)",
        "what": "Shodan's free database has no daily limit; set one only if you want a warning above it.",
        "raise": "A warning when the pipeline is unusually busy.",
        "lower": "0 — no warning for Shodan.",
    },
    "api_daily_limit_abusech": {
        "min": 0, "max": 100000, "integer": True, "stage": 9,
        "label": "abuse.ch requests per day (limit for the warning)",
        "what": "ThreatFox and URLhaus requests together. abuse.ch publishes no hard daily limit; set one only "
                "for a warning.",
        "raise": "A warning when the pipeline is unusually busy.",
        "lower": "0 — no warning for abuse.ch.",
    },
    "failure_guard_threshold": {
        "min": 2, "max": 100, "integer": True, "stage": 9,
        "label": "Stop a workflow after this many failed runs in a row",
        "what": "When this many runs of a workflow fail one after another (for example Vault is sealed or the "
                "network is down), the workflow is switched off and you get one e-mail. A successful run "
                "starts the count again. Turn the workflow back on in n8n after fixing the cause.",
        "raise": "More tolerance for short outages — but more failed runs before you hear about it.",
        "lower": "You hear about a problem sooner; a short outage may already stop the workflow.",
    },
    "sandbox_scan_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 10,
        "label": "Check what the sandbox saw",
        "what": "1 = every 2 minutes the Sandbox Scan workflow looks up hosts, IPs, URLs and files in the sandbox "
                "data at abuse.ch (and top-level pages at urlscan.io). 0 = nothing is looked up.",
        "raise": "1 — lookups on.",
        "lower": "0 — lookups off, for example while testing many sites.",
    },
    "sandbox_scan_batch_size": {
        "min": 1, "max": 200, "integer": True, "stage": 10,
        "label": "Sandbox items checked per run",
        "what": "How many hosts, URLs and files one run (every 2 minutes) checks. Each one is one or two abuse.ch "
                "requests.",
        "raise": "A busy browsing session is checked faster; more requests per run.",
        "lower": "Gentler on abuse.ch; a long session takes longer to finish.",
    },
    "sandbox_recheck_days": {
        "min": 1, "max": 365, "integer": True, "stage": 10,
        "label": "Check a sandbox item again after (days)",
        "what": "An item seen again in the sandbox is looked up again when its last check is older than this. "
                "Items not seen again are never re-checked.",
        "raise": "Fewer requests; a site that turned malicious later is noticed later.",
        "lower": "Fresher results for sites you open often.",
    },
    "sandbox_session_gap_minutes": {
        "min": 1, "max": 1440, "integer": True, "stage": 10,
        "label": "New sandbox session after a pause of (minutes)",
        "what": "The Sandbox page groups traffic into sessions: a pause longer than this starts a new one.",
        "raise": "Fewer, longer sessions.",
        "lower": "More, shorter sessions.",
    },
    "sandbox_urlscan_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 10,
        "label": "Look up sandbox pages on urlscan.io",
        "what": "1 = pages you opened in the sandbox (not the files they load) are searched on urlscan.io; without an "
                "earlier scan a private scan is made. Private scans are visible only to your account.",
        "raise": "1 — on.",
        "lower": "0 — no urlscan.io requests from the sandbox.",
    },
    "sandbox_urlscan_daily_limit": {
        "min": 0, "max": 50, "integer": True, "stage": 10,
        "label": "Private urlscan.io scans per day (sandbox)",
        "what": "At most this many private scans per UTC day. urlscan.io's free plan allows 50 private scans a day; "
                "Deep Recon uses unlisted scans by default, so it is not affected.",
        "raise": "More pages get a fresh scan.",
        "lower": "0 — search only, never a new scan.",
    },
    "sandbox_alert_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 10,
        "label": "E-mail on a sandbox hit",
        "what": "1 = one e-mail when abuse.ch or urlscan.io reports something the sandbox opened or downloaded.",
        "raise": "1 — e-mail on.",
        "lower": "0 — hits only on the Sandbox page.",
    },
    "health_disk_max_pct": {
        "min": 50, "max": 99, "integer": True, "stage": 9,
        "label": "Warn when a disk is fuller than (%)",
        "what": "The Incus host and the VMs report how full their disks are, every hour.",
        "raise": "You hear about it later, with less time to clean up.",
        "lower": "You hear about it earlier.",
    },
    "health_memory_max_pct": {
        "min": 50, "max": 100, "integer": True, "stage": 9,
        "label": "Warn when memory in use is above (%)",
        "what": "Memory in use on the host and the VMs. Caches do not count.",
        "raise": "Only a real shortage is reported.",
        "lower": "Short peaks are reported as well.",
    },
    "health_temp_max_c": {
        "min": 40, "max": 110, "integer": True, "stage": 9,
        "label": "Warn when the host is hotter than (°C)",
        "what": "The hottest sensor of the Incus host. VMs have none.",
        "raise": "Only strong heat is reported.",
        "lower": "A warm day can be enough for an e-mail.",
    },
    "health_wear_max_pct": {
        "min": 10, "max": 100, "integer": True, "stage": 9,
        "label": "Warn when the SSD has used up (%) of its life",
        "what": "The SSD counts how much of its planned life is used up. An SSD that reports a failure is always e-mailed.",
        "raise": "Less time to replace it.",
        "lower": "More time to replace it.",
    },
    "health_update_max_days": {
        "min": 1, "max": 365, "integer": True, "stage": 9,
        "label": "Warn when an update of Docker, Tailscale or Vault waits longer than (days)",
        "what": "These packages are updated by hand, on dev first. Every machine reports when a newer version is available.",
        "raise": "More time before the e-mail.",
        "lower": "Reported sooner.",
    },
    "health_backup_max_hours": {
        "min": 25, "max": 720, "integer": True, "stage": 9,
        "label": "Warn when the last VM backup is older than (hours)",
        "what": "The host backs up its VMs every night. With 30 hours a failed night is reported the next morning.",
        "raise": "A single failed night is not reported.",
        "lower": "Reported sooner; below 25 every day would alert.",
    },
    "domain_lists_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 1, "switch": True,
        "label": "Look the domain up in lists of bad domains first",
        "what": "Once a day the lists of ThreatFox, URLhaus and CERT Polska (phishing) are loaded into the database. Every domain is looked up "
                "there before VirusTotal is asked about its server.",
        "raise": "On — a listed domain gets the deep analysis and a higher score even when its server looks clean.",
        "lower": "Off — a domain is judged by its server first.",
    },
    "domain_list_min_confidence": {
        "min": 0, "max": 100, "integer": True, "stage": 1,
        "label": "Blocking from confidence (0-100)",
        "what": "ThreatFox gives each entry a confidence; an entry of CERT Polska counts as 100. From this number an entry for the whole domain scores 4 and "
                "may block the domain without detections at VirusTotal. Below it the domain scores 3.",
        "raise": "Fewer domains are blocked because of a list alone.",
        "lower": "Uncertain entries block as well.",
    },
    "retro_hunt_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 10, "switch": True,
        "label": "Search old DNS queries for new threats",
        "what": "Once a day the domains ThreatFox listed in the last week are looked up in the DNS queries that are "
                "already stored. A match means that a device asked for a domain before it was known to be malicious. "
                "Matches are e-mailed once and listed on the page Retro hunt; nothing is blocked.",
        "raise": "On — you hear about past contacts with one request a day.",
        "lower": "Off — a domain is only judged when it is asked for.",
    },
    "retro_hunt_days": {
        "min": 1, "max": 120, "integer": True, "stage": 10,
        "label": "Search back (days)",
        "what": "How old a DNS query may be. Queries are kept for about three months.",
        "raise": "Older contacts are found as well.",
        "lower": "Only recent contacts are reported.",
    },
    "retro_hunt_min_confidence": {
        "min": 0, "max": 100, "integer": True, "stage": 10,
        "label": "Only entries with confidence from (0-100)",
        "what": "ThreatFox gives each entry a confidence. Entries below this number are ignored.",
        "raise": "Fewer false alarms; uncertain entries are missed.",
        "lower": "More matches, also from uncertain entries.",
    },
    "engram_report_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 10, "switch": True,
        "label": "Report of Sentinel Engram",
        "what": "Sentinel Engram, the long-term memory, runs only when you start its machine. What its rules find "
                "then becomes one report, by e-mail and on the page Engram. Nothing is blocked or changed.",
        "raise": "On — about one report for each start of Engram.",
        "lower": "Off — findings are stored, no report is made.",
    },
    "engram_ai_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 10,
        "label": "Let the AI explain the Engram findings",
        "what": "The AI gets at most 30 findings in one question, explains them and proposes what to do. It sees the "
                "name of a domain only when the domain has an AI verdict or is on a public malware list; other "
                "domains are sent without a name.",
        "raise": "1 — the report has explanations and proposals.",
        "lower": "0 — the report only lists the findings; nothing is sent to the AI.",
    },
    "engram_report_min_days": {
        "min": 1, "max": 60, "integer": True, "stage": 10,
        "label": "Days between two Engram reports",
        "what": "At most one report in this many days. What is found in between waits for the next report.",
        "raise": "Fewer e-mails.",
        "lower": "You hear sooner about a new finding.",
    },
    "adhoc_scan_enabled": {
        "min": 0, "max": 1, "integer": True, "stage": 10,
        "label": "Check links pasted on the Sandbox page",
        "what": "1 = a link pasted on the Sandbox page is checked by VirusTotal, URLhaus, ThreatFox and urlscan.io "
                "(n8n Adhoc Link Scan, every minute). Only scheme, host and path leave the stack; nothing in the "
                "stack opens the link.",
        "raise": "1 — link checks on.",
        "lower": "0 — the form refuses new checks; earlier results stay visible.",
    },
    "adhoc_scan_daily_limit": {
        "min": 1, "max": 50, "integer": True, "stage": 10,
        "label": "Link checks per day",
        "what": "At most this many links a UTC day. Each one costs two VirusTotal requests from the main "
                "pipeline's daily budget and one private urlscan.io scan when you ask for it.",
        "raise": "More checks a day; less VirusTotal budget left for your network's domains.",
        "lower": "Keeps the VirusTotal budget for the main pipeline.",
    },
    "adhoc_vt_hit_min": {
        "min": 1, "max": 50, "integer": True, "stage": 10,
        "label": "Link is a hit from (VirusTotal engines)",
        "what": "A checked link counts as a hit when at least this many VirusTotal engines flag the URL or its "
                "domain as malicious; fewer make it suspicious. A URLhaus or ThreatFox listing is always a hit.",
        "raise": "Fewer links marked as hits; single noisy engines are ignored.",
        "lower": "More links marked as hits, also on weak evidence.",
    },
}

# The n8n AI workflow, in the order a domain goes through it.
PIPELINE_STEPS = {
    1: ("Choosing what to check", "Domains your devices visited are picked up for checking, except local "
                                  "addresses, domains checked recently and popular or trusted domains."),
    2: ("Antivirus check", "Each domain's server is checked by about 90 antivirus engines (VirusTotal). "
                           "Clearly suspicious domains go on to deep analysis."),
    3: ("Scoring rules", "Fixed rules turn the evidence into a score from 1 (clean) to 5 (critical)."),
    4: ("AI analyst", "An AI analyst explains the score in English and Polish and may correct it slightly."),
    5: ("Alerts", "Every verdict is stored in the database; serious ones are e-mailed."),
    6: ("Automatic blocking", "Domains that are clearly malicious are blocked in Pi-hole for the whole network."),
    7: ("Deep recon", "A separate hourly workflow takes a second look at high-scored domains: domain age, "
                      "certificate history and the web page. An AI analyst may propose a different score; "
                      "nothing is changed automatically."),
    8: ("Own blocklists", "Malicious domains plus telemetry and tracking you approved go to your public "
                          "sentinel-blocklists repository, which Pi-hole downloads. Every change waits for "
                          "your merge on GitHub."),
    9: ("API usage and failures", "How many requests each outside service gets (VirusTotal, Gemini, urlscan.io, "
                                  "Shodan, abuse.ch), when you are warned, and when a failing workflow is "
                                  "switched off. Details on the API usage page."),
    10: ("Sandbox checks", "Hosts, URLs and files in the sandbox data are checked at abuse.ch and urlscan.io, "
                           "apart from your network's traffic. Results on the Sandbox page."),
}

TF_UH_STATUSES = ["ok", "no_data", "not_checked", "error"]
AUDITED_TABLES = [
    "cyber_sentinel_ai.ai_settings",
    "cyber_sentinel_ai.prompt_templates",
    "cyber_sentinel_ai.recon_prompt_templates",
    "cyber_sentinel_ai.blocklist_prompt_templates",
    "cyber_sentinel_ai.blocklist_name_patterns",
    "cyber_sentinel_ai.trusted_infrastructure",
    "cyber_sentinel_ai.domain_allowlist",
    "cyber_sentinel_ai.domain_allowlist_exclusions",
    "cyber_sentinel_ai.device_names",
    "cyber_sentinel_ai.egress_rules",
    "cyber_sentinel.dic_threat_levels",
]


# ============================================================
# Database helpers
# ============================================================

@contextmanager
def db(readonly=False):
    """One connection + one transaction per call; commits on success.

    The actor setting is transaction-local (is_local = true), so it can
    never leak into another request.
    """
    with psycopg.connect(**DB_PARAMS, row_factory=dict_row) as conn:
        with conn.transaction():
            if readonly:
                conn.execute("SET TRANSACTION READ ONLY")
            conn.execute("SELECT set_config('cyber_sentinel_ai.actor', %s, true)",
                         (session.get("user") or "anonymous",))
            yield conn


def db_error(exc):
    """Human-readable message from a psycopg error (never the full traceback)."""
    diag = getattr(exc, "diag", None)
    if diag is not None and diag.message_primary:
        msg = diag.message_primary
        if diag.message_detail:
            msg += f" ({diag.message_detail})"
        return msg
    return str(exc).splitlines()[0] if str(exc) else exc.__class__.__name__


# ------------------------------------------------------------
# API usage: the simulator's live lookups go through the same VirusTotal
# budget as the main workflow and are logged in api_call_log
# (SECURITY DEFINER functions; this role has EXECUTE only).
# ------------------------------------------------------------

def _api_claim(fqdn, ip):
    with db() as conn:
        return conn.execute("SELECT api_claim('simulator', %s, %s) AS id", (fqdn, ip)).fetchone()["id"]


def _api_report(claim_id, provider, endpoint, status, error, fqdn, ip):
    try:
        with db() as conn:
            conn.execute("SELECT api_call_finish(%s, %s, 'simulator', %s, %s, %s, %s, %s)",
                         (claim_id, provider, endpoint, status, error, fqdn, ip))
    except psycopg.Error as exc:
        # The lookup itself succeeded; a missing log row must not hide it.
        log.warning("could not log simulator %s call: %s", provider, db_error(exc))


live_lookup.set_usage_hooks(_api_claim, _api_report)


def vt_budget_row(conn):
    """Current VirusTotal budget (v_vt_budget), or None on an older database."""
    if not conn.execute("SELECT to_regclass('cyber_sentinel_ai.v_vt_budget') IS NOT NULL "
                        "AND has_table_privilege('cyber_sentinel_ai.v_vt_budget', 'SELECT') AS ok").fetchone()["ok"]:
        return None
    # Reset time shown in Polish time (the quota resets at 00:00 UTC).
    return conn.execute("SELECT *, resets_at AT TIME ZONE 'Europe/Warsaw' AS resets_local "
                        "FROM v_vt_budget").fetchone()


def fmt_num(value):
    if value is None:
        return ""
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return str(int(value))
        return format(value.normalize(), "f")
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def text_fingerprint(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update((p or "").encode())
        h.update(b"\x00")
    return h.hexdigest()


# ============================================================
# Auth, CSRF, security headers
# ============================================================

_login_failures = {}
_login_lock = threading.Lock()
LOGIN_WINDOW = 15 * 60
LOGIN_MAX_FAILURES = 5


def _throttle_keys(username):
    return (f"ip:{request.remote_addr}", f"user:{username.lower()}")


def _is_throttled(username):
    now = time.time()
    with _login_lock:
        for key in _throttle_keys(username):
            recent = [t for t in _login_failures.get(key, []) if now - t < LOGIN_WINDOW]
            _login_failures[key] = recent
            if len(recent) >= LOGIN_MAX_FAILURES:
                return True
    return False


def _record_failure(username):
    with _login_lock:
        for key in _throttle_keys(username):
            _login_failures.setdefault(key, []).append(time.time())


def _check_password(username, password):
    # Constant-ish time for unknown users: always run one comparison.
    stored = USERS.get(username)
    if stored is None:
        hmac.compare_digest(password, "x" * 32)
        return False
    if stored.startswith(("pbkdf2:", "scrypt:")):
        return check_password_hash(stored, password)
    return hmac.compare_digest(stored.encode(), password.encode())


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("user") or session.get("user") not in USERS:
            session.clear()
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token

# Side menu (#160, #233): (group, [(label, [tab, ...])]), tab = (label, endpoint, other
# endpoints that belong to it). The first tab is where the menu item leads; an item
# with more than one tab shows them above the page.
NAV_GROUPS = [
    ("Monitor", [("Overview", [("Overview", "dashboard", ())]),
                 ("Verdicts", [("All verdicts", "verdicts_page", ("verdict_detail",)),
                               ("Review", "review_page", ())]),
                 ("Deep recon", [("Deep recon", "recon_page", ())]),
                 ("Retro hunt, Engram", [("Retro hunt", "retro_page", ()),
                                         ("Engram", "engram_page", ())]),
                 ("API and internet", [("API usage", "api_usage_page", ()),
                                       ("Internet access", "egress_page", ())]),
                 ("Change log", [("Change log", "audit_page", ())])]),
    ("Configure", [("Pipeline settings", [("Settings", "settings_page", ()),
                                          ("Saved settings", "sets_page", ())]),
                   ("Prompts", [("AI analyst", "prompts_page", ("prompt_new", "prompt_edit", "prompt_diff")),
                                ("Deep recon", "recon_prompt_page", ()),
                                ("Blocklists", "blocklist_prompt_page", ()),
                                ("Tests", "eval_page", ())]),
                   ("Threat scale", [("Threat scale", "threat_levels_page", ())])]),
    ("Lists", [("Allow-list", [("Domains and devices", "allowlist_page", ()),
                               ("Trusted infrastructure", "trusted_page", ()),
                               ("Device names", "devices_page", ())]),
               ("Blocklists", [("Domains", "blocklists_page", ()),
                               ("Name patterns", "blocklist_patterns_page", ())]),
               ("Unblock proposals", [("Unblock proposals", "unblock_page", ())])]),
    ("Tools", [("Simulator", [("Simulator", "simulator_page", ())]),
               ("Sandbox", [("Sandbox", "sandbox_page", ())])]),
]


def nav_active(tabs):
    """Endpoint of the tab that is open now, None when the page is not in this menu item."""
    cur = request.endpoint
    return next((ep for _, ep, more in tabs if cur == ep or cur in more), None)


def device_name(ip):
    """Name of a device from the page Device names (#230), '' when it has none."""
    if "device_names" not in flask_g:
        try:
            with db(readonly=True) as conn:
                flask_g.device_names = {r["ip"]: r["name"] for r in conn.execute("SELECT ip, name FROM device_names").fetchall()}
        except psycopg.Error:  # a name must never break a page
            flask_g.device_names = {}
    return flask_g.device_names.get(ip, "")


def settings_conflict_count():
    """Number of hard dependency conflicts in the saved settings (#77), for the menu badge."""
    if "nav_conflicts" not in flask_g:
        try:
            with db(readonly=True) as conn:
                rows = conn.execute("SELECT key, value, text_value FROM ai_settings").fetchall()
            values = {r["key"]: (r["text_value"] if r["text_value"] is not None else r["value"]) for r in rows}
            flask_g.nav_conflicts = len(_dependency_checks(values)[0])
        except Exception:  # the menu must never break a page
            flask_g.nav_conflicts = 0
    return flask_g.nav_conflicts


app.jinja_env.globals.update(NAV_GROUPS=NAV_GROUPS, nav_active=nav_active,
                             settings_conflict_count=settings_conflict_count)
app.jinja_env.filters["num"] = fmt_num
app.jinja_env.filters["device_name"] = device_name
app.jinja_env.filters["dt"] = lambda v: v.strftime("%Y-%m-%d %H:%M") if v else "—"


@app.before_request
def _csrf_protect():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Invalid CSRF token — reload the page and try again.")


@app.after_request
def _security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if resp.mimetype == "text/html":
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(400)
@app.errorhandler(404)
def _http_error(err):
    return render_template("error.html", code=err.code, message=err.description), err.code


@app.errorhandler(psycopg.OperationalError)
def _db_down(err):
    log.error("Database unavailable: %s", err)
    return render_template("error.html", code=503,
                           message="No connection to the database (postgres_db)."), 503


# ============================================================
# Routes — auth
# ============================================================

@app.route("/healthz")
def healthz():
    if request.args.get("deep") == "1":
        try:
            with psycopg.connect(**DB_PARAMS) as conn:
                conn.execute("SELECT 1")
        except psycopg.Error:
            return "db unavailable", 503
    return "ok", 200


def _is_safe_next_url(target: str) -> bool:
    if not target:
        return False
    normalized = target.replace("\\", "/")
    parsed = urlparse(normalized)
    if parsed.scheme or parsed.netloc:
        return False
    if not normalized.startswith("/") or normalized.startswith("//"):
        return False
    return True


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if _is_throttled(username):
            log.warning("Login throttled for user=%r ip=%s", username, request.remote_addr)
            flash("Too many failed attempts. Try again in 15 minutes.", "error")
        elif _check_password(username, password):
            session.clear()
            session.permanent = True
            session["user"] = username
            csrf_token()
            log.info("Login ok user=%r ip=%s", username, request.remote_addr)
            # Only a path of this site: no scheme, no host, no "//" or backslash.
            nxt = request.args.get("next", "").replace("\\", "/")
            if _is_safe_next_url(nxt) and not urlparse(nxt).netloc and not urlparse(nxt).scheme:
                return redirect(nxt)
            return redirect(url_for("dashboard"))
        else:
            _record_failure(username)
            log.warning("Login failed user=%r ip=%s", username, request.remote_addr)
            flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ============================================================
# Routes — dashboard
# ============================================================

@app.route("/")
@login_required
def dashboard():
    with db(readonly=True) as conn:
        active = conn.execute(
            "SELECT version, notes, created_at, length(system_prompt) AS chars "
            "FROM prompt_templates WHERE is_active").fetchone()
        prompt_count = conn.execute("SELECT count(*) AS n FROM prompt_templates").fetchone()["n"]
        allow_stats = conn.execute(
            "SELECT source, is_active, count(*) AS n FROM domain_allowlist "
            "GROUP BY 1, 2 ORDER BY 1, 2").fetchall()
        last_sync = conn.execute(
            "SELECT * FROM domain_allowlist_sync_log ORDER BY started_at DESC LIMIT 1").fetchone()
        trusted = conn.execute(
            "SELECT count(*) FILTER (WHERE is_active) AS active, count(*) AS total "
            "FROM trusted_infrastructure").fetchone()
        changes = conn.execute(
            "SELECT changed_at, actor, table_name, operation, row_key "
            "FROM config_change_log ORDER BY changed_at DESC, id DESC LIMIT 10").fetchall()
        ov = _overview(conn, active)
    return render_template("dashboard.html", active=active, prompt_count=prompt_count,
                           allow_stats=allow_stats, last_sync=last_sync,
                           trusted=trusted, changes=changes, ov=ov)


def _readable(conn, rel):
    return conn.execute("SELECT to_regclass(%s) IS NOT NULL AND has_table_privilege(%s, 'SELECT') AS ok",
                        (rel, rel)).fetchone()["ok"]


def _ago(td):
    """timedelta -> '3 h 5 min' (plain words for the tiles)."""
    if td is None:
        return None
    mins = int(td.total_seconds() // 60)
    if mins < 1:
        return "under a minute"
    if mins < 60:
        return f"{mins} min"
    if mins < 48 * 60:
        return f"{mins // 60} h {mins % 60} min"
    return f"{mins // 1440} days"


# The main workflow asks for work once a minute; after this long it does not run (#233).
MAIN_SILENT_MINUTES = 15
MAIN_WORKFLOW_ID = "ILhKRbyvF5NaIRYL"   # config/n8n/workflows/Automated Domain & IP Reputation Guard.json


def _main_run(conn):
    """(known, age of the last run of the main workflow); known is False on a database without the heartbeat."""
    if not _readable(conn, "cyber_sentinel_ai.workflow_heartbeat"):
        return False, None
    return True, conn.execute("SELECT now() - max(last_run_at) AS run_age FROM workflow_heartbeat "
                              "WHERE workflow = 'main'").fetchone()["run_age"]


def _stopped_workflows(conn, main_run_age):
    """Workflows the Failure Guard switched off in the last 7 days, the newest row of each.
    The main workflow is left out once it has run again (2 minutes: a run that was
    already under way when the guard stopped it does not count)."""
    if not _readable(conn, "cyber_sentinel_ai.workflow_failure_alerts"):
        return []
    rows = conn.execute(
        "SELECT DISTINCT ON (workflow_id) workflow_id, workflow_name, failures, now() - alerted_at AS since, "
        "alerted_at AT TIME ZONE 'Europe/Warsaw' AS at FROM workflow_failure_alerts "
        "WHERE deactivated AND alerted_at > now() - interval '7 days' "
        "ORDER BY workflow_id, alerted_at DESC").fetchall()
    return [r for r in rows if r["workflow_id"] != MAIN_WORKFLOW_ID or main_run_age is None
            or r["since"] - main_run_age < timedelta(minutes=2)]


# The path of a domain on the Overview (#82). Each step: id, label, SQL condition
# on a verdict row (the columns of _VERDICT_SRC); the Verdicts page takes the same id
# as ?step=, so a number and the list behind it always agree.
FLOW_STEPS = (
    ("in", "Checked", "TRUE"),
    ("gate", "Past the VirusTotal gate", "(ai_status <> 'skipped' OR ai_error LIKE 'AI switched off%%')"),
    ("ai", "Sent to the AI", "ai_status <> 'skipped'"),
    ("changed", "Score changed by the AI", "ai_status = 'ok' AND final_score <> rule_score"),
    ("mail", "E-mail threshold reached", "(ai_status <> 'skipped' OR ai_error LIKE 'AI switched off%%') AND final_score >= "
                            "(SELECT value FROM ai_settings WHERE key = 'email_min_score')"),
    ("blocked", "Blocked in Pi-hole", "analysis_result_id IN (SELECT analysis_result_id FROM pihole_block_log "
                                      "WHERE status IN ('blocked', 'already_blocked'))"),
)
FLOW_SQL = {k: cond for k, _, cond in FLOW_STEPS}
LAST_24H = "at_tz >= now() - interval '24 hours'"


def _flow(conn):
    """Counters of the last 24 hours for the pipeline diagram."""
    cols = ", ".join(f"count(*) FILTER (WHERE {cond}) AS {key}".replace("AS in", 'AS "in"')
                     for key, _, cond in FLOW_STEPS)
    n = conn.execute(f"WITH s AS ({_VERDICT_SRC}) SELECT {cols} FROM s WHERE {LAST_24H}".replace("%%", "%")).fetchone()
    top = max(n["in"], 1)
    return [{"key": k, "label": label, "n": n[k], "pct": round(100 * n[k] / top)} for k, label, _ in FLOW_STEPS]


def _machines(conn):
    """The Incus host and the VMs with what they last reported (#229)."""
    if not _readable(conn, "cyber_sentinel_ai.host_status") or not conn.execute(
            "SELECT to_regproc('cyber_sentinel_ai.health_problems') IS NOT NULL AS ok").fetchone()["ok"]:
        return []
    problems = conn.execute("SELECT machine, value_name, detail FROM health_problems()").fetchall()
    rows = conn.execute(
        "SELECT split_part(name, ':', 2) AS name, health, restart_since, now() - ok_at AS age, "
        "now() - to_timestamp((health->>'backup')::bigint) AS backup_age FROM host_status "
        "WHERE starts_with(name, 'restart:') ORDER BY name").fetchall()
    return [{"name": r["name"], "h": r["health"] or {}, "restart": r["restart_since"] is not None, "age": _ago(r["age"]),
             "silent": r["age"].total_seconds() > 3 * 3600, "backup": "never" if r["health"] and r["health"].get("backup") == 0
             else (f"{_ago(r['backup_age'])} ago" if r["backup_age"] is not None else None),
             "problems": [p for p in problems if p["machine"] == r["name"]],
             "bad": {p["value_name"] for p in problems if p["machine"] == r["name"]}} for r in rows]


def _overview(conn, active_prompt):
    """Status tiles, 'needs your attention' and latest verdicts for the Overview (#161).
    Read-only; every source is optional so an older database still renders."""
    ov = {"tiles": {}, "attention": [], "latest": []}
    t = ov["tiles"]
    vals = {r["key"]: (r["text_value"] if r["text_value"] is not None else r["value"])
            for r in conn.execute("SELECT key, value, text_value FROM ai_settings").fetchall()}

    known, run_age = _main_run(conn)
    main_off = known and (run_age is None or run_age.total_seconds() > MAIN_SILENT_MINUTES * 60)
    stopped = _stopped_workflows(conn, run_age)
    if main_off and MAIN_WORKFLOW_ID not in {g["workflow_id"] for g in stopped}:
        ov["attention"].append({"id": "workflow", "title": "The main workflow is not running",
                                "text": (f"last run {_ago(run_age)} ago" if run_age else "no run recorded yet")
                                + "; new domains are not checked. Publish it in n8n, or look at its failed runs there.",
                                "href": None, "link": None})
    for g in stopped:
        ov["attention"].append({"id": "guard", "title": f"Workflow stopped: {g['workflow_name'] or g['workflow_id']}",
                                "text": f"{g['failures']} failed runs in a row, {g['at']:%Y-%m-%d %H:%M}. "
                                        "Listed for 7 days; if it runs again, nothing is left to do.",
                                "href": url_for("api_usage_page") + "#guard", "link": "See the error"})

    # Main workflow: age of the newest verdict (naive UTC in verdict_audit).
    if _readable(conn, "cyber_sentinel_ai.v_verdicts_ui"):
        ov["flow"] = _flow(conn)
        r = conn.execute(
            "SELECT (now() AT TIME ZONE 'UTC') - max(analyzed_at) AS age, "
            "count(*) FILTER (WHERE analyzed_at >= (now() AT TIME ZONE 'UTC') - interval '7 days') AS n7, "
            "count(*) FILTER (WHERE analyzed_at >= (now() AT TIME ZONE 'UTC') - interval '7 days' "
            "                 AND ai_status = 'failed') AS failed7, "
            "count(*) FILTER (WHERE analyzed_at >= (now() AT TIME ZONE 'UTC') - interval '7 days' "
            "                 AND final_score >= %s) AS mail7 "
            "FROM v_verdicts_ui", (vals.get("email_min_score") or 99,)).fetchone()
        stale = r["age"] is None or r["age"].total_seconds() > 24 * 3600
        t["workflow"] = {"state": "off" if main_off else ("stale" if stale else "ok"), "age": _ago(r["age"]),
                         "run_age": _ago(run_age)}
        t["verdicts"] = {"n": r["n7"], "failed": r["failed7"], "mailed": r["mail7"],
                         "email_on": bool(vals.get("email_enabled", 1))}
        rows = conn.execute(
            "SELECT analysis_result_id, analyzed_at AT TIME ZONE 'UTC' AS at_tz, fqdn, rule_score, final_score, "
            "score_delta, ai_status, recon_status, recon_proposed_score "
            "FROM v_verdicts_ui ORDER BY analyzed_at DESC, analysis_result_id DESC LIMIT 5").fetchall()
        blocked, kept = set(), set()
        if rows and _readable(conn, "cyber_sentinel_ai.pihole_block_log"):
            for b in conn.execute(
                    "SELECT analysis_result_id, status FROM pihole_block_log WHERE status <> 'error' "
                    "AND analysis_result_id = ANY(%s)", ([r["analysis_result_id"] for r in rows],)).fetchall():
                (kept if b["status"] == "skipped_score" else blocked).add(b["analysis_result_id"])
        for r in rows:
            what = []
            if r["ai_status"] == "skipped":
                what.append("Rule score only")
            elif r["ai_status"] == "failed":
                what.append("AI error · rule score kept")
            if vals.get("email_enabled", 1) and r["final_score"] is not None \
                    and r["final_score"] >= (vals.get("email_min_score") or 99):
                what.append("E-mail threshold reached")
            if r["analysis_result_id"] in blocked:
                what.append("Blocked in Pi-hole")
            elif r["analysis_result_id"] in kept:
                what.append("Not blocked: low final score")
            if r["recon_status"]:
                what.append(f"Deep recon {r['recon_status']}")
            r["what"] = " · ".join(what) or "Recorded"
            ov["latest"].append(r)

    vt = vt_budget_row(conn)
    if vt:
        pct = min(100, round(100 * vt["used_today"] / vt["daily_limit"])) if vt["daily_limit"] else 0
        t["vt"] = {"used": vt["used_today"], "limit": vt["daily_limit"], "pct": pct,
                   "paused": vt["remaining_today"] <= vt["reserve"]}

    ov["machines"] = _machines(conn)
    for m in ov["machines"]:
        for p in m["problems"]:
            ov["attention"].append({"id": "health", "title": f"Machine {m['name']}: {p['value_name']}", "text": p["detail"],
                                    "href": None, "link": None})

    if _readable(conn, "cyber_sentinel_dw.etl_log"):
        last_ok = conn.execute("SELECT max(day) AS d FROM cyber_sentinel_dw.etl_log "
                               "WHERE job = 'load_day' AND status = 'ok'").fetchone()["d"]
        newest = conn.execute("SELECT status, day, error, finished_at FROM cyber_sentinel_dw.etl_log "
                              "WHERE job = 'load_day' ORDER BY finished_at DESC, id DESC LIMIT 1").fetchone()
        behind = conn.execute("SELECT %s::date < (now() AT TIME ZONE 'Europe/Warsaw')::date - 2 AS b",
                              (last_ok,)).fetchone()["b"] if last_ok else True
        state = "error" if newest and newest["status"] == "error" else ("behind" if behind else "ok")
        t["dw"] = {"state": state, "day": last_ok, "error": newest["error"] if newest else None}
        if state == "error":
            ov["attention"].append({"id": "dw", "title": "Nightly load of the long-term facts failed",
                                    "text": f"day {newest['day']}: {(newest['error'] or '')[:160]}",
                                    "href": None, "link": None})
        elif state == "behind":
            ov["attention"].append({"id": "dw", "title": "Long-term facts are behind",
                                    "text": f"last loaded day {last_ok or 'none'} — is pg_cron job dw_load_recent running?",
                                    "href": None, "link": None})

    for msg in _dependency_checks(vals)[0]:
        ov["attention"].append({"id": "settings", "title": "Settings conflict", "text": msg,
                                "href": url_for("settings_page"), "link": "Fix in Pipeline settings"})
    if not active_prompt:
        ov["attention"].append({"id": "prompt", "title": "No active prompt", "text": "the AI step will fail.",
                                "href": url_for("prompts_page"), "link": "Open Prompts"})
    if _readable(conn, "cyber_sentinel_ai.blocklist_entries"):
        n = conn.execute("SELECT count(*) AS n FROM blocklist_entries WHERE status = 'candidate'").fetchone()["n"]
        if n:
            ov["attention"].append({"id": "blocklists", "title": "Domains to review for your blocklists",
                                    "text": f"{n} candidate{'s' if n != 1 else ''} waiting.",
                                    "href": url_for("blocklists_page", status="candidate"), "link": "Open Blocklists"})
    if _readable(conn, "cyber_sentinel_ai.unblock_reviews"):
        n = conn.execute("SELECT count(*) AS n FROM unblock_reviews WHERE status = 'proposed'").fetchone()["n"]
        if n:
            ov["attention"].append({"id": "unblock", "title": "Domains that could be unblocked",
                                    "text": f"{n} proposal{'s' if n != 1 else ''} waiting.",
                                    "href": url_for("unblock_page"), "link": "Open Unblock proposals"})
    if _readable(conn, "cyber_sentinel_ai.engram_proposals"):
        n = conn.execute("SELECT count(*) AS n FROM engram_proposals WHERE status = 'open'").fetchone()["n"]
        if n:
            ov["attention"].append({"id": "engram", "title": "Proposals from the Engram report",
                                    "text": f"{n} proposal{'s' if n != 1 else ''} waiting.",
                                    "href": url_for("engram_page"), "link": "Open Engram"})
    if _readable(conn, "cyber_sentinel_ai.retro_hits"):
        n = conn.execute("SELECT count(*) AS n FROM retro_hits WHERE queries > blocked "
                         "AND found_at > now() - interval '7 days'").fetchone()["n"]
        if n:
            ov["attention"].append({"id": "retro", "title": "A device asked for a domain that is now listed as malicious",
                                    "text": f"{n} domain{'s' if n != 1 else ''} in the last 7 days, not blocked at the time.",
                                    "href": url_for("retro_page"), "link": "Open Retro hunt"})
    if _readable(conn, "cyber_sentinel_ai.deep_recon"):
        n = conn.execute("SELECT count(*) AS n FROM deep_recon WHERE score_changed "
                         "AND started_at >= LOCALTIMESTAMP - interval '7 days'").fetchone()["n"]
        if n:
            ov["attention"].append({"id": "recon", "title": "Deep recon disagrees with a verdict",
                                    "text": f"{n} in the last 7 days — nothing is changed automatically.",
                                    "href": url_for("recon_page", status="changed"), "link": "Open Deep recon"})
    return ov


# ============================================================
# Routes — settings
# ============================================================

def setting_label(key):
    """Business name of a setting (falls back to the key for unknown ones)."""
    return SETTING_HELP.get(key, {}).get("label", key)


app.jinja_env.globals["setting_label"] = setting_label


def _validate_settings(values):
    """values: {key: Decimal}. Returns list of error strings."""
    errors = []
    for key, val in values.items():
        rule = SETTING_HELP.get(key)
        if rule is None:
            continue
        if rule["integer"] and val != val.to_integral_value():
            errors.append(f"{setting_label(key)}: must be a whole number")
        if not (rule["min"] <= val <= rule["max"]):
            errors.append(f"{setting_label(key)}: allowed range {rule['min']}–{rule['max']}")
    if {"vt_low_max", "vt_medium_max"} <= values.keys() and values["vt_low_max"] >= values["vt_medium_max"]:
        errors.append(f"'{setting_label('vt_low_max')}' must be lower than "
                      f"'{setting_label('vt_medium_max')}'")
    if {"vt_big_player_noise_max", "vt_medium_max"} <= values.keys() \
            and values["vt_big_player_noise_max"] > values["vt_medium_max"]:
        errors.append(f"'{setting_label('vt_big_player_noise_max')}' must not exceed "
                      f"'{setting_label('vt_medium_max')}'")
    if {"vt_reserve_per_hour", "vt_daily_limit"} <= values.keys() \
            and values["vt_reserve_per_hour"] * 24 >= values["vt_daily_limit"]:
        errors.append(f"'{setting_label('vt_reserve_per_hour')}' × 24 hours must stay below "
                      f"'{setting_label('vt_daily_limit')}' — otherwise no check would ever run")
    return errors


# ------------------------------------------------------------
# Settings dependencies (#77). Settings feed one n8n flow; some
# combinations stop it or route around it. One rule set, used by the save
# and by the live check of the page (POST /settings/check), so the
# browser never has its own copy of the rules.
#   errors   — the pipeline stops or is bypassed: the save is refused
#   warnings — odd but working: saving needs "I understand" for NEW ones
# ------------------------------------------------------------

# A row is shown only while its master switch is On (inputs stay in the
# form, so a hidden value is saved unchanged).
DEPENDS_ON = {
    "ai_max_deviation": "ai_enabled", "ai_model": "ai_enabled",
    "pihole_block_min_vt_malicious": "pihole_block_enabled", "pihole_block_min_score": "pihole_block_enabled",
    "retro_hunt_days": "retro_hunt_enabled", "retro_hunt_min_confidence": "retro_hunt_enabled",
    "domain_list_min_confidence": "domain_lists_enabled",
    "engram_ai_enabled": "engram_report_enabled", "engram_report_min_days": "engram_report_enabled",
    "unblock_daily_limit": "unblock_review_enabled", "unblock_min_age_days": "unblock_review_enabled",
    "unblock_keep_days": "unblock_review_enabled",
    "urlscan_search_days": "urlscan_search_enabled",
    "recon_min_score": "recon_enabled", "recon_lookback_days": "recon_enabled",
    "recon_reuse_days": "recon_enabled", "recon_daily_limit": "recon_enabled",
    "recon_max_deviation": "recon_enabled", "recon_private_scans": "recon_enabled",
    "recon_email_enabled": "recon_enabled", "recon_email_on_downgrade": "recon_email_enabled",
    "blocklist_ai_batch_size": "blocklist_ai_enabled", "blocklist_ai_daily_limit": "blocklist_ai_enabled",
    "blocklist_ai_min_confidence": "blocklist_ai_enabled", "blocklist_auto_approve_enabled": "blocklist_ai_enabled",
    "sandbox_urlscan_enabled": "sandbox_scan_enabled", "sandbox_urlscan_daily_limit": "sandbox_urlscan_enabled",
    "sandbox_scan_batch_size": "sandbox_scan_enabled", "sandbox_recheck_days": "sandbox_scan_enabled",
    "sandbox_alert_enabled": "sandbox_scan_enabled",
    "shared_ip_min_sites": "vt_domain_lookup_enabled",
    "adhoc_scan_daily_limit": "adhoc_scan_enabled", "adhoc_vt_hit_min": "adhoc_scan_enabled",
}
# Rarely changed values: collapsed "Advanced" part of their step.
ADVANCED = {
    "vt_per_minute_limit", "vt_reserve_per_hour", "vt_big_player_noise_max", "shared_ip_min_sites", "tf_active_days",
    "tf_active_vt_min", "recon_lookback_days", "recon_reuse_days", "recon_private_scans",
    "blocklist_ai_batch_size", "blocklist_lookback_days", "blocklist_malicious_ttl_days",
    "eval_daily_limit", "api_daily_limit_gemini", "api_daily_limit_urlscan", "api_daily_limit_shodan", "api_daily_limit_abusech",
    "failure_guard_threshold", "sandbox_session_gap_minutes", "sandbox_recheck_days", "sandbox_scan_batch_size",
}
for _k, _h in SETTING_HELP.items():
    _h["depends"] = DEPENDS_ON.get(_k)
    _h["advanced"] = _k in ADVANCED


# Keys a hard dependency error is about: a conflict that already exists only
# blocks a save that touches one of them (it must be fixed, not kept); other
# saves go through and the conflict is shown as a warning.
PIHOLE_GATE_KEYS = ("pihole_block_enabled", "pihole_block_min_vt_malicious", "vt_gate_min_malicious")


def _dependency_checks(v, with_keys=False):
    """v: {key: number or text} — the full proposed set. Returns (errors, warnings);
    with_keys=True gives each error as (message, keys it is about)."""
    g = lambda k, d=0: float(v.get(k, d) if v.get(k, d) is not None else d)
    on = lambda k: g(k) == 1
    errors, warnings = [], []
    gate, pmin = g("vt_gate_min_malicious"), g("pihole_block_min_vt_malicious")
    if on("pihole_block_enabled") and "pihole_block_min_vt_malicious" in v and pmin < gate:
        errors.append((f"'{setting_label('pihole_block_min_vt_malicious')}' ({fmt_num(pmin)}) must not be lower than "
                      f"'{setting_label('vt_gate_min_malicious')}' ({fmt_num(gate)}) — Pi-hole would block domains "
                      f"that never get a verdict from the AI and never get an e-mail", PIHOLE_GATE_KEYS))
    if on("pihole_block_enabled") and "pihole_block_min_score" in v and "email_min_score" in v \
            and g("pihole_block_min_score") < g("email_min_score"):
        warnings.append(f"Pi-hole blocks from a final score of {fmt_num(g('pihole_block_min_score'))}, the e-mail starts at "
                        f"{fmt_num(g('email_min_score'))}: some domains are blocked without an e-mail")
    if on("ai_enabled") and "vt_low_max" in v and gate <= g("vt_low_max"):
        warnings.append(f"The AI also analyses LOW-level domains ({fmt_num(gate)} detections or more, LOW ends at "
                        f"{fmt_num(g('vt_low_max'))}): many more Gemini requests, mostly about noise")
    limit = g("api_daily_limit_urlscan")
    recon = g("recon_daily_limit") if on("recon_enabled") else 0
    sandbox = g("sandbox_urlscan_daily_limit") if on("sandbox_scan_enabled") and on("sandbox_urlscan_enabled") else 0
    if limit > 0 and recon + sandbox > limit:
        warnings.append(f"urlscan.io: Deep Recon ({fmt_num(recon)}) + sandbox ({fmt_num(sandbox)}) new scans a day "
                        f"exceed the shared daily limit ({fmt_num(limit)}), before the main workflow's searches")
    if on("sandbox_scan_enabled") and on("sandbox_urlscan_enabled") and "sandbox_urlscan_daily_limit" in v \
            and g("sandbox_urlscan_daily_limit") == 0:
        warnings.append(f"'{setting_label('sandbox_urlscan_enabled')}' is On but its daily limit is 0 — no scan will run")
    if on("recon_enabled") and not on("recon_email_enabled") and on("recon_email_on_downgrade"):
        warnings.append(f"'{setting_label('recon_email_on_downgrade')}' has no effect while "
                        f"'{setting_label('recon_email_enabled')}' is Off")
    return (errors if with_keys else [m for m, _ in errors]), warnings


def _path_summary(v):
    """The decision chain of the main workflow as short lines (live summary)."""
    g = lambda k, d=0: float(v.get(k, d) if v.get(k, d) is not None else d)
    n = fmt_num
    gate, med = g("vt_gate_min_malicious"), g("vt_medium_max")
    lines = [f"VirusTotal ≥ {n(gate)} detections → "
             + (f"AI analyst ({v.get('ai_model') or 'Gemini'}, may move the rule score by ±{n(g('ai_max_deviation'))})"
                if g("ai_enabled", 1) == 1 else "rule score only (AI off, nothing sent to Gemini)"),
             f"E-mail when the final score is ≥ {n(g('email_min_score'))} (only domains past the AI gate)",
             (f"Pi-hole blocks at ≥ {n(g('pihole_block_min_vt_malicious'))} detections "
              f"and a final score ≥ {n(g('pihole_block_min_score', 1))}"
              if g("pihole_block_enabled") == 1 else "Pi-hole blocking off"),
             (f"Deep Recon re-checks final scores ≥ {n(g('recon_min_score'))}"
              if g("recon_enabled") == 1 else "Deep Recon off")]
    notes = []
    if gate > med:
        notes.append(f"Only the HIGH VirusTotal level (more than {n(med)} detections) reaches the AI and e-mail.")
    if g("ai_enabled", 1) == 1 and g("ai_max_deviation") > 0:
        lo = g("email_min_score") - g("ai_max_deviation")
        if lo < g("email_min_score"):
            notes.append(f"The AI can lift a rule score of {n(max(1, lo))} to the e-mail threshold, or lower one below it.")
    return {"steps": lines, "notes": notes}


# Pipeline settings as the path of a domain (#162).
STEP_SHORT = {1: "Pick", 2: "VirusTotal", 3: "Scoring", 4: "AI analyst", 5: "E-mail", 6: "Pi-hole",
              7: "Deep recon", 8: "Own blocklists", 9: "API limits", 10: "Sandbox"}
STEP_MASTER = {4: "ai_enabled", 6: "pihole_block_enabled", 7: "recon_enabled",
               8: "blocklist_publish_enabled", 10: "sandbox_scan_enabled"}
STEP_LINKS = {1: [2], 2: [3, 4, 6, 9], 3: [2, 4], 4: [3, 5, 7], 5: [2, 4, 7], 6: [2, 5, 8],
              7: [5, 9, 10], 8: [6], 9: [2, 7, 10], 10: [7, 9]}


def _step_values(v):
    """Key value of each step in a few words, from the (proposed) settings."""
    g = lambda k, d=0: float(v.get(k, d) if v.get(k, d) is not None else d)
    n, on = fmt_num, (lambda k: g(k, 1) == 1)
    model = str(v.get("ai_model") or "Gemini").replace("gemini-", "")
    return {
        1: f"re-check after {n(g('cache_ttl_days'))} days",
        2: f"{n(g('vt_daily_limit'))} / day · AI from {n(g('vt_gate_min_malicious'))}",
        3: f"LOW ≤ {n(g('vt_low_max'))} · MEDIUM ≤ {n(g('vt_medium_max'))}",
        4: f"{model} · ±{n(g('ai_max_deviation'))}" if on("ai_enabled") else "Off — rule score only",
        5: f"score ≥ {n(g('email_min_score'))}",
        6: f"≥ {n(g('pihole_block_min_vt_malicious'))} detections · score ≥ {n(g('pihole_block_min_score', 1))}" if on("pihole_block_enabled") else "Off",
        7: (f"score ≥ {n(g('recon_min_score'))} · {n(g('recon_daily_limit'))} scans a day"
            if on("recon_enabled") else "Off"),
        8: f"publish {'on' if on('blocklist_publish_enabled') else 'off'} · AI {'on' if on('blocklist_ai_enabled') else 'off'}",
        9: f"warn at {n(g('api_alert_threshold_pct'))}% · stop after {n(g('failure_guard_threshold'))} fails",
        10: ((f"{n(g('sandbox_urlscan_daily_limit'))} page scans a day" if on("sandbox_urlscan_enabled")
              else "abuse.ch only") if on("sandbox_scan_enabled") else "Off"),
    }


def _step_cards(v):
    """The 10 steps as cards: number, name, key value, one sentence, status on / off / conflict."""
    errors = _dependency_checks(v, with_keys=True)[0]
    bad = {SETTING_HELP[k]["stage"] for _, keys in errors for k in keys if k in SETTING_HELP}
    values = _step_values(v)
    cards = []
    for n, (title, intro) in PIPELINE_STEPS.items():
        master = STEP_MASTER.get(n)
        off = master is not None and float(v.get(master) if v.get(master) is not None else 1) != 1
        status = "conflict" if n in bad else ("off" if off else "on")
        cards.append({"n": n, "short": STEP_SHORT[n], "title": title, "value": values[n],
                      "meaning": intro.split(". ")[0].rstrip(".") + ".", "status": status,
                      "links": [{"n": m, "short": STEP_SHORT[m], "value": values[m]} for m in STEP_LINKS[n]]})
    return cards


def _vt_scale(v):
    """Numbers for the VirusTotal scale: levels, AI gate, Pi-hole threshold (None when blocking is off)."""
    g = lambda k, d=0: float(v.get(k, d) if v.get(k, d) is not None else d)
    low, med, gate = g("vt_low_max"), g("vt_medium_max"), g("vt_gate_min_malicious")
    pihole = g("pihole_block_min_vt_malicious") if g("pihole_block_enabled") == 1 else None
    top = max(20.0, med + 5, gate + 3, (pihole or 0) + 3)
    top = float(-(-int(top) // 5) * 5)
    pct = lambda x: round(100 * x / top, 2)
    return {"low": int(low), "medium": int(med), "gate": int(gate),
            "pihole": int(pihole) if pihole is not None else None, "max": int(top),
            "x_low": pct(low), "x_medium": pct(med), "x_gate": pct(gate),
            "x_pihole": pct(pihole) if pihole is not None else None}


def _quick_fixes(v):
    """For the Pi-hole / AI gate conflict: banner text and two one-click fixes (key -> new value)."""
    g = lambda k, d=0: float(v.get(k, d) if v.get(k, d) is not None else d)
    gate, pmin = g("vt_gate_min_malicious"), g("pihole_block_min_vt_malicious")
    if not (g("pihole_block_enabled") == 1 and pmin < gate):
        return None
    n = fmt_num
    return {"title": f"Domains with {n(pmin)}–{n(gate - 1)} detections are blocked silently",
            "text": f"Pi-hole blocks from {n(pmin)} detections, but the AI and the e-mail start at {n(gate)}. "
                    f"Those domains get no verdict and no alert.",
            "fixes": [{"id": "block_from_gate", "label": f"Block from {n(gate)} instead",
                       "set": {"pihole_block_min_vt_malicious": n(gate)}},
                      {"id": "ai_from_block", "label": f"Let the AI look from {n(pmin)}",
                       "set": {"vt_gate_min_malicious": n(pmin)}}]}


def _settings_from_form(conn, lock=False, overrides=None):
    """Reads the posted form against the current rows. Returns a dict with the
    changes, the full proposed set, errors, warnings and the new warnings."""
    rows = conn.execute("SELECT key, value, text_value FROM ai_settings" + (" FOR UPDATE" if lock else "")).fetchall()
    current = {r["key"]: r["value"] for r in rows if r["text_value"] is None}
    texts = {r["key"]: r["text_value"] for r in rows if r["text_value"] is not None}
    merged, merged_text = dict(current), dict(texts)
    changed, changed_text, errors = {}, {}, []
    overrides = overrides or {}
    for key, cur_val in current.items():
        raw = overrides.get(key, request.form.get(f"v__{key}"))
        if raw is None:
            continue
        raw = raw.strip().replace(",", ".")
        try:
            new_val = Decimal(raw)
        except InvalidOperation:
            errors.append(f"{setting_label(key)}: '{raw}' is not a number")
            continue
        if not new_val.is_finite():
            errors.append(f"{setting_label(key)}: invalid value")
            continue
        if new_val != cur_val:
            if request.form.get(f"o__{key}", "") != fmt_num(cur_val):
                errors.append(f"{setting_label(key)}: changed by someone else in the meantime "
                              f"(now {fmt_num(cur_val)}) — reload the page")
            changed[key] = new_val
            merged[key] = new_val
    # Text settings (e.g. ai_model): checked against the key's pattern.
    for key, cur_txt in texts.items():
        raw = request.form.get(f"v__{key}")
        if raw is None:
            continue
        raw = raw.strip()
        if raw == cur_txt:
            continue
        pattern = SETTING_HELP.get(key, {}).get("pattern")
        if not raw or (pattern and not re.fullmatch(pattern, raw)):
            errors.append(f"{setting_label(key)}: '{raw}' is not a valid value")
            continue
        if request.form.get(f"o__{key}", "") != cur_txt:
            errors.append(f"{setting_label(key)}: changed by someone else in the meantime "
                          f"(now {cur_txt}) — reload the page")
        changed_text[key] = raw
        merged_text[key] = raw
    errors += _validate_settings(merged)
    dep_errors, warnings = _dependency_checks({**merged, **merged_text}, with_keys=True)
    old_errors, old_warnings = _dependency_checks({**current, **texts})
    touched = set(changed) | set(changed_text)
    for msg, keys in dep_errors:
        if msg in old_errors and not touched & set(keys):
            # Existing conflict, save does not touch it: allowed, shown as a warning.
            warnings.append("Existing conflict, please fix: " + msg)
            old_warnings.append("Existing conflict, please fix: " + msg)
        else:
            errors.append(msg)
    diff = [{"key": k, "label": setting_label(k), "old": fmt_num(current[k]), "new": fmt_num(val)}
            for k, val in changed.items()] \
        + [{"key": k, "label": setting_label(k), "old": texts[k], "new": val} for k, val in changed_text.items()]
    return {"changed": changed, "changed_text": changed_text, "diff": diff, "errors": errors,
            "warnings": warnings, "new_warnings": [w for w in warnings if w not in old_warnings],
            "summary": _path_summary({**merged, **merged_text}),
            "steps": _step_cards({**merged, **merged_text}), "scale": _vt_scale(merged),
            "fixes": _quick_fixes(merged)}


@app.route("/settings/check", methods=["POST"])
@login_required
def settings_check():
    """Live check for the Settings page: nothing is saved."""
    with db(readonly=True) as conn:
        r = _settings_from_form(conn)
    return jsonify({k: r[k] for k in ("errors", "warnings", "new_warnings", "diff", "summary",
                                      "steps", "scale", "fixes")})


@app.route("/settings/impact", methods=["POST"])
@login_required
def settings_impact():
    """What the proposed settings would have changed on recent observables (#142). Nothing is saved or asked."""
    try:
        with db() as conn:    # settings_impact() tries the values in a block that is always rolled back
            r = _settings_from_form(conn)
            if r["errors"]:
                return jsonify({"error": "Fix the errors first: " + " · ".join(r["errors"])}), 400
            if not r["changed"]:
                return jsonify({"error": "Change a value first."}), 400
            impact = conn.execute("SELECT settings_impact(%s, 1000) AS r",
                                  (Jsonb({k: float(v) for k, v in r["changed"].items()}),)).fetchone()["r"]
            cur = {x["key"]: float(x["value"]) for x in conn.execute(
                "SELECT key, value FROM ai_settings WHERE value IS NOT NULL").fetchall()}
            per_day = conn.execute(
                "SELECT avg(calls)::float AS n FROM (SELECT day, sum(calls) AS calls FROM v_api_usage_daily "
                "WHERE provider = 'virustotal' AND day < (now() AT TIME ZONE 'UTC')::date "
                "GROUP BY day ORDER BY day DESC LIMIT 7) d").fetchone()["n"]
    except psycopg.Error:
        log.exception("settings impact")
        return jsonify({"error": "The database could not calculate this. Details are in the log of ai-config-ui."}), 500
    if impact["observables"] and per_day is not None:
        new = {**cur, **{k: float(v) for k, v in r["changed"].items()}}
        deep = lambda v, side: (impact["deep"][side] / impact["days"]) if v.get("vt_domain_lookup_enabled") == 1 else 0
        est = (per_day - deep(cur, "old")) * cur["cache_ttl_days"] / new["cache_ttl_days"] + deep(new, "new")
        impact["vt"] = {"old": round(per_day), "new": round(min(max(est, 0), new["vt_daily_limit"])),
                        "limit": int(new["vt_daily_limit"])}
    return jsonify(impact)


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    if request.method == "POST":
        try:
            with db() as conn:
                overrides = None
                if request.form.get("quickfix"):
                    # A quick fix without JavaScript: the fix's values, then the same checks and save.
                    cur = {x["key"]: x["value"] for x in conn.execute(
                        "SELECT key, value FROM ai_settings WHERE text_value IS NULL").fetchall()}
                    qf = _quick_fixes(cur)
                    fix = next((f for f in (qf or {}).get("fixes", []) if f["id"] == request.form["quickfix"]), None)
                    if fix is None:
                        raise ValueError("That quick fix no longer applies — reload the page.")
                    overrides = fix["set"]
                r = _settings_from_form(conn, lock=True, overrides=overrides)
                if r["errors"]:
                    raise ValueError("\n".join(r["errors"]))
                if r["new_warnings"] and request.form.get("ack_warnings") != "1":
                    raise ValueError("\n".join(["Not saved — please confirm these warnings "
                                                 "('I understand the warnings') and save again:"]
                                                + r["new_warnings"]))
                changed, changed_text = r["changed"], r["changed_text"]
                for key, val in changed.items():
                    conn.execute("UPDATE ai_settings SET value = %s WHERE key = %s", (val, key))
                for key, val in changed_text.items():
                    conn.execute("UPDATE ai_settings SET text_value = %s WHERE key = %s", (val, key))
            saved = [f"{setting_label(k)} = {fmt_num(v)}" for k, v in changed.items()] \
                + [f"{setting_label(k)} = {v}" for k, v in changed_text.items()]
            if saved:
                flash("Saved: " + ", ".join(saved), "ok")
            else:
                flash("No changes.", "info")
        except ValueError as exc:
            for line in str(exc).splitlines():
                flash(line, "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("settings_page"))

    with db(readonly=True) as conn:
        rows = conn.execute(
            "SELECT key, value, text_value, category, description, updated_at FROM ai_settings "
            "ORDER BY key").fetchall()
        vt_budget = vt_budget_row(conn)
        blocks = []
        if conn.execute("SELECT to_regclass('cyber_sentinel_ai.pihole_block_log') IS NOT NULL "
                        "AND has_table_privilege('cyber_sentinel_ai.pihole_block_log', 'SELECT') AS ok"
                        ).fetchone()["ok"]:
            blocks = conn.execute(
                "SELECT created_at, fqdn, observable_ip, vt_malicious, status, message "
                "FROM pihole_block_log ORDER BY created_at DESC, id DESC LIMIT 20").fetchall()
    stages = {n: {"title": t, "intro": i, "rows": []} for n, (t, i) in PIPELINE_STEPS.items()}
    other = []
    # Keep the order of SETTING_HELP inside each step (it follows the decision flow).
    order = {k: i for i, k in enumerate(SETTING_HELP)}
    for r in sorted(rows, key=lambda r: order.get(r["key"], len(order))):
        r["help"] = SETTING_HELP.get(r["key"])
        (stages[r["help"]["stage"]]["rows"] if r["help"] else other).append(r)
    values = {r["key"]: (r["text_value"] if r["text_value"] is not None else r["value"]) for r in rows}
    errors, warnings = _dependency_checks(values)
    warnings = ["Existing conflict, please fix: " + e for e in errors] + warnings
    return render_template("settings.html", stages=stages, other=other, blocks=blocks, vt_budget=vt_budget,
                           summary=_path_summary(values), warnings=warnings, cards=_step_cards(values),
                           scale=_vt_scale(values), fixes=_quick_fixes(values))


# ------------------------------------------------------------
# Saved settings (#141 snapshots, #140 presets). Both are a set of values
# that goes through the same checks and the same save as the Settings page.
# ------------------------------------------------------------

def _plan_set(conn, wanted, lock=False):
    """What applying {key: value} would do: changes, errors and warnings that need a confirmation."""
    rows = conn.execute("SELECT key, value, text_value FROM ai_settings" + (" FOR UPDATE" if lock else "")).fetchall()
    cur = {r["key"]: (r["text_value"] if r["text_value"] is not None else r["value"]) for r in rows}
    new, errors = dict(cur), []
    for key, val in wanted.items():
        if key not in cur:
            continue    # a setting that no longer exists
        if isinstance(cur[key], str):
            pattern = SETTING_HELP.get(key, {}).get("pattern")
            if not isinstance(val, str) or not val or (pattern and not re.fullmatch(pattern, val)):
                errors.append(f"{setting_label(key)}: '{val}' is not a valid value")
                continue
            new[key] = val
        else:
            try:
                new[key] = Decimal(str(val))
            except InvalidOperation:
                errors.append(f"{setting_label(key)}: '{val}' is not a number")
    changed = {k: v for k, v in new.items() if v != cur[k]}
    errors += _validate_settings({k: v for k, v in new.items() if not isinstance(v, str)})
    dep_errors, warnings = _dependency_checks(new)
    old_warnings = _dependency_checks(cur)[1]
    show = lambda v: v if isinstance(v, str) else fmt_num(v)
    return {"changed": changed, "errors": errors + dep_errors,
            "new_warnings": [w for w in warnings if w not in old_warnings],
            "diff": [{"key": k, "label": setting_label(k), "old": show(cur[k]), "new": show(v)}
                     for k, v in sorted(changed.items())]}


@app.route("/settings/sets", methods=["GET", "POST"])
@login_required
def sets_page():
    if request.method == "POST":
        action = request.form.get("action")
        try:
            with db() as conn:
                if action == "save":
                    note = request.form.get("note", "").strip()[:200]
                    if not note:
                        raise ValueError("Write a short note, so you recognise the snapshot later.")
                    n = conn.execute(
                        "INSERT INTO settings_snapshots (created_by, note, settings) SELECT %s, %s, "
                        "jsonb_object_agg(key, COALESCE(to_jsonb(text_value), to_jsonb(value))) FROM ai_settings RETURNING id",
                        (session.get("user"), note)).fetchone()["id"]
                    flash(f"Snapshot {n} saved.", "ok")
                elif action in ("restore", "preset"):
                    ref = request.form.get("ref", "")
                    if action == "restore":
                        row = conn.execute("SELECT settings, 'snapshot ' || id AS name FROM settings_snapshots WHERE id = %s",
                                           (int(ref) if ref.isdigit() and len(ref) < 9 else 0,)).fetchone()
                    else:
                        row = conn.execute("SELECT settings, 'preset ' || title AS name FROM settings_presets WHERE name = %s",
                                           (ref[:30],)).fetchone()
                    if row is None:
                        raise ValueError("That set no longer exists — reload the page.")
                    plan = _plan_set(conn, row["settings"], lock=True)
                    if plan["errors"]:
                        raise ValueError("\n".join(["Nothing was changed:"] + plan["errors"]))
                    if plan["new_warnings"] and request.form.get("ack_warnings") != "1":
                        raise ValueError("\n".join(["Nothing was changed — confirm the warnings and try again:"]
                                                   + plan["new_warnings"]))
                    for key, val in plan["changed"].items():
                        col = "text_value" if isinstance(val, str) else "value"
                        conn.execute(f"UPDATE ai_settings SET {col} = %s WHERE key = %s", (val, key))
                    if plan["changed"]:
                        flash(f"Applied {row['name']}: {len(plan['changed'])} setting(s) changed. It counts from the next run.", "ok")
                    else:
                        flash(f"No changes: the settings already equal {row['name']}.", "info")
                else:
                    abort(400)
        except ValueError as exc:
            for line in str(exc).splitlines():
                flash(line, "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("sets_page"))

    with db(readonly=True) as conn:
        presets = conn.execute("SELECT * FROM settings_presets ORDER BY sort").fetchall()
        snapshots = conn.execute("SELECT * FROM settings_snapshots ORDER BY id DESC LIMIT 50").fetchall()
        for r in presets + snapshots:
            r["plan"] = _plan_set(conn, r["settings"])
    return render_template("sets.html", presets=presets, snapshots=snapshots)


# ============================================================
# Routes — prompts
# ============================================================

def _threat_scale_text(conn):
    rows = conn.execute(
        "SELECT formatted_line FROM cyber_sentinel.v_threat_scale_for_agent ORDER BY score").fetchall()
    return "\n".join(r["formatted_line"] for r in rows)


def _placeholder_report(text):
    found = set(PLACEHOLDER_RE.findall(text or ""))
    missing = [p for p in REQUIRED_PLACEHOLDERS if p not in (text or "")]
    unknown = sorted(found - KNOWN_PLACEHOLDERS)
    return {"missing": missing, "unknown": unknown}


def _render_prompt(conn, text):
    max_dev = conn.execute("SELECT value FROM ai_settings WHERE key = 'ai_max_deviation'").fetchone()
    rendered = (text or "").replace("[[THREAT_SCALE]]", _threat_scale_text(conn))
    if max_dev:
        rendered = rendered.replace("[[MAX_DEVIATION]]", fmt_num(max_dev["value"]))
    return rendered


def _suggest_version(conn, base):
    existing = {r["version"] for r in conn.execute("SELECT version FROM prompt_templates").fetchall()}
    m = re.match(r"^(.*?)(\d+)$", base or "")
    if m:
        prefix, num = m.group(1), int(m.group(2))
        for i in range(num + 1, num + 1000):
            cand = f"{prefix}{i}"
            if cand not in existing and VERSION_RE.match(cand):
                return cand
    for i in range(2, 1000):
        cand = f"{base}-{i}"[:20]
        if cand not in existing and VERSION_RE.match(cand):
            return cand
    return ""


def _get_prompt(conn, version):
    row = conn.execute("SELECT *, prompt_use_count('main', version) AS uses "
                       "FROM prompt_templates WHERE version = %s", (version,)).fetchone()
    if row is None:
        abort(404, f"Prompt version '{version}' does not exist.")
    return row


# A version used by verdicts is part of the audit trail (#75): its text is
# locked and it cannot be deleted; the guard triggers enforce the same rule.
USED_PROMPT_MSG = ("Version {v} was used by {n} verdict(s) — its text is locked and it cannot be deleted. "
                   "Copy it to a new version to make changes.")


@app.route("/prompts")
@login_required
def prompts_page():
    with db(readonly=True) as conn:
        rows = conn.execute(
            "SELECT version, is_active, notes, created_at, length(system_prompt) AS chars, "
            "array_length(string_to_array(system_prompt, E'\\n'), 1) AS lines, "
            "prompt_use_count('main', version) AS uses "
            "FROM prompt_templates ORDER BY is_active DESC, created_at DESC, version DESC").fetchall()
    return render_template("prompts.html", rows=rows)


@app.route("/prompts/new", methods=["GET", "POST"])
@login_required
def prompt_new():
    if request.method == "POST":
        version = request.form.get("version", "").strip()
        text = request.form.get("system_prompt", "").replace("\r\n", "\n")
        notes = request.form.get("notes", "").strip() or None
        if not VERSION_RE.match(version):
            flash("Version name: 1–20 characters, letters, digits, dot, hyphen, underscore only.", "error")
            return render_template("prompt_new.html", version=version, text=text, notes=notes or "",
                                   source=request.form.get("source", ""))
        if not text.strip():
            flash("Prompt text must not be empty.", "error")
            return render_template("prompt_new.html", version=version, text=text, notes=notes or "",
                                   source=request.form.get("source", ""))
        try:
            with db() as conn:
                conn.execute(
                    "INSERT INTO prompt_templates (version, system_prompt, is_active, notes) "
                    "VALUES (%s, %s, FALSE, %s)", (version, text, notes))
            flash(f"Utworzono szkic wersji {version}. Nie jest jeszcze aktywny.", "ok")
            return redirect(url_for("prompt_edit", version=version))
        except psycopg.errors.UniqueViolation:
            flash(f"Version '{version}' already exists.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return render_template("prompt_new.html", version=version, text=text, notes=notes or "",
                               source=request.form.get("source", ""))

    source = request.args.get("from", "")
    with db(readonly=True) as conn:
        if source:
            src = _get_prompt(conn, source)
        else:
            src = conn.execute("SELECT * FROM prompt_templates WHERE is_active").fetchone()
        text = src["system_prompt"] if src else ""
        base = src["version"] if src else "1.0"
        version = _suggest_version(conn, base)
    return render_template("prompt_new.html", version=version, text=text,
                           notes=f"Na bazie {base}" if src else "", source=base if src else "")


@app.route("/prompts/<version>", methods=["GET", "POST"])
@login_required
def prompt_edit(version):
    preview = None
    row = None
    if request.method == "POST":
        action = request.form.get("action", "save")
        text = request.form.get("system_prompt", "").replace("\r\n", "\n")
        notes = request.form.get("notes", "").strip() or None
        fingerprint = request.form.get("fingerprint", "")
        try:
            with db(readonly=(action == "preview")) as conn:
                row = _get_prompt(conn, version)
                if row["uses"] and not row["is_active"] and action == "save" and text != row["system_prompt"]:
                    # refuse the whole save: nothing is written, the edits stay in the form
                    raise ValueError(USED_PROMPT_MSG.format(v=version, n=row["uses"]))
                if row["is_active"] or row["uses"]:
                    text = row["system_prompt"]  # active or used text is read-only (the note can change)
                if action == "preview":
                    preview = _render_prompt(conn, text)
                else:
                    if not text.strip():
                        raise ValueError("Prompt text must not be empty.")
                    if fingerprint != text_fingerprint(row["system_prompt"], row["notes"]):
                        raise ValueError("This version was changed by someone else in the meantime. "
                                         "Copy your edits and reload the page.")
                    conn.execute(
                        "UPDATE prompt_templates SET system_prompt = %s, notes = %s WHERE version = %s",
                        (text, notes, version))
                    flash(f"Saved version {version}.", "ok")
                    return redirect(url_for("prompt_edit", version=version))
        except ValueError as exc:
            flash(str(exc), "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        if row is None:
            return redirect(url_for("prompts_page"))
        # Re-render with what the user typed so nothing is lost on error/preview.
        row = {**row, "system_prompt": text, "notes": notes}
        return render_template("prompt_edit.html", row=row, preview=preview,
                               report=_placeholder_report(text), fingerprint=fingerprint)

    with db(readonly=True) as conn:
        row = _get_prompt(conn, version)
    return render_template("prompt_edit.html", row=row, preview=None,
                           report=_placeholder_report(row["system_prompt"]),
                           fingerprint=text_fingerprint(row["system_prompt"], row["notes"]))


@app.route("/prompts/<version>/activate", methods=["POST"])
@login_required
def prompt_activate(version):
    try:
        with db() as conn:
            row = _get_prompt(conn, version)
            if row["is_active"]:
                flash(f"Version {version} is already active.", "info")
                return redirect(url_for("prompts_page"))
            report = _placeholder_report(row["system_prompt"])
            if report["missing"]:
                raise ValueError("Not activated — placeholders required by the workflow are missing: "
                                 + ", ".join(report["missing"]))
            if report["unknown"]:
                raise ValueError("Not activated — unknown placeholders (n8n will not replace them): "
                                 + ", ".join(f"[[{p}]]" for p in report["unknown"]))
            prev = conn.execute("SELECT version FROM prompt_templates WHERE is_active").fetchone()
            # Order matters: the partial unique index forbids two active rows;
            # the deferred trigger forbids zero at COMMIT.
            conn.execute("UPDATE prompt_templates SET is_active = FALSE WHERE is_active")
            conn.execute("UPDATE prompt_templates SET is_active = TRUE WHERE version = %s", (version,))
        flash(f"Active prompt version: {version}"
              + (f" (previously {prev['version']})" if prev else "")
              + ". n8n uses it from the next workflow run.", "ok")
    except ValueError as exc:
        flash(str(exc), "error")
    except psycopg.Error as exc:
        flash(f"Database error: {db_error(exc)}", "error")
    return redirect(url_for("prompts_page"))


@app.route("/prompts/<version>/delete", methods=["POST"])
@login_required
def prompt_delete(version):
    try:
        with db() as conn:
            row = _get_prompt(conn, version)
            if row["uses"]:
                raise ValueError(USED_PROMPT_MSG.format(v=version, n=row["uses"]))
            conn.execute("DELETE FROM prompt_templates WHERE version = %s", (version,))
        flash(f"Deleted version {version}.", "ok")
    except ValueError as exc:
        flash(str(exc), "error")
    except psycopg.Error as exc:
        flash(f"Database error: {db_error(exc)}", "error")
    return redirect(url_for("prompts_page"))


@app.route("/prompts/<version>/diff")
@login_required
def prompt_diff(version):
    with db(readonly=True) as conn:
        row = _get_prompt(conn, version)
        others = [r["version"] for r in conn.execute(
            "SELECT version FROM prompt_templates WHERE version <> %s "
            "ORDER BY is_active DESC, created_at DESC", (version,)).fetchall()]
        against = request.args.get("against") or (others[0] if others else None)
        base = _get_prompt(conn, against) if against else None
    lines = []
    if base:
        for line in difflib.unified_diff(base["system_prompt"].splitlines(),
                                         row["system_prompt"].splitlines(),
                                         fromfile=against, tofile=version, lineterm="", n=3):
            kind = "meta" if line.startswith(("---", "+++", "@@")) else \
                   "add" if line.startswith("+") else "del" if line.startswith("-") else "ctx"
            lines.append((kind, line))
    return render_template("prompt_diff.html", row=row, against=against, others=others, lines=lines)


# ============================================================
# Routes — trusted infrastructure
# ============================================================

def _normalize_pattern(match_type, pattern):
    pattern = (pattern or "").strip().lower()
    if match_type == "domain_suffix":
        pattern = pattern.strip(".")
        if not DOMAIN_RE.match(pattern):
            raise ValueError("domain_suffix must be a valid domain, e.g. microsoft.com")
    elif match_type == "as_owner":
        # Substring match against the VirusTotal AS owner: a very short
        # pattern ("a", "co") would cap the score of almost every host at 2.
        if len(pattern) < 4:
            raise ValueError("as_owner: pattern must be at least 4 characters "
                             "(substring match — a short pattern would match almost every AS owner)")
    else:
        raise ValueError("Unknown match type")
    return pattern


@app.route("/trusted", methods=["GET", "POST"])
@login_required
def trusted_page():
    if request.method == "POST":
        action = request.form.get("action")
        try:
            with db() as conn:
                if action == "add":
                    mt = request.form.get("match_type", "")
                    pattern = _normalize_pattern(mt, request.form.get("pattern"))
                    note = request.form.get("note", "").strip() or None
                    conn.execute("INSERT INTO trusted_infrastructure (match_type, pattern, note) "
                                 "VALUES (%s, %s, %s)", (mt, pattern, note))
                    flash(f"Added {mt} = {pattern}.", "ok")
                elif action == "toggle":
                    r = conn.execute("UPDATE trusted_infrastructure SET is_active = NOT is_active "
                                     "WHERE id = %s RETURNING pattern, is_active",
                                     (int(request.form["id"]),)).fetchone()
                    if r:
                        flash(f"{r['pattern']}: {'enabled' if r['is_active'] else 'disabled'}.", "ok")
                elif action == "note":
                    conn.execute("UPDATE trusted_infrastructure SET note = %s WHERE id = %s",
                                 (request.form.get("note", "").strip() or None, int(request.form["id"])))
                    flash("Note saved.", "ok")
                elif action == "delete":
                    r = conn.execute("DELETE FROM trusted_infrastructure WHERE id = %s RETURNING pattern",
                                     (int(request.form["id"]),)).fetchone()
                    if r:
                        flash(f"Deleted {r['pattern']}.", "ok")
                else:
                    abort(400)
        except (ValueError, KeyError) as exc:
            flash(str(exc) if isinstance(exc, ValueError) else "A required field is missing.", "error")
        except psycopg.errors.UniqueViolation:
            flash("This entry already exists.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("trusted_page"))

    with db(readonly=True) as conn:
        rows = conn.execute("SELECT * FROM trusted_infrastructure "
                            "ORDER BY match_type, is_active DESC, pattern").fetchall()
    return render_template("trusted.html", rows=rows)


# ============================================================
# Routes — threat scale wording
# ============================================================

@app.route("/threat-levels", methods=["GET", "POST"])
@login_required
def threat_levels_page():
    if request.method == "POST":
        try:
            with db() as conn:
                rows = conn.execute("SELECT * FROM cyber_sentinel.dic_threat_levels "
                                    "ORDER BY score FOR UPDATE").fetchall()
                changed = []
                for r in rows:
                    sc = r["score"]
                    desc = request.form.get(f"desc_{sc}", "").strip()
                    action = request.form.get(f"action_{sc}", "").strip() or None
                    mal = request.form.get(f"mal_{sc}") == "on"
                    if not desc or len(desc) > 100:
                        raise ValueError(f"Level {sc}: description must be 1–100 characters.")
                    if action and len(action) > 50:
                        raise ValueError(f"Level {sc}: action must be at most 50 characters.")
                    if (desc, action, mal) != (r["description"], r["action_recommended"], r["is_malicious_flag"]):
                        conn.execute("UPDATE cyber_sentinel.dic_threat_levels SET description = %s, "
                                     "action_recommended = %s, is_malicious_flag = %s WHERE score = %s",
                                     (desc, action, mal, sc))
                        changed.append(str(sc))
                # Same rule as the deferred DB trigger, checked here first for a
                # readable message (the trigger stays the authority).
                flags = {r["score"]: request.form.get(f"mal_{r['score']}") == "on" for r in rows}
                malicious = [sc for sc, f in flags.items() if f]
                if not malicious:
                    raise ValueError("At least the highest level must be marked malicious.")
                if any(not flags[sc] for sc in flags if sc >= min(malicious)):
                    raise ValueError(f"Malicious levels must be a contiguous top range — every level from "
                                     f"{min(malicious)} upwards must be malicious.")
            flash(("Saved level(s) " + ", ".join(changed) + ".") if changed else "No changes.",
                  "ok" if changed else "info")
        except ValueError as exc:
            flash(str(exc), "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("threat_levels_page"))

    with db(readonly=True) as conn:
        rows = conn.execute("SELECT * FROM cyber_sentinel.dic_threat_levels ORDER BY score").fetchall()
        scale = _threat_scale_text(conn)
    return render_template("threat_levels.html", rows=rows, scale=scale)


# ============================================================
# Routes — domain allow-list
# ============================================================

def _normalize_domain(value):
    d = (value or "").strip().lower().strip(".")
    if not DOMAIN_RE.match(d):
        raise ValueError(f"'{value}' is not a valid domain (e.g. mybank.pl).")
    return d


def _normalize_client_ip(value):
    v = (value or "").strip()
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        raise ValueError(f"'{v}' is not a single IP address (e.g. 192.0.2.24).") from None
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
        raise ValueError(f"{ip} is not the address of a device in your network.")
    return str(ip)


def _allowlist_reason(check):
    """One sentence explaining the verdict of is_allowlisted() (mirrors its precedence rule)."""
    active = [m for m in check["matches"] if m["is_active"]]
    if not active:
        return "No active allow-list entry matches this domain or any parent domain."
    if not check["exclusions"]:
        return f"Matched by '{active[0]['domain']}' ({active[0]['source']})."
    depth = max(len(e["domain"].split(".")) for e in check["exclusions"])
    excl_name = max(check["exclusions"], key=lambda e: len(e["domain"].split(".")))["domain"]
    winner = next((m for m in active if m["source"] == "manual" and len(m["domain"].split(".")) > depth), None)
    if winner:
        return (f"Manual entry '{winner['domain']}' is more specific than the exclusion "
                f"'{excl_name}', so the manual entry wins.")
    return (f"The exclusion '{excl_name}' wins: only a manual entry for a more specific host "
            f"name can override it.")


@app.route("/allowlist", methods=["GET", "POST"])
@login_required
def allowlist_page():
    if request.method == "POST":
        action = request.form.get("action")
        try:
            with db() as conn:
                if action == "add":
                    domain = _normalize_domain(request.form.get("domain"))
                    note = request.form.get("note", "").strip() or None
                    existing = conn.execute("SELECT source FROM domain_allowlist WHERE domain = %s",
                                            (domain,)).fetchone()
                    if existing:
                        raise ValueError(f"{domain} is already on the allow-list (source: {existing['source']}).")
                    conn.execute("INSERT INTO v_manual_allowlist (domain, note) VALUES (%s, %s)",
                                 (domain, note))
                    flash(f"Added {domain} to the allow-list.", "ok")
                    # Same transaction: the new row is visible to is_allowlisted().
                    if not conn.execute("SELECT is_allowlisted(%s) AS v", (domain,)).fetchone()["v"]:
                        excluded = conn.execute(
                            "SELECT domain FROM domain_allowlist_exclusions "
                            "WHERE domain = ANY (domain_suffixes(%s)) "
                            "ORDER BY length(domain) DESC LIMIT 1", (domain,)).fetchone()
                        flash(f"Note: {domain} is not more specific than the exclusion "
                              f"'{excluded['domain'] if excluded else '?'}', so it will still be analysed. "
                              f"Add the exact host name instead (e.g. cdn.{domain}).", "warn")
                elif action == "toggle":
                    r = conn.execute(
                        "UPDATE v_manual_allowlist SET is_active = NOT is_active, "
                        "removed_at = CASE WHEN is_active THEN LOCALTIMESTAMP END, "
                        "updated_at = LOCALTIMESTAMP WHERE domain = %s RETURNING domain, is_active",
                        (request.form["domain"],)).fetchone()
                    if r:
                        flash(f"{r['domain']}: {'active' if r['is_active'] else 'disabled'}.", "ok")
                elif action == "delete":
                    r = conn.execute("DELETE FROM v_manual_allowlist WHERE domain = %s RETURNING domain",
                                     (request.form["domain"],)).fetchone()
                    if r:
                        flash(f"Deleted {r['domain']}.", "ok")
                elif action == "add_exclusion":
                    domain = _normalize_domain(request.form.get("domain"))
                    note = request.form.get("note", "").strip() or None
                    conn.execute("INSERT INTO domain_allowlist_exclusions (domain, note) VALUES (%s, %s)",
                                 (domain, note))
                    flash(f"Added exclusion {domain} — its subdomains are analysed unless a more specific "
                          f"manual entry names one of them.", "ok")
                elif action == "delete_exclusion":
                    r = conn.execute("DELETE FROM domain_allowlist_exclusions WHERE domain = %s "
                                     "RETURNING domain", (request.form["domain"],)).fetchone()
                    if r:
                        flash(f"Deleted exclusion {r['domain']}.", "ok")
                elif action == "add_client":
                    ip = _normalize_client_ip(request.form.get("ip"))
                    note = request.form.get("note", "").strip() or None
                    conn.execute("INSERT INTO excluded_clients (ip, note) VALUES (%s, %s)", (ip, note))
                    flash(f"Added device {ip} — domains only it asks for are no longer analysed.", "ok")
                elif action == "toggle_client":
                    r = conn.execute("UPDATE excluded_clients SET is_active = NOT is_active "
                                     "WHERE ip = %s RETURNING ip, is_active",
                                     (request.form["ip"],)).fetchone()
                    if r:
                        flash(f"{r['ip']}: {'excluded' if r['is_active'] else 'analysed again'}.", "ok")
                elif action == "delete_client":
                    r = conn.execute("DELETE FROM excluded_clients WHERE ip = %s RETURNING ip",
                                     (request.form["ip"],)).fetchone()
                    if r:
                        flash(f"Deleted device {r['ip']} — its domains are analysed again.", "ok")
                else:
                    abort(400)
        except (ValueError, KeyError) as exc:
            flash(str(exc) if isinstance(exc, ValueError) else "A required field is missing.", "error")
        except psycopg.errors.UniqueViolation:
            flash("This entry already exists.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("allowlist_page"))

    check = None
    check_domain = request.args.get("check", "").strip()
    with db(readonly=True) as conn:
        if check_domain:
            try:
                d = _normalize_domain(check_domain)
                check = {
                    "domain": d,
                    "allowlisted": conn.execute("SELECT is_allowlisted(%s) AS v", (d,)).fetchone()["v"],
                    "matches": conn.execute(
                        "SELECT domain, source, rank, is_active FROM domain_allowlist "
                        "WHERE domain = ANY (domain_suffixes(%s)) ORDER BY length(domain) DESC",
                        (d,)).fetchall(),
                    "exclusions": conn.execute(
                        "SELECT domain, note FROM domain_allowlist_exclusions "
                        "WHERE domain = ANY (domain_suffixes(%s))", (d,)).fetchall(),
                    "enabled": conn.execute("SELECT setting('allowlist_enabled') AS v").fetchone()["v"] == 1,
                }
                check["reason"] = _allowlist_reason(check)
            except ValueError as exc:
                flash(str(exc), "error")
        manual = conn.execute("SELECT * FROM v_manual_allowlist ORDER BY is_active DESC, domain").fetchall()
        exclusions = conn.execute("SELECT * FROM domain_allowlist_exclusions ORDER BY domain").fetchall()
        clients = conn.execute("SELECT * FROM excluded_clients ORDER BY is_active DESC, ip").fetchall()
        stats = conn.execute("SELECT source, is_active, count(*) AS n FROM domain_allowlist "
                             "GROUP BY 1, 2 ORDER BY 1, 2").fetchall()
        syncs = conn.execute("SELECT * FROM domain_allowlist_sync_log "
                             "ORDER BY started_at DESC LIMIT 5").fetchall()
    return render_template("allowlist.html", manual=manual, exclusions=exclusions, clients=clients, stats=stats,
                           syncs=syncs, check=check, check_domain=check_domain)


@app.route("/devices", methods=["GET", "POST"])
@login_required
def devices_page():
    """Names of the devices, shown next to their address (#230)."""
    if request.method == "POST":
        try:
            with db() as conn:
                ip = _normalize_client_ip(request.form.get("ip"))
                if request.form.get("action") == "save":
                    name = " ".join(request.form.get("name", "").split())
                    if not 1 <= len(name) <= 40:
                        raise ValueError("The name must have 1 to 40 characters.")
                    conn.execute("INSERT INTO device_names (ip, name) VALUES (%s, %s) "
                                 "ON CONFLICT (ip) DO UPDATE SET name = EXCLUDED.name, updated_at = now()", (ip, name))
                    flash(f"{ip} is now called {name}.", "ok")
                elif request.form.get("action") == "delete":
                    conn.execute("DELETE FROM device_names WHERE ip = %s", (ip,))
                    flash(f"Deleted the name of {ip}.", "ok")
                else:
                    abort(400)
        except ValueError as exc:
            flash(str(exc), "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("devices_page"))
    with db(readonly=True) as conn:
        rows = conn.execute("SELECT ip, name, updated_at AT TIME ZONE 'Europe/Warsaw' AS updated "
                            "FROM device_names ORDER BY ip::inet").fetchall()
    return render_template("devices.html", rows=rows)


# ============================================================
# Routes — scoring simulator (read-only)
# ============================================================

# Simulator presets. "Calculate" never calls VirusTotal / ThreatFox /
# URLhaus — the form holds what those services WOULD return. "Fetch live
# data" (live_lookup.py) fills the same form from the real APIs first.
SIM_FIELDS = ["fqdn", "observable_ip", "ip_auto", "vt_status", "vt_malicious", "vt_as_owner", "vt_domain_status",
              "vt_domain_malicious", "ip_other_sites", "tf_status", "tf_ioc_count",
              "tf_active", "tf_malware_families", "uh_status", "uh_urls_online"]
SIM_PRESETS = {
    "clean": {
        "label": "Clean site",
        "hint": "Typical popular website: no detections anywhere.",
        "values": {"fqdn": "example.org", "observable_ip": "", "ip_auto": "", "vt_status": "ok", "vt_malicious": "0", "vt_as_owner": "Example Hosting",
                   "tf_status": "no_data", "tf_ioc_count": "0", "tf_active": "", "tf_malware_families": "",
                   "uh_status": "no_data", "uh_urls_online": "0"},
    },
    "big_player_noise": {
        "label": "Big provider, 2 detections",
        "hint": "Trusted infrastructure with a couple of false positives.",
        "values": {"fqdn": "cdn.example.com", "observable_ip": "", "ip_auto": "", "vt_status": "ok", "vt_malicious": "2", "vt_as_owner": "Google LLC",
                   "tf_status": "no_data", "tf_ioc_count": "0", "tf_active": "", "tf_malware_families": "",
                   "uh_status": "no_data", "uh_urls_online": "0"},
    },
    "suspicious": {
        "label": "Suspicious, below gate",
        "hint": "A few engines flag it; not enough for AI enrichment.",
        "values": {"fqdn": "odd-domain.example", "observable_ip": "", "ip_auto": "", "vt_status": "ok", "vt_malicious": "6", "vt_as_owner": "Small VPS Ltd",
                   "tf_status": "no_data", "tf_ioc_count": "0", "tf_active": "", "tf_malware_families": "",
                   "uh_status": "no_data", "uh_urls_online": "0"},
    },
    "active_c2": {
        "label": "Active C2 server",
        "hint": "Many detections + active ThreatFox IOC with a malware family.",
        "values": {"fqdn": "c2.bad.example", "observable_ip": "", "ip_auto": "", "vt_status": "ok", "vt_malicious": "14", "vt_as_owner": "Bulletproof Hosting",
                   "tf_status": "ok", "tf_ioc_count": "1", "tf_active": "on", "tf_malware_families": "AsyncRAT",
                   "uh_status": "ok", "uh_urls_online": "2"},
    },
}
SIM_PRESETS["shared_ip"] = {
    "label": "Clean site on a flagged server",
    "hint": "The server is flagged, the domain is not, and many other sites share the server.",
    "values": {**SIM_PRESETS["suspicious"]["values"], "fqdn": "club.pages.example", "vt_malicious": "5",
               "vt_as_owner": "Example Pages Inc.", "vt_domain_status": "ok", "ip_other_sites": "90"},
}
for _p in SIM_PRESETS.values():
    for _k, _v in (("vt_domain_status", "not_checked"), ("vt_domain_malicious", "0"), ("ip_other_sites", "0")):
        _p["values"].setdefault(_k, _v)
SIM_DEFAULT_PRESET = "clean"


def _int_field(form, name, lo=0, hi=10_000):
    raw = form.get(name, "0").strip() or "0"
    try:
        v = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name}: must be a whole number") from exc
    if not lo <= v <= hi:
        raise ValueError(f"{name}: range {lo}–{hi}")
    return v


@app.route("/simulator", methods=["GET", "POST"])
@login_required
def simulator_page():
    preset = request.args.get("preset", SIM_DEFAULT_PRESET)
    form = dict(SIM_PRESETS.get(preset, SIM_PRESETS[SIM_DEFAULT_PRESET])["values"])
    result = None
    live = None
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in SIM_FIELDS}
        try:
            if request.form.get("action") == "live":
                live = _sim_fetch_live(form)
            for st in ("vt_domain_status", "tf_status", "uh_status"):
                form[st] = form[st] or "not_checked"
                if form[st] not in TF_UH_STATUSES:
                    raise ValueError(f"{st}: invalid value")
            if form["vt_status"] not in ("ok", "no_data"):
                raise ValueError("vt_status: invalid value")
            fqdn = form["fqdn"].strip().lower().rstrip(".")
            if fqdn and not DOMAIN_RE.match(fqdn):
                raise ValueError(f"'{form['fqdn']}' is not a valid domain")
            payload = {
                "fqdn": fqdn,
                "vt_status": form["vt_status"],
                "vt_malicious": _int_field(form, "vt_malicious", 0, 200),
                "vt_as_owner": form["vt_as_owner"].strip(),
                "vt_domain_status": form["vt_domain_status"],
                "vt_domain_malicious": _int_field(form, "vt_domain_malicious", 0, 200),
                "ip_other_sites": _int_field(form, "ip_other_sites", 0, 10_000),
                "tf_status": form["tf_status"],
                "tf_ioc_count": _int_field(form, "tf_ioc_count", 0, 1000),
                "tf_active": form.get("tf_active") == "on",
                "tf_malware_families": [f.strip() for f in form["tf_malware_families"].split(",") if f.strip()],
                "uh_status": form["uh_status"],
                "uh_urls_online": _int_field(form, "uh_urls_online", 0, 100_000),
            }
            with db(readonly=True) as conn:
                s = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM ai_settings").fetchall()}
                gate = s.get("vt_gate_min_malicious")
                gate_open = gate is not None and payload["vt_status"] == "ok" and payload["vt_malicious"] >= gate

                # Same as the workflow: below the gate ThreatFox / URLhaus are
                # never queried, whatever was typed into the form.
                effective = dict(payload)
                ignored_enrichment = False
                if not gate_open:
                    ignored_enrichment = (payload["tf_ioc_count"] > 0 or payload["uh_urls_online"] > 0
                                          or payload["tf_status"] == "ok" or payload["uh_status"] == "ok")
                    effective.update({"vt_domain_status": "not_checked", "vt_domain_malicious": 0, "ip_other_sites": 0,
                                      "tf_status": "not_checked", "tf_ioc_count": 0, "tf_active": False,
                                      "tf_malware_families": [], "uh_status": "not_checked", "uh_urls_online": 0})

                allowlisted = bool(fqdn) and conn.execute("SELECT is_allowlisted(%s) AS v", (fqdn,)).fetchone()["v"]
                allow_match = conn.execute(
                    "SELECT domain, source, rank FROM domain_allowlist "
                    "WHERE is_active AND domain = ANY (domain_suffixes(%s)) ORDER BY length(domain) DESC LIMIT 1",
                    (fqdn,)).fetchone() if fqdn else None
                allowlist_on = s.get("allowlist_enabled") == 1

                score = conn.execute("SELECT compute_threat_score(%s) AS r", (Jsonb(effective),)).fetchone()["r"]
                level = conn.execute("SELECT * FROM cyber_sentinel.dic_threat_levels WHERE score = %s",
                                     (score["rule_score"],)).fetchone()
            max_dev = int(s.get("ai_max_deviation") or 0)
            rule = score["rule_score"]
            result = {
                "score": score, "level": level, "payload": effective,
                "skipped": allowlisted and allowlist_on,
                "allowlisted": allowlisted, "allow_match": allow_match, "allowlist_on": allowlist_on,
                "gate_open": gate_open, "gate": gate,
                "ignored_enrichment": ignored_enrichment,
                "ai_range": (max(1, rule - max_dev), min(5, rule + max_dev)) if gate_open else None,
                "max_dev": max_dev,
                "email_min": s.get("email_min_score"),
                "would_email": gate_open and s.get("email_min_score") is not None and rule >= s["email_min_score"],
            }
        except live_lookup.LiveLookupError as exc:
            flash(f"Live lookup failed — nothing was calculated: {exc}", "error")
        except ValueError as exc:
            flash(str(exc), "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
    return render_template("simulator.html", form=form, result=result, live=live, statuses=TF_UH_STATUSES,
                           presets=SIM_PRESETS, preset=preset,
                           live_vt=live_lookup.vt_enabled(), live_abuse=live_lookup.abuse_enabled(),
                           vt_budget=_sim_vt_budget())


def _sim_vt_budget():
    try:
        with db(readonly=True) as conn:
            return vt_budget_row(conn)
    except psycopg.Error:
        return None


def _sim_fetch_live(form):
    """Fill the simulator form from the real APIs, exactly as the workflow would.

    Order and gating follow the n8n workflow: VirusTotal by IP first; ThreatFox
    (by IP) and URLhaus (by FQDN) only when VirusTotal passes the gate. Mutates
    `form` and returns the reduced evidence for the template.
    """
    if not live_lookup.vt_enabled():
        raise live_lookup.LiveLookupError("live lookups are not configured (AI_UI_VT_API_KEY is empty).")
    fqdn = form["fqdn"].strip().lower().rstrip(".")
    if not fqdn or not DOMAIN_RE.match(fqdn):
        raise ValueError("Live lookup needs a valid FQDN.")
    ip_raw = form.get("observable_ip", "").strip()
    # ip_auto = the FQDN a previous live lookup resolved the IP for. If the
    # FQDN has changed since, that IP belongs to the old domain: re-resolve.
    ip_auto = form.get("ip_auto", "").strip().lower()
    if ip_raw and ip_auto and ip_auto != fqdn:
        ip_raw = ""
    resolved = []
    if ip_raw:
        try:
            ip = str(ipaddress.IPv4Address(ip_raw))
        except ValueError as exc:
            raise ValueError(f"'{ip_raw}' is not a valid IPv4 address") from exc
    else:
        # Straight to Unbound — never via Pi-hole, so the lookup does not
        # land in dns_queries and the real n8n work queue.
        resolved = live_lookup.resolve_a(fqdn)
        ip = resolved[0]
    if not ipaddress.IPv4Address(ip).is_global:
        raise ValueError(f"{ip} is not a public address — VirusTotal has nothing to say about it.")

    # Settings in their own short transaction: no DB connection is held
    # open while waiting up to 3 × 20 s for external APIs.
    with db(readonly=True) as conn:
        s = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM ai_settings WHERE key IN ('vt_gate_min_malicious', 'tf_active_days', "
            "'vt_domain_lookup_enabled')").fetchall()}

    vt = live_lookup.vt_lookup(ip, fqdn)
    gate = s.get("vt_gate_min_malicious")
    gate_open = gate is not None and vt["status"] == "ok" and vt["malicious"] >= gate
    dom = {"status": "not_checked"}
    if gate_open:
        if s.get("vt_domain_lookup_enabled") == 1:
            dom = live_lookup.vt_domain_lookup(fqdn, ip)
        tf = live_lookup.threatfox_lookup(ip, s.get("tf_active_days") or 30)
        uh = live_lookup.urlhaus_lookup(fqdn)
    else:
        tf, uh = {"status": "not_checked"}, {"status": "not_checked"}

    form.update({
        "fqdn": fqdn,
        "observable_ip": ip,
        "ip_auto": fqdn if resolved else "",
        "vt_status": vt["status"],
        "vt_malicious": str(vt["malicious"]),
        "vt_as_owner": vt.get("as_owner") or "",
        "vt_domain_status": dom["status"],
        "vt_domain_malicious": str(dom.get("malicious", 0)),
        "tf_status": tf["status"],
        "tf_ioc_count": str(tf.get("ioc_count", 0)),
        "tf_active": "on" if tf.get("active") else "",
        "tf_malware_families": ", ".join(tf.get("malware_families", [])),
        "uh_status": uh["status"],
        "uh_urls_online": str(uh.get("urls_online", 0)),
    })
    log.info("simulator live lookup by %s: fqdn=%s ip=%s vt=%s/%s cached=%s",
             session.get("user"), fqdn, ip, vt["status"], vt["malicious"], vt.get("cached"))
    return {"ip": ip, "resolved": resolved, "resolver": live_lookup.RESOLVER, "vt": vt, "dom": dom, "tf": tf, "uh": uh, "gate_open": gate_open}


# ============================================================
# Routes — deep recon (results of the Deep Recon workflow)
# ============================================================

RECON_STATUSES = ["running", "done", "error"]
RECON_FILTERS = RECON_STATUSES + ["changed"]   # "changed" = proposed score differs from the verdict
RECON_STUCK_MINUTES = 30
URLSCAN_PREFIX = "https://urlscan.io/"


def _urlscan_link(url):
    """Only ever link to urlscan.io (the values come from the workflow, not from the page)."""
    return url if isinstance(url, str) and url.startswith(URLSCAN_PREFIX) else None


app.jinja_env.filters["urlscan_link"] = _urlscan_link


@app.route("/retro-hunt")
@login_required
def retro_page():
    """Domains that ThreatFox or CERT Polska listed after a device had asked for them (#210). Read-only."""
    with db(readonly=True) as conn:
        if not conn.execute("SELECT to_regclass('cyber_sentinel_ai.retro_hits') IS NOT NULL AS ok").fetchone()["ok"]:
            flash("Retro hunt arrives with db_retro_hunt.sql — run playbooks 04.3 and 04.5.", "error")
            return render_template("retro.html", ready=False)
        settings = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM ai_settings WHERE starts_with(key, 'retro_hunt_')").fetchall()}
        rows = conn.execute(
            "SELECT *, found_at AT TIME ZONE 'Europe/Warsaw' AS found, listed_at AT TIME ZONE 'Europe/Warsaw' AS listed, "
            "first_query AT TIME ZONE 'UTC' AT TIME ZONE 'Europe/Warsaw' AS first, last_query AT TIME ZONE 'UTC' AT TIME ZONE 'Europe/Warsaw' AS last "
            "FROM retro_hits ORDER BY found_at DESC, queries - blocked DESC, id LIMIT 200").fetchall()
        last = conn.execute("SELECT max(called_at) AT TIME ZONE 'Europe/Warsaw' AS at FROM api_call_log "
                            "WHERE caller = 'retro_hunt' AND outcome = 'ok'").fetchone()["at"]
    return render_template("retro.html", ready=True, settings=settings, rows=rows, last=last)


ENGRAM_RULES = {
    "neighbour": ("shares an address with a malicious domain", "warn"),
    "listed_later": ("put on a malware list after it was asked for", "bad"),
    "verdict_gap": ("verdict harmless, but on malware lists", "warn"),
    "idle_list": ("blocklist that adds nothing", ""),
}
ENGRAM_ACTIONS = {"check_domain": "Check the domain", "review_verdict": "Review the verdict",
                  "consider_list_removal": "Consider removing the list", "ignore": "Nothing to do"}


@app.route("/engram", methods=["GET", "POST"])
@login_required
def engram_page():
    """Reports about the findings of Sentinel Engram (#236). The AI proposes, a person decides."""
    if request.method == "POST":
        decision = request.form.get("decision")
        if decision not in ("accept", "dismiss") or not (request.form.get("id") or "").isdigit():
            abort(400)
        try:
            with db() as conn:
                subject = conn.execute("SELECT engram_decide(%s, %s, %s) AS s",
                                       (int(request.form["id"]), decision == "accept", session.get("user"))).fetchone()["s"]
            flash(f"{subject}: {'accepted. Nothing was changed, the next step is yours' if decision == 'accept' else 'dismissed'}.", "ok")
        except psycopg.Error as exc:
            flash(f"Not saved: {db_error(exc)}", "error")
        return redirect(url_for("engram_page", report=request.form.get("report") or None))

    with db(readonly=True) as conn:
        if not conn.execute("SELECT to_regclass('cyber_sentinel_ai.engram_reports') IS NOT NULL AS ok").fetchone()["ok"]:
            flash("Engram reports arrive with db_engram.sql — run playbooks 04.3 and 04.5.", "error")
            return render_template("engram.html", ready=False)
        settings = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM ai_settings WHERE starts_with(key, 'engram_')").fetchall()}
        last = conn.execute("SELECT max(last_run_at) AT TIME ZONE 'Europe/Warsaw' AS at, "
                            "max(last_run_at) < now() - interval '30 days' AS old "
                            "FROM workflow_heartbeat WHERE workflow = 'engram'").fetchone()
        reports = conn.execute("SELECT id, status, created_at AT TIME ZONE 'Europe/Warsaw' AS created, summary, message, groups, "
                               "ai_model, (SELECT count(*) FROM engram_findings f WHERE f.report_id = r.id) AS n "
                               "FROM engram_reports r ORDER BY id DESC LIMIT 60").fetchall()
        wanted = request.args.get("report", type=int)
        shown = next((r for r in reports if r["id"] == wanted), None) or next(
            (r for r in reports if r["status"] == "done"), reports[0] if reports else None)
        findings = conn.execute("SELECT id, rule, subject, facts, label, name_sent FROM engram_findings WHERE report_id = %s "
                                "ORDER BY substr(label, 2)::int, id", (shown["id"],)).fetchall() if shown else []
        proposals = conn.execute(
            "SELECT p.id, p.action, p.reason, p.status, p.decided_by, p.decided_at AT TIME ZONE 'Europe/Warsaw' AS decided, "
            "f.subject, f.rule FROM engram_proposals p JOIN engram_findings f ON f.id = p.finding_id "
            "WHERE p.report_id = %s ORDER BY p.id", (shown["id"],)).fetchall() if shown else []
        waiting = conn.execute("SELECT count(*)::int AS n FROM engram_findings WHERE report_id IS NULL").fetchone()["n"]
    by_id = {f["id"]: f for f in findings}
    groups = [{**g, "rows": [by_id[i] for i in g.get("findings") or [] if i in by_id]} for g in (shown or {}).get("groups") or []]
    grouped = {f["id"] for g in groups for f in g["rows"]}
    return render_template("engram.html", ready=True, settings=settings, last=last, reports=reports, shown=shown, groups=groups,
                           rest=[f for f in findings if f["id"] not in grouped], proposals=proposals, waiting=waiting,
                           rules=ENGRAM_RULES, actions=ENGRAM_ACTIONS)


@app.route("/recon", methods=["GET", "POST"])
@login_required
def recon_page():
    if request.method == "POST":
        try:
            recon_id = int(request.form["id"])
            with db() as conn:
                fqdn = conn.execute("SELECT recon_requeue(%s) AS fqdn", (recon_id,)).fetchone()["fqdn"]
            if fqdn:
                flash(f"{fqdn}: queued again. The workflow picks it up on its next run if the verdict is still "
                      f"within the look-back period.", "ok")
            else:
                flash("That entry no longer exists.", "info")
        except (KeyError, ValueError):
            flash("A required field is missing.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("recon_page", status=request.args.get("status", "")))

    status = request.args.get("status", "")
    if status not in RECON_FILTERS:
        status = ""
    with db(readonly=True) as conn:
        s = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM ai_settings WHERE starts_with(key, 'recon_')").fetchall()}
        today = conn.execute(
            "SELECT count(*) AS n FROM deep_recon WHERE mode = 'submitted' AND started_at >= CURRENT_DATE"
        ).fetchone()["n"]
        pending = conn.execute("SELECT count(*) AS n FROM v_pending_recon").fetchone()["n"]
        counts = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, count(*) AS n FROM deep_recon GROUP BY status").fetchall()}
        counts["changed"] = conn.execute("SELECT count(*) AS n FROM deep_recon WHERE score_changed").fetchone()["n"]
        prompt = conn.execute("SELECT version FROM recon_prompt_templates WHERE is_active").fetchone()
        rows = conn.execute(
            "SELECT *, (status = 'running' AND started_at < LOCALTIMESTAMP - make_interval(mins => %s)) AS stuck "
            "FROM deep_recon WHERE (%s = '' OR status = %s OR (%s = 'changed' AND score_changed)) "
            "ORDER BY started_at DESC, id DESC LIMIT 100",
            (RECON_STUCK_MINUTES, status, status, status)).fetchall()
    return render_template("recon.html", rows=rows, settings=s, today=today, pending=pending, counts=counts,
                           prompt=prompt, status=status, statuses=RECON_FILTERS,
                           stuck_minutes=RECON_STUCK_MINUTES)


# ============================================================
# Routes — verdicts (#76)
# ============================================================
# Read-only through cyber_sentinel_ai.v_verdicts_ui (the UI role has no
# privilege on the verdict tables). Long-range stats add the long-term
# facts (cyber_sentinel_dw.fact_verdict, #74) to the verdicts not loaded yet.

VERDICT_STATUSES = ("ok", "failed", "skipped")
VERDICT_CSV_COLUMNS = ("analysis_result_id", "analyzed_at", "fqdn", "observable_ip", "vt_malicious", "rule_score",
                       "final_score", "proposed_score", "ai_status", "ai_model", "prompt_version", "prompt_sha256",
                       "threat_label", "deviation_reason", "ai_error", "recon_supports_verdict",
                       "recon_proposed_score")

# The same normalised columns for the source view and the long-term facts,
# so one filter applies to both. at_tz = analyzed_at as timestamptz.
_VERDICT_SRC = ("SELECT v.*, v.analyzed_at AT TIME ZONE 'UTC' AS at_tz, "
                "cardinality(v.historical_match_ids) AS history_cited FROM v_verdicts_ui v")
_VERDICT_BASE = (
    "SELECT f.analysis_result_id, f.analyzed_at AS at_tz, f.fqdn, f.vt_malicious, f.rule_score, f.final_score, "
    "f.proposed_score, f.ai_status, f.ai_model, f.prompt_version, f.historical_match_count AS history_cited, "
    "NULL::text AS primary_evidence, f.ai_error FROM cyber_sentinel_dw.fact_verdict f "
    "UNION ALL "
    "SELECT v.analysis_result_id, v.analyzed_at AT TIME ZONE 'UTC', v.fqdn, v.vt_malicious, v.rule_score, "
    "v.final_score, v.proposed_score, v.ai_status, v.ai_model, v.prompt_version, cardinality(v.historical_match_ids), "
    "v.primary_evidence, v.ai_error FROM v_verdicts_ui v "
    "WHERE NOT EXISTS (SELECT 1 FROM cyber_sentinel_dw.fact_verdict f WHERE f.analysis_result_id = v.analysis_result_id)")


def _verdict_filters():
    """Filters from the query string -> (dict for the form, WHERE sql, params)."""
    a = request.args
    f = {k: (a.get(k) or "").strip() for k in ("date_from", "date_to", "ai_status", "final_score", "changed",
                                               "ai_model", "prompt_version", "domain", "step")}
    where, params = [], []
    if f["step"] in FLOW_SQL:
        where.append(LAST_24H)
        where.append(FLOW_SQL[f["step"]])
    else:
        f["step"] = ""
    for key, op in (("date_from", ">="), ("date_to", "<=")):
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", f[key]):
            where.append(f"(at_tz AT TIME ZONE 'Europe/Warsaw')::date {op} %s::date")
            params.append(f[key])
        else:
            f[key] = ""
    if f["ai_status"] in VERDICT_STATUSES:
        where.append("ai_status = %s"); params.append(f["ai_status"])
    else:
        f["ai_status"] = ""
    if f["final_score"] in {"1", "2", "3", "4", "5"}:
        where.append("final_score = %s"); params.append(int(f["final_score"]))
    else:
        f["final_score"] = ""
    if f["changed"] == "1":
        where.append("final_score <> rule_score")
    elif f["changed"] == "0":
        where.append("final_score = rule_score")
    else:
        f["changed"] = ""
    for key in ("ai_model", "prompt_version"):
        if f[key]:
            where.append(f"{key} = %s"); params.append(f[key][:100])
    if f["domain"]:
        where.append("fqdn ILIKE %s"); params.append("%" + f["domain"][:200].replace("%", r"\%").replace("_", r"\_") + "%")
    return f, (" WHERE " + " AND ".join(where)) if where else "", params


def _verdict_stats(conn, where, params):
    base = f"WITH b AS ({_VERDICT_BASE}) SELECT * FROM b{where}"
    per_version = conn.execute(
        f"WITH x AS ({base}) SELECT COALESCE(prompt_version, '—') AS prompt_version, count(*) AS runs, "
        "count(*) FILTER (WHERE ai_status = 'failed') AS failed, "
        "count(*) FILTER (WHERE final_score > rule_score) AS raised, "
        "count(*) FILTER (WHERE final_score < rule_score) AS lowered, "
        "round(avg(final_score), 2) AS avg_score, "
        "count(*) FILTER (WHERE history_cited > 0) AS history, "
        "count(*) FILTER (WHERE proposed_score IS NOT NULL AND proposed_score <> final_score) AS beyond_limit, "
        "count(*) FILTER (WHERE ai_status = 'ok' AND primary_evidence IS NOT NULL AND vt_malicious IS NOT NULL "
        "                 AND position(vt_malicious::text IN primary_evidence) = 0) AS vt_not_cited, "
        "min(at_tz) AS first_at, max(at_tz) AS last_at "
        "FROM x GROUP BY 1 ORDER BY max(at_tz) DESC NULLS LAST", params).fetchall()
    per_day = conn.execute(
        f"WITH x AS ({base}) SELECT (at_tz AT TIME ZONE 'Europe/Warsaw')::date AS day, "
        "count(*) FILTER (WHERE ai_status = 'ok') AS ok, count(*) FILTER (WHERE ai_status = 'failed') AS failed, "
        "count(*) FILTER (WHERE ai_status = 'skipped') AS skipped FROM x "
        "GROUP BY 1 ORDER BY 1 DESC LIMIT 30", params).fetchall()
    scores = {r["final_score"]: r["n"] for r in conn.execute(
        f"WITH x AS ({base}) SELECT final_score, count(*) AS n FROM x GROUP BY 1", params).fetchall()}
    errors = conn.execute(
        f"WITH x AS ({base}) SELECT left(ai_error, 120) AS error, count(*) AS n FROM x "
        "WHERE ai_error IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 5", params).fetchall()
    return {"per_version": per_version, "per_day": per_day, "scores": scores, "errors": errors}


@app.route("/verdicts")
@login_required
def verdicts_page():
    f, where, params = _verdict_filters()
    limit = 500 if request.args.get("limit") == "500" else 50
    with db(readonly=True) as conn:
        rows = conn.execute(f"WITH s AS ({_VERDICT_SRC}) SELECT * FROM s{where} "
                            f"ORDER BY analyzed_at DESC, analysis_result_id DESC LIMIT {limit}", params).fetchall()
        options = conn.execute(
            "SELECT array_agg(DISTINCT ai_model) FILTER (WHERE ai_model IS NOT NULL) AS models, "
            "array_agg(DISTINCT prompt_version) FILTER (WHERE prompt_version IS NOT NULL) AS versions "
            "FROM v_verdicts_ui").fetchone()
        stats = _verdict_stats(conn, where, params)
    query = {k: v for k, v in f.items() if v}
    return render_template("verdicts.html", rows=rows, f=f, limit=limit, stats=stats, query=query,
                           step_label=dict((k, l) for k, l, _ in FLOW_STEPS).get(f["step"]),
                           models=sorted(options["models"] or []), versions=sorted(options["versions"] or []),
                           statuses=VERDICT_STATUSES)


@app.route("/verdicts.csv")
@login_required
def verdicts_csv():
    import csv
    import io
    f, where, params = _verdict_filters()
    with db(readonly=True) as conn:
        rows = conn.execute(f"WITH s AS ({_VERDICT_SRC}) SELECT * FROM s{where} "
                            "ORDER BY analyzed_at DESC, analysis_result_id DESC LIMIT 5000", params).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(VERDICT_CSV_COLUMNS)
    for r in rows:
        # Spreadsheet formula injection: text cells never start with = + - @.
        w.writerow([("'" + str(r[c])) if isinstance(r[c], str) and r[c][:1] in "=+-@" else
                    ("" if r[c] is None else r[c]) for c in VERDICT_CSV_COLUMNS])
    return app.response_class(buf.getvalue(), mimetype="text/csv",
                              headers={"Content-Disposition": "attachment; filename=verdicts.csv"})


@app.route("/verdicts/<int:result_id>")
@login_required
def verdict_detail(result_id):
    with db(readonly=True) as conn:
        v = conn.execute("SELECT * FROM v_verdicts_ui WHERE analysis_result_id = %s", (result_id,)).fetchone()
        if v is None:
            abort(404, f"Verdict {result_id} does not exist (or was reset).")
        cited = conn.execute("SELECT analysis_result_id, fqdn, final_score FROM v_verdicts_ui "
                             "WHERE analysis_result_id = ANY(%s)", (v["historical_match_ids"] or [],)).fetchall()
        review = None
        if _readable(conn, "cyber_sentinel_dw.verdict_review"):
            review = conn.execute("SELECT * FROM cyber_sentinel_dw.verdict_review WHERE analysis_result_id = %s "
                                  "AND analyzed_at = %s::timestamp AT TIME ZONE 'UTC'",
                                  (result_id, v["analyzed_at"])).fetchone() or {}
        devices = []
        if conn.execute("SELECT to_regproc('cyber_sentinel_ai.verdict_devices') IS NOT NULL AS ok").fetchone()["ok"]:
            devices = conn.execute("SELECT ip, queries FROM verdict_devices(%s)", (result_id,)).fetchall()
    pretty = lambda x: json.dumps(x, indent=2, ensure_ascii=False, default=str) if x is not None else ""
    evidence = {k: pretty(val) for k, val in (v["evidence"] or {}).items()} if isinstance(v["evidence"], dict) else {}
    return render_template("verdict_detail.html", v=v, cited=cited, review=review, devices=devices, rule_trace=pretty(v["rule_trace"]),
                           evidence=evidence)


# ------------------------------------------------------------
# Verdict review (#79): labels by hand, the ground truth for the prompts
# ------------------------------------------------------------
_REVIEWED = ("EXISTS (SELECT 1 FROM cyber_sentinel_dw.verdict_review w WHERE w.analysis_result_id = v.analysis_result_id "
             "AND w.analyzed_at = v.analyzed_at AT TIME ZONE 'UTC')")
# Deep Recon disagrees first, then the scores the AI changed, then the rest in a
# fixed random order (md5), so the sample does not follow the domain or the day.
_REVIEW_QUEUE = (
    "SELECT v.analysis_result_id, v.analyzed_at, v.fqdn, v.rule_score, v.final_score, v.prompt_version, "
    "v.recon_supports_verdict, v.recon_proposed_score, "
    "CASE WHEN v.recon_supports_verdict = 'contradicts' OR v.recon_proposed_score <> v.final_score THEN 0 "
    "     WHEN v.final_score <> v.rule_score THEN 1 ELSE 2 END AS prio "
    f"FROM v_verdicts_ui v WHERE v.ai_status = 'ok' AND NOT {_REVIEWED} "
    "ORDER BY prio, md5(v.analysis_result_id::text) LIMIT 50")


def _review_stats(conn):
    main = conn.execute(
        "SELECT COALESCE(prompt_version, '—') AS version, count(*) AS n, "
        "round(100.0 * avg((final_score = expected_score)::int), 0) AS exact_pct, "
        "round(avg(abs(final_score - expected_score)), 2) AS mae_ai, "
        "round(avg(abs(rule_score - expected_score)), 2) AS mae_rule, "
        "count(*) FILTER (WHERE abs(final_score - expected_score) < abs(rule_score - expected_score)) AS helped, "
        "count(*) FILTER (WHERE abs(final_score - expected_score) > abs(rule_score - expected_score)) AS hurt, "
        "count(*) FILTER (WHERE hallucination) AS hallucinations, "
        "round(100.0 * avg(explanation_ok::int), 0) AS explained_pct "
        "FROM cyber_sentinel_dw.verdict_review WHERE ai_status = 'ok' GROUP BY 1 ORDER BY 1 DESC").fetchall()
    recon = conn.execute(
        "SELECT recon_prompt_version AS version, recon_confidence AS confidence, count(*) AS n, "
        "count(*) FILTER (WHERE recon_proposed_score <> final_score) AS changed, "
        "count(*) FILTER (WHERE recon_proposed_score <> final_score AND recon_page_status <> 'scanned') AS changed_blind, "
        "count(*) FILTER (WHERE recon_proposed_score = expected_score) AS right_n, "
        "count(*) FILTER (WHERE final_score = expected_score) AS main_right_n "
        "FROM cyber_sentinel_dw.verdict_review WHERE recon_proposed_score IS NOT NULL "
        "GROUP BY 1, 2 ORDER BY 1 DESC, 2").fetchall()
    return main, recon


@app.route("/review")
@login_required
def review_page():
    with db(readonly=True) as conn:
        queue = conn.execute(_REVIEW_QUEUE).fetchall()
        waiting = conn.execute("SELECT count(*) AS n FROM v_verdicts_ui v WHERE v.ai_status = 'ok' "
                               f"AND NOT {_REVIEWED}").fetchone()["n"]
        done = conn.execute("SELECT * FROM cyber_sentinel_dw.verdict_review ORDER BY reviewed_at DESC LIMIT 20").fetchall()
        main, recon = _review_stats(conn)
    return render_template("review.html", queue=queue, waiting=waiting, done=done, main=main, recon=recon)


@app.route("/verdicts/<int:result_id>/review", methods=["POST"])
@login_required
def verdict_review(result_id):
    score = request.form.get("expected_score", "")
    explained = request.form.get("explanation_ok", "")
    if score not in {"1", "2", "3", "4", "5"} or explained not in {"", "0", "1"}:
        flash("Choose the score this domain should have got.", "error")
        return redirect(url_for("verdict_detail", result_id=result_id) + "#review")
    try:
        with db() as conn:
            saved = conn.execute(
                "INSERT INTO cyber_sentinel_dw.verdict_review AS w (analysis_result_id, analyzed_at, fqdn, prompt_version, "
                "rule_score, final_score, ai_status, recon_prompt_version, recon_proposed_score, recon_confidence, "
                "recon_page_status, expected_score, explanation_ok, hallucination, notes, reviewed_by) "
                "SELECT v.analysis_result_id, v.analyzed_at AT TIME ZONE 'UTC', v.fqdn, v.prompt_version, v.rule_score, "
                "v.final_score, v.ai_status, v.recon_prompt_version, v.recon_proposed_score, v.recon_confidence, "
                "v.recon_page_status, %s, %s, %s, %s, %s FROM v_verdicts_ui v WHERE v.analysis_result_id = %s "
                "ON CONFLICT (analysis_result_id, analyzed_at) DO UPDATE SET expected_score = EXCLUDED.expected_score, "
                "explanation_ok = EXCLUDED.explanation_ok, hallucination = EXCLUDED.hallucination, notes = EXCLUDED.notes, "
                "recon_prompt_version = EXCLUDED.recon_prompt_version, recon_proposed_score = EXCLUDED.recon_proposed_score, "
                "recon_confidence = EXCLUDED.recon_confidence, recon_page_status = EXCLUDED.recon_page_status, "
                "reviewed_by = EXCLUDED.reviewed_by, reviewed_at = now() RETURNING w.fqdn",
                (int(score), None if explained == "" else explained == "1", request.form.get("hallucination") == "1",
                 request.form.get("notes", "").strip()[:1000] or None, session.get("user"), result_id)).fetchone()
            if saved is None:
                abort(404, f"Verdict {result_id} does not exist (or was reset).")
            nxt = conn.execute(_REVIEW_QUEUE).fetchone()
        flash(f"Label saved for {saved['fqdn']}.", "ok")
    except psycopg.Error as exc:
        flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("verdict_detail", result_id=result_id) + "#review")
    if request.form.get("next") == "1" and nxt:
        return redirect(url_for("verdict_detail", result_id=nxt["analysis_result_id"]) + "#review")
    return redirect(url_for("review_page"))


# ------------------------------------------------------------
# Prompt tests (#80 golden set, #81 replay): start a test, compare two
# versions of the main prompt on cases whose right answer is known. The n8n
# workflow Prompt Eval asks Gemini; this page only queues and reads.
# ------------------------------------------------------------

@app.route("/prompt-tests", methods=["GET", "POST"])
@login_required
def eval_page():
    if request.method == "POST":
        try:
            with db() as conn:
                if request.form.get("action") == "stop":
                    conn.execute("SELECT cyber_sentinel_dw.eval_cancel(%s)", (_int_field(request.form, "batch", 1, 10**9),))
                    flash("The test was stopped. Answers so far stay.", "ok")
                else:
                    versions = [v for v in (request.form.get("a", ""), request.form.get("b", "")) if v]
                    batch = conn.execute("SELECT cyber_sentinel_dw.eval_request(%s, %s, %s) AS id",
                                         (versions, _int_field(request.form, "repeats", 1, 3), session["user"])).fetchone()["id"]
                    flash(f"Test {batch} started. Results appear here as the answers arrive.", "ok")
        except (ValueError, psycopg.Error) as exc:
            flash(str(exc) if isinstance(exc, ValueError) else db_error(exc), "error")
        return redirect(url_for("eval_page"))
    with db(readonly=True) as conn:
        versions = conn.execute("SELECT version, is_active FROM prompt_templates ORDER BY created_at DESC, version DESC").fetchall()
        cases = conn.execute("SELECT kind, count(*)::int AS n FROM cyber_sentinel_dw.eval_cases WHERE is_active GROUP BY 1").fetchall()
        batches = conn.execute(
            "SELECT b.id, b.created_at AT TIME ZONE 'Europe/Warsaw' AS at, b.requested_by, b.versions, b.repeats, b.ai_model, "
            "       b.cancelled, sum(s.runs)::int AS runs, sum(s.finished)::int AS finished "
            "FROM cyber_sentinel_dw.eval_batches b JOIN cyber_sentinel_dw.v_eval_summary s ON s.batch_id = b.id "
            "GROUP BY b.id ORDER BY b.id DESC LIMIT 20").fetchall()
        shown = request.args.get("batch", type=int) or (batches[0]["id"] if batches else None)
        batch = next((b for b in batches if b["id"] == shown), None)
        summary = conn.execute("SELECT * FROM cyber_sentinel_dw.v_eval_summary WHERE batch_id = %s ORDER BY prompt_version",
                               (shown,)).fetchall() if batch else []
        results = conn.execute("SELECT * FROM cyber_sentinel_dw.v_eval_results WHERE batch_id = %s AND finished_at IS NOT NULL "
                               "ORDER BY case_id, prompt_version, repeat_no", (shown,)).fetchall() if batch else []
        pace = conn.execute(
            "SELECT (SELECT value::int FROM ai_settings WHERE key = 'eval_daily_limit') AS lim, "
            "       (SELECT COALESCE(sum(attempts), 0)::int FROM cyber_sentinel_dw.eval_runs "
            "         WHERE claimed_at > now() - interval '24 hours') AS used").fetchone()
        # The active version's latest finished test, whatever is shown below.
        active = next((v["version"] for v in versions if v["is_active"]), None)
        latest = conn.execute(
            "SELECT s.*, b.created_at AT TIME ZONE 'Europe/Warsaw' AS at FROM cyber_sentinel_dw.v_eval_summary s "
            "JOIN cyber_sentinel_dw.eval_batches b ON b.id = s.batch_id "
            "WHERE s.prompt_version = %s AND s.finished = s.runs ORDER BY s.batch_id DESC LIMIT 1", (active,)).fetchone()
    rows = {}
    for r in results:
        row = rows.setdefault(r["case_id"], {"case_id": r["case_id"], "title": r["title"], "kind": r["kind"], "rule": r["rule_score"],
                                             "lo": r["expected_min"], "hi": r["expected_max"], "by": {}})
        row["by"].setdefault(r["prompt_version"], []).append(r)
    for row in rows.values():
        flat = [r for runs in row["by"].values() for r in runs]
        row["bad"] = any(r["error"] or not r["in_range"] or r["quotes_injection"] for r in flat)
        row["differs"] = len({r["final_score"] for r in flat}) > 1
    return render_template("eval.html", versions=versions, active=active, latest=latest, batches=batches, batch=batch,
                           limit=pace["lim"], used=pace["used"],
                           cases={c["kind"]: c["n"] for c in cases}, summary=summary,
                           rows=sorted(rows.values(), key=lambda r: (not r["bad"], not r["differs"], r["case_id"])))


def _get_recon_prompt(conn, version):
    row = conn.execute("SELECT * FROM recon_prompt_templates WHERE version = %s", (version,)).fetchone()
    if row is None:
        abort(404, f"Recon prompt version '{version}' does not exist.")
    return row


@app.route("/recon/prompt", methods=["GET", "POST"])
@login_required
def recon_prompt_page():
    if request.method == "POST":
        action = request.form.get("action")
        version = request.form.get("version", "").strip()
        created = False
        try:
            with db() as conn:
                if action == "new":
                    text = request.form.get("system_prompt", "").replace("\r\n", "\n")
                    notes = request.form.get("notes", "").strip() or None
                    if not VERSION_RE.match(version):
                        raise ValueError("Version name: 1–20 characters, letters, digits, dot, hyphen, underscore only.")
                    if not text.strip():
                        raise ValueError("Prompt text must not be empty.")
                    conn.execute("INSERT INTO recon_prompt_templates (version, system_prompt, is_active, notes) "
                                 "VALUES (%s, %s, FALSE, %s)", (version, text, notes))
                    created = True
                elif action == "activate":
                    row = _get_recon_prompt(conn, version)
                    # Same placeholder rules as the AI Agent prompt: the workflow
                    # resolves exactly these two, anything else reaches the model raw.
                    report = _placeholder_report(row["system_prompt"])
                    if report["missing"] or report["unknown"]:
                        raise ValueError("Not activated — " + "; ".join(filter(None, [
                            report["missing"] and "missing placeholders: " + ", ".join(report["missing"]),
                            report["unknown"] and "unknown placeholders: " + ", ".join(f"[[{p}]]" for p in report["unknown"]),
                        ])))
                    # Same order as prompt_activate(): unique index forbids two
                    # active rows, the deferred trigger forbids zero at COMMIT.
                    conn.execute("UPDATE recon_prompt_templates SET is_active = FALSE WHERE is_active")
                    conn.execute("UPDATE recon_prompt_templates SET is_active = TRUE WHERE version = %s", (version,))
                    flash(f"Active recon prompt: {version}. The Deep Recon workflow uses it from its next run.", "ok")
                elif action == "delete":
                    _get_recon_prompt(conn, version)
                    uses = conn.execute("SELECT prompt_use_count('recon', %s) AS n", (version,)).fetchone()["n"]
                    if uses:
                        raise ValueError(USED_PROMPT_MSG.format(v=version, n=uses))
                    conn.execute("DELETE FROM recon_prompt_templates WHERE version = %s", (version,))
                    flash(f"Deleted recon prompt version {version}.", "ok")
                else:
                    abort(400)
        except ValueError as exc:
            flash(str(exc), "error")
        except psycopg.errors.UniqueViolation:
            flash(f"Version '{version}' already exists.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
            created = False
        if created:
            flash(f"Created recon prompt version {version} (not active yet).", "ok")
        return redirect(url_for("recon_prompt_page", v=version if created else None))

    with db(readonly=True) as conn:
        rows = conn.execute(
            "SELECT version, is_active, notes, created_at, length(system_prompt) AS chars, "
            "prompt_use_count('recon', version) AS uses "
            "FROM recon_prompt_templates ORDER BY is_active DESC, created_at DESC, version DESC").fetchall()
        active = conn.execute("SELECT * FROM recon_prompt_templates WHERE is_active").fetchone()
        shown = _get_recon_prompt(conn, request.args["v"]) if request.args.get("v") else active
        existing = {r["version"] for r in rows}
    base = active["version"] if active else "1.0"
    m = re.match(r"^(.*?)(\d+)$", base)
    suggestion = next((f"{m.group(1)}{i}" for i in range(int(m.group(2)) + 1, int(m.group(2)) + 1000)
                       if f"{m.group(1)}{i}" not in existing), "") if m else ""
    return render_template("recon_prompt.html", rows=rows, shown=shown, active=active, suggestion=suggestion,
                           report=_placeholder_report(shown["system_prompt"]) if shown else None)


# ============================================================
# Routes — own blocklists (sentinel-blocklists)
# ============================================================
# Review queue and list contents (blocklist_entries), name patterns and the
# classifier prompt. Rows are never deleted: "Remove" = rejected, which
# also keeps the AI and the malicious sync from adding the domain again.

BLOCKLISTS = ["malicious", "tracking", "telemetry"]
BLOCKLIST_STATUSES = ["candidate", "approved", "expired", "rejected"]
BLOCKLIST_PAGE_SIZE = 200
PATTERN_RE = re.compile(r"^[a-z0-9.-]{3,50}$")


def _blocklist_ids(form):
    try:
        ids = sorted({int(v) for v in form.getlist("id")})
    except ValueError as exc:
        raise ValueError("Invalid selection.") from exc
    if not ids:
        raise ValueError("Select at least one domain.")
    return ids


def _blocklist_flash(rows, verb):
    if rows:
        names = ", ".join(r["fqdn"] for r in rows[:5]) + (f" and {len(rows) - 5} more" if len(rows) > 5 else "")
        flash(f"{verb}: {names}. The next daily run puts the change into the pull request.", "ok")
    else:
        flash("No changes.", "info")


@app.route("/blocklists", methods=["GET", "POST"])
@login_required
def blocklists_page():
    list_name = request.args.get("list", "")
    if list_name not in BLOCKLISTS:
        list_name = ""
    status = request.args.get("status", "candidate")
    if status not in BLOCKLIST_STATUSES:
        status = "candidate"
    auto = request.args.get("by") == "auto"      # approved by the rule (#242)
    page = request.args.get("page", "1")
    page = int(page) if page.isdigit() and 0 < int(page) < 100000 else 1

    if request.method == "POST":
        action = request.form.get("action")
        user = session.get("user")
        try:
            with db() as conn:
                if action == "approve":
                    # An expired entry is renewed, and a rejected one whose old
                    # expiry has passed gets a fresh one: otherwise it would be
                    # approved but never published. NULL expiry stays NULL.
                    ids = _blocklist_ids(request.form)
                    rows = conn.execute(
                        "UPDATE blocklist_entries SET status = 'approved', reviewed_by = %s, "
                        "reviewed_at = LOCALTIMESTAMP, expires_at = CASE WHEN expires_at <= LOCALTIMESTAMP "
                        "  THEN LOCALTIMESTAMP + make_interval(days => (SELECT value::int FROM ai_settings "
                        "       WHERE key = 'blocklist_malicious_ttl_days')) ELSE expires_at END "
                        "WHERE id = ANY (%s) AND (status <> 'approved' OR expires_at <= LOCALTIMESTAMP) "
                        "RETURNING fqdn", (user, ids)).fetchall()
                    _blocklist_flash(rows, "Renewed" if status == "expired" else "Approved")
                elif action == "reject":
                    ids = _blocklist_ids(request.form)
                    rows = conn.execute(
                        "UPDATE blocklist_entries SET status = 'rejected', reviewed_by = %s, "
                        "reviewed_at = LOCALTIMESTAMP WHERE id = ANY (%s) AND status <> 'rejected' RETURNING fqdn",
                        (user, ids)).fetchall()
                    _blocklist_flash(rows, "Removed" if status in ("approved", "expired") else "Rejected")
                elif action == "add":
                    fqdn = _normalize_domain(request.form.get("domain"))
                    target = request.form.get("list_name", "")
                    if target not in BLOCKLISTS:
                        raise ValueError("Choose a list.")
                    note = request.form.get("note", "").strip()[:200] or None
                    existing = conn.execute("SELECT status FROM blocklist_entries WHERE fqdn = %s AND list_name = %s",
                                            (fqdn, target)).fetchone()
                    if existing:
                        raise ValueError(f"{fqdn} is already on the {target} list (status: {existing['status']}). "
                                         f"Use Approve on that row instead.")
                    if conn.execute("SELECT blocklist_is_protected(%s) AS v", (fqdn,)).fetchone()["v"]:
                        raise ValueError(f"{fqdn} is covered by a manual allow-list entry and would never be published. "
                                         f"Remove the allow-list entry first.")
                    conn.execute("INSERT INTO blocklist_entries (fqdn, list_name, status, source, note, reviewed_by, reviewed_at) "
                                 "VALUES (%s, %s, 'approved', 'manual', %s, %s, LOCALTIMESTAMP)",
                                 (fqdn, target, note, user))
                    flash(f"Added {fqdn} to the {target} list. It goes into the next daily pull request.", "ok")
                else:
                    abort(400)
        except (ValueError, KeyError) as exc:
            flash(str(exc) if isinstance(exc, ValueError) else "A required field is missing.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("blocklists_page", list=list_name or None, status=status,
                                by="auto" if auto else None, page=page if page > 1 else None))

    where = ("WHERE (%(list)s = '' OR e.list_name = %(list)s) AND (NOT %(auto)s OR e.reviewed_by = 'auto-approve') AND CASE %(st)s "
             "  WHEN 'approved' THEN e.status = 'approved' AND (e.expires_at IS NULL OR e.expires_at > LOCALTIMESTAMP) "
             "  WHEN 'expired'  THEN e.status = 'approved' AND e.expires_at <= LOCALTIMESTAMP "
             "  ELSE e.status = %(st)s END ")
    params = {"list": list_name, "st": status, "auto": auto, "lim": BLOCKLIST_PAGE_SIZE,
              "off": (page - 1) * BLOCKLIST_PAGE_SIZE}
    with db(readonly=True) as conn:
        s = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM ai_settings WHERE starts_with(key, 'blocklist_')").fetchall()}
        counts = {}
        for r in conn.execute(
                "SELECT list_name, CASE WHEN status = 'approved' AND expires_at <= LOCALTIMESTAMP THEN 'expired' "
                "ELSE status END AS st, count(*) AS n FROM blocklist_entries GROUP BY 1, 2").fetchall():
            counts.setdefault(r["list_name"], {})[r["st"]] = r["n"]
        published = {r["list_name"]: r["n"] for r in conn.execute(
            "SELECT list_name, count(*) AS n FROM v_blocklist_published GROUP BY 1").fetchall()}
        queue = conn.execute("SELECT count(*) AS n FROM v_blocklist_ai_queue").fetchone()["n"]
        today = conn.execute("SELECT count(*) AS n FROM blocklist_classifications "
                             "WHERE classified_at >= CURRENT_DATE").fetchone()["n"]
        prompt = conn.execute("SELECT version FROM blocklist_prompt_templates WHERE is_active").fetchone()
        runs = conn.execute("SELECT * FROM blocklist_publish_log ORDER BY run_at DESC, id DESC LIMIT 10").fetchall()
        matching = conn.execute("SELECT count(*) AS n FROM blocklist_entries e " + where, params).fetchone()["n"]
        added = conn.execute(
            "SELECT count(*) AS n FROM blocklist_entries WHERE list_name = 'malicious' AND source = 'pipeline' "
            "AND status = 'approved' AND (expires_at IS NULL OR expires_at > LOCALTIMESTAMP) "
            "AND created_at > LOCALTIMESTAMP - interval '7 days'").fetchone()["n"]
        rows = conn.execute(
            "SELECT e.*, c.category, c.vendor, c.confidence, c.breakage_risk, c.reason, c.matched_pattern, "
            "c.query_count, c.classified_at, blocklist_is_protected(e.fqdn) AS protected "
            "FROM blocklist_entries e LEFT JOIN blocklist_classifications c ON c.fqdn = e.fqdn " + where +
            "ORDER BY CASE c.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, "
            "         c.query_count DESC NULLS LAST, e.updated_at DESC, e.fqdn, e.id "
            "LIMIT %(lim)s OFFSET %(off)s", params).fetchall()
        files = conn.execute("SELECT blocklist_render() AS f").fetchone()["f"] if request.args.get("files") else None
    total = sum(counts.get(l, {}).get("candidate", 0) for l in BLOCKLISTS)
    return render_template("blocklists.html", settings=s, counts=counts, published=published, queue=queue,
                           today=today, prompt=prompt, runs=runs, rows=rows, files=files, lists=BLOCKLISTS,
                           statuses=BLOCKLIST_STATUSES, list_name=list_name, status=status, added=added, auto=auto,
                           pending_total=total, page_size=BLOCKLIST_PAGE_SIZE, page=page, matching=matching,
                           pages=max(1, -(-matching // BLOCKLIST_PAGE_SIZE)))


UNBLOCK_STATUS = {
    "proposed": ("waiting for you", "warn"), "approved": ("being unblocked", "warn"), "unblocked": ("unblocked", "ok"),
    "kept_user": ("kept by you", ""), "kept_ai": ("kept by the AI", ""), "kept_rule": ("still flagged", "bad"),
    "checking": ("being checked", ""), "failed": ("failed", "bad"),
}


@app.route("/unblock", methods=["GET", "POST"])
@login_required
def unblock_page():
    """Domains blocked in Pi-hole that look harmless now (#197). The AI proposes, a person decides."""
    if request.method == "POST":
        decision = request.form.get("decision")
        if decision not in ("unblock", "keep") or not (request.form.get("id") or "").isdigit():
            abort(400)
        try:
            with db() as conn:
                fqdn = conn.execute("SELECT unblock_decide(%s, %s, %s) AS fqdn",
                                    (int(request.form["id"]), decision == "unblock", session.get("user"))).fetchone()["fqdn"]
            flash(f"{fqdn} will be removed from the Pi-hole denylist within a few minutes." if decision == "unblock"
                  else f"{fqdn} stays blocked.", "ok")
        except psycopg.Error as exc:
            flash(f"Not saved: {db_error(exc)}", "error")
        return redirect(url_for("unblock_page"))

    with db(readonly=True) as conn:
        if not conn.execute("SELECT to_regclass('cyber_sentinel_ai.unblock_reviews') IS NOT NULL AS ok").fetchone()["ok"]:
            flash("Unblock proposals arrive with db_unblock.sql — run playbooks 04.3 and 04.5.", "error")
            return render_template("unblock.html", ready=False)
        settings = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM ai_settings WHERE starts_with(key, 'unblock_')").fetchall()}
        cols = ("SELECT id, fqdn, observable_ip, blocked_at AT TIME ZONE 'UTC' AT TIME ZONE 'Europe/Warsaw' AS blocked_at, blocked_vt, checked_at AT TIME ZONE 'Europe/Warsaw' AS checked, "
                "status, vt_ip, vt_domain, evidence, reason, decided_by, decided_at AT TIME ZONE 'Europe/Warsaw' AS decided, "
                "hidden_until AT TIME ZONE 'Europe/Warsaw' AS hidden, message FROM unblock_reviews ")
        open_rows = conn.execute(cols + "WHERE status = 'proposed' ORDER BY checked_at, id").fetchall()
        history = conn.execute(cols + "WHERE status <> 'proposed' ORDER BY COALESCE(decided_at, checked_at) DESC, id DESC LIMIT 50").fetchall()
        today = conn.execute("SELECT count(*)::int AS n FROM unblock_reviews WHERE checked_at >= "
                             "date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'").fetchone()["n"]
    return render_template("unblock.html", ready=True, settings=settings, open_rows=open_rows, history=history, today=today,
                           names=UNBLOCK_STATUS)


EGRESS_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
EGRESS_REASONS = {"host": "address not in the list", "path": "path not allowed", "method": "method not allowed",
                  "private address": "name leads into the home network", "no list": "list not read yet",
                  "port": "other port than 443", "not https": "not encrypted", "host header": "two different addresses in one request"}


def _egress_rule(form):
    """host, methods, paths, purpose of an own entry; the database checks the same again."""
    host = (form.get("host") or "").strip().lower()
    host = _normalize_domain(re.sub(r"^https://", "", host).split("/", 1)[0])
    methods = [m for m in EGRESS_METHODS if m in form.getlist("methods")]
    if not methods:
        raise ValueError("Choose at least one method.")
    paths = list(dict.fromkeys((form.get("paths") or "").split())) or ["/"]
    if len(paths) > 10 or any(not re.fullmatch(r"/[A-Za-z0-9._~/*-]*", p) or ".." in p for p in paths):
        raise ValueError("A path begins with / and has only letters, digits and . _ ~ - / *, for example /api/v1/. At most 10 paths.")
    purpose = (form.get("purpose") or "").strip()
    if not 1 <= len(purpose) <= 200:
        raise ValueError("Say what the address is for (up to 200 characters).")
    return host, methods, paths, purpose


@app.route("/internet-access", methods=["GET", "POST"])
@login_required
def egress_page():
    """What n8n may reach on the internet (#220); the proxy reads the list every few seconds."""
    if request.method == "POST":
        action = request.form.get("action")
        try:
            with db() as conn:
                if action == "add":
                    host, methods, paths, purpose = _egress_rule(request.form)
                    conn.execute("INSERT INTO egress_rules (host, methods, paths, purpose) VALUES (%s, %s, %s, %s)",
                                 (host, methods, paths, purpose))
                    flash(f"n8n may reach {host} in a few seconds.", "ok")
                elif action in ("on", "off"):
                    r = conn.execute("UPDATE egress_rules SET enabled = %s WHERE host = %s RETURNING host",
                                     (action == "on", request.form["host"])).fetchone()
                    if r:
                        flash(f"{r['host']}: {'allowed' if action == 'on' else 'refused'} in a few seconds.", "ok")
                elif action == "delete":
                    r = conn.execute("DELETE FROM egress_rules WHERE host = %s RETURNING host", (request.form["host"],)).fetchone()
                    if r:
                        flash(f"Deleted {r['host']}. In a few seconds n8n can no longer reach it.", "ok")
                else:
                    abort(400)
        except (ValueError, KeyError) as exc:
            flash(str(exc) if isinstance(exc, ValueError) else "A required field is missing.", "error")
        except psycopg.errors.UniqueViolation:
            flash("This address is already in the list.", "error")
        except psycopg.errors.CheckViolation:
            flash("This address cannot be allowed: only public names, no names of a home network.", "error")
        except psycopg.errors.RaiseException as exc:
            flash(f"{exc.diag.message_primary}.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("egress_page"))

    with db(readonly=True) as conn:
        if not conn.execute("SELECT to_regclass('cyber_sentinel_ai.egress_rules') IS NOT NULL AS ok").fetchone()["ok"]:
            flash("The list arrives with db_ai_pipeline.sql — run playbooks 04.3 and 04.5.", "error")
            return render_template("internet_access.html", ready=False)
        rules = conn.execute(
            "SELECT r.*, COALESCE(l.n, 0) AS n, l.last AT TIME ZONE 'Europe/Warsaw' AS last FROM egress_rules r "
            "LEFT JOIN (SELECT host, count(*)::int AS n, max(at) AS last FROM egress_log "
            "           WHERE denied IS NULL AND at > now() - interval '7 days' GROUP BY 1) l USING (host) "
            "ORDER BY r.built_in, r.host").fetchall()
        refused = conn.execute(
            "SELECT max(at) AT TIME ZONE 'Europe/Warsaw' AS at, method, host, path, denied, count(*)::int AS n "
            "FROM egress_log WHERE denied IS NOT NULL AND at > now() - interval '7 days' "
            "GROUP BY 2, 3, 4, 5 ORDER BY 1 DESC LIMIT 20").fetchall()
    known = {r["host"] for r in rules}
    for r in refused:
        r["can_add"] = r["denied"] == "host" and r["host"] not in known and bool(DOMAIN_RE.match(r["host"]))
    method = request.args.get("method", "GET")
    return render_template("internet_access.html", ready=True, rules=rules, refused=refused, methods=EGRESS_METHODS, reasons=EGRESS_REASONS,
                           form={"host": request.args.get("host", "")[:253], "method": method if method in EGRESS_METHODS else "GET"})


@app.route("/blocklists/patterns", methods=["GET", "POST"])
@login_required
def blocklist_patterns_page():
    if request.method == "POST":
        action = request.form.get("action")
        try:
            with db() as conn:
                if action == "add":
                    pattern = (request.form.get("pattern") or "").strip().lower()
                    if not PATTERN_RE.match(pattern):
                        raise ValueError("Pattern: 3–50 characters, lowercase letters, digits, dot and hyphen only.")
                    note = request.form.get("note", "").strip()[:200] or None
                    conn.execute("INSERT INTO blocklist_name_patterns (pattern, note) VALUES (%s, %s)", (pattern, note))
                    flash(f"Added pattern '{pattern}'. Matching domains are checked on the next daily run.", "ok")
                elif action == "toggle":
                    r = conn.execute("UPDATE blocklist_name_patterns SET is_active = NOT is_active WHERE id = %s "
                                     "RETURNING pattern, is_active", (int(request.form["id"]),)).fetchone()
                    if r:
                        flash(f"'{r['pattern']}': {'enabled' if r['is_active'] else 'disabled'}.", "ok")
                elif action == "delete":
                    r = conn.execute("DELETE FROM blocklist_name_patterns WHERE id = %s RETURNING pattern",
                                     (int(request.form["id"]),)).fetchone()
                    if r:
                        flash(f"Deleted pattern '{r['pattern']}'.", "ok")
                else:
                    abort(400)
        except (ValueError, KeyError) as exc:
            flash(str(exc) if isinstance(exc, ValueError) else "A required field is missing.", "error")
        except psycopg.errors.UniqueViolation:
            flash("This pattern already exists.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
        return redirect(url_for("blocklist_patterns_page"))

    with db(readonly=True) as conn:
        rows = conn.execute(
            "SELECT p.*, (SELECT count(*) FROM blocklist_classifications c WHERE c.matched_pattern = p.pattern) AS seen, "
            "(SELECT count(*) FROM blocklist_classifications c WHERE c.matched_pattern = p.pattern "
            " AND c.category IN ('telemetry', 'tracking')) AS hits "
            "FROM blocklist_name_patterns p ORDER BY p.is_active DESC, p.pattern").fetchall()
    return render_template("blocklist_patterns.html", rows=rows)


def _get_blocklist_prompt(conn, version):
    row = conn.execute("SELECT * FROM blocklist_prompt_templates WHERE version = %s", (version,)).fetchone()
    if row is None:
        abort(404, f"Blocklist prompt version '{version}' does not exist.")
    return row


@app.route("/blocklists/prompt", methods=["GET", "POST"])
@login_required
def blocklist_prompt_page():
    if request.method == "POST":
        action = request.form.get("action")
        version = request.form.get("version", "").strip()
        created = False
        try:
            with db() as conn:
                if action == "new":
                    text = request.form.get("system_prompt", "").replace("\r\n", "\n")
                    notes = request.form.get("notes", "").strip() or None
                    if not VERSION_RE.match(version):
                        raise ValueError("Version name: 1–20 characters, letters, digits, dot, hyphen, underscore only.")
                    if not text.strip():
                        raise ValueError("Prompt text must not be empty.")
                    conn.execute("INSERT INTO blocklist_prompt_templates (version, system_prompt, is_active, notes) "
                                 "VALUES (%s, %s, FALSE, %s)", (version, text, notes))
                    created = True
                elif action == "activate":
                    row = _get_blocklist_prompt(conn, version)
                    # The workflow resolves no placeholders: anything in [[...]]
                    # would reach the model as it is.
                    found = sorted(set(PLACEHOLDER_RE.findall(row["system_prompt"])))
                    if found:
                        raise ValueError("Not activated — this prompt takes no placeholders, found: "
                                         + ", ".join(f"[[{p}]]" for p in found))
                    conn.execute("UPDATE blocklist_prompt_templates SET is_active = FALSE WHERE is_active")
                    conn.execute("UPDATE blocklist_prompt_templates SET is_active = TRUE WHERE version = %s", (version,))
                    flash(f"Active blocklist prompt: {version}. The Blocklist Candidates workflow uses it from its next run.", "ok")
                elif action == "delete":
                    _get_blocklist_prompt(conn, version)
                    uses = conn.execute("SELECT prompt_use_count('blocklist', %s) AS n", (version,)).fetchone()["n"]
                    if uses:
                        raise ValueError(USED_PROMPT_MSG.format(v=version, n=uses))
                    conn.execute("DELETE FROM blocklist_prompt_templates WHERE version = %s", (version,))
                    flash(f"Deleted blocklist prompt version {version}.", "ok")
                else:
                    abort(400)
        except ValueError as exc:
            flash(str(exc), "error")
        except psycopg.errors.UniqueViolation:
            flash(f"Version '{version}' already exists.", "error")
        except psycopg.Error as exc:
            flash(f"Database error: {db_error(exc)}", "error")
            created = False
        if created:
            flash(f"Created blocklist prompt version {version} (not active yet).", "ok")
        return redirect(url_for("blocklist_prompt_page", v=version if created else None))

    with db(readonly=True) as conn:
        rows = conn.execute(
            "SELECT version, is_active, notes, created_at, length(system_prompt) AS chars, "
            "prompt_use_count('blocklist', version) AS uses "
            "FROM blocklist_prompt_templates ORDER BY is_active DESC, created_at DESC, version DESC").fetchall()
        active = conn.execute("SELECT * FROM blocklist_prompt_templates WHERE is_active").fetchone()
        shown = _get_blocklist_prompt(conn, request.args["v"]) if request.args.get("v") else active
        existing = {r["version"] for r in rows}
    base = active["version"] if active else "1.0"
    m = re.match(r"^(.*?)(\d+)$", base)
    suggestion = next((f"{m.group(1)}{i}" for i in range(int(m.group(2)) + 1, int(m.group(2)) + 1000)
                       if f"{m.group(1)}{i}" not in existing), "") if m else ""
    placeholders = sorted(set(PLACEHOLDER_RE.findall(shown["system_prompt"]))) if shown else []
    return render_template("blocklist_prompt.html", rows=rows, shown=shown, active=active,
                           suggestion=suggestion, placeholders=placeholders)


# ============================================================
# Routes — audit log
# ============================================================

def _changes(old, new):
    old, new = old or {}, new or {}
    out = []
    for key in sorted(set(old) | set(new)):
        a, b = old.get(key), new.get(key)
        if a == b:
            continue
        long_text = isinstance(a, str) and isinstance(b, str) and (len(a) > 200 or len(b) > 200)
        diff = None
        if long_text:
            diff = [("meta" if l.startswith(("---", "+++", "@@")) else
                     "add" if l.startswith("+") else "del" if l.startswith("-") else "ctx", l)
                    for l in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=1)]
        out.append({"field": key, "old": a, "new": b, "diff": diff})
    return out


@app.route("/api-usage")
@login_required
def api_usage_page():
    """Outgoing CTI / AI requests (api_call_log), VirusTotal budget, alerts."""
    with db(readonly=True) as conn:
        if not conn.execute("SELECT to_regclass('cyber_sentinel_ai.v_api_usage_today') IS NOT NULL "
                            "AND has_table_privilege('cyber_sentinel_ai.v_api_usage_today', 'SELECT') AS ok"
                            ).fetchone()["ok"]:
            flash("The API call log arrives with db_ai_pipeline.sql v2.5 — run playbooks 04.3 and 04.5.", "error")
            return render_template("api_usage.html", ready=False)
        today = conn.execute("SELECT *, provider_checked_at AT TIME ZONE 'Europe/Warsaw' AS checked_local "
                             "FROM v_api_usage_today ORDER BY used DESC, provider").fetchall()
        vt_budget = vt_budget_row(conn)
        callers = conn.execute(
            "SELECT provider, caller, calls, ok, rate_limited, failed FROM v_api_usage_daily "
            "WHERE day = (now() AT TIME ZONE 'UTC')::date ORDER BY provider, calls DESC").fetchall()
        # Today per local hour; the UTC day starts at 01:00 or 02:00 Polish time.
        hours = conn.execute(
            "SELECT to_char(date_trunc('hour', called_at AT TIME ZONE 'Europe/Warsaw'), 'HH24:00') AS hour, "
            "       provider, count(*)::int AS calls "
            "FROM api_call_log "
            "WHERE called_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' "
            "GROUP BY 1, 2 ORDER BY 1").fetchall()
        days = conn.execute(
            "SELECT day, provider, sum(calls)::int AS calls, sum(rate_limited)::int AS rate_limited, "
            "       sum(failed)::int AS failed "
            "FROM v_api_usage_daily WHERE day > (now() AT TIME ZONE 'UTC')::date - 30 "
            "GROUP BY 1, 2 ORDER BY 1 DESC, 2").fetchall()
        problems = conn.execute(
            "SELECT called_at AT TIME ZONE 'Europe/Warsaw' AS at, provider, caller, endpoint, outcome, "
            "       http_status, message, fqdn "
            "FROM api_call_log WHERE outcome IN ('rate_limited', 'error') "
            "  AND called_at > now() - interval '7 days' "
            "ORDER BY called_at DESC LIMIT 30").fetchall()
        alerts = conn.execute(
            "SELECT day, provider, used, daily_limit, alerted_at AT TIME ZONE 'Europe/Warsaw' AS at "
            "FROM api_alert_log ORDER BY alerted_at DESC LIMIT 10").fetchall()
        guard = conn.execute(
            "SELECT alerted_at AT TIME ZONE 'Europe/Warsaw' AS at, workflow_name, failures, error_node, "
            "       error_message, deactivated "
            "FROM workflow_failure_alerts ORDER BY alerted_at DESC LIMIT 10").fetchall()
        # What really left n8n (#83): the proxy's log next to the workflows' own.
        egress = conn.execute(
            "SELECT provider, sum(planned)::int AS planned, sum(seen)::int AS seen, sum(denied)::int AS denied "
            "FROM v_egress_compare WHERE hour > now() - interval '24 hours' GROUP BY 1 ORDER BY 1").fetchall()
        refused = conn.execute(
            "SELECT max(at) AT TIME ZONE 'Europe/Warsaw' AS at, method, host, path, denied, count(*)::int AS n "
            "FROM egress_log WHERE denied IS NOT NULL AND at > now() - interval '7 days' "
            "GROUP BY 2, 3, 4, 5 ORDER BY 1 DESC LIMIT 20").fetchall()
        # Gemini per prompt version (#143): finished days from the fact table, today from the call log.
        llm = conn.execute(
            "SELECT family, prompt_version, model, sum(calls)::int AS calls, sum(requests)::int AS requests, "
            "       sum(errors)::int AS errors, sum(tokens_in)::bigint AS tokens_in, sum(tokens_out)::bigint AS tokens_out, "
            "       (sum(avg_latency_ms * calls) / NULLIF(sum(calls) FILTER (WHERE avg_latency_ms IS NOT NULL), 0))::int AS latency_ms "
            "FROM (SELECT family, prompt_version, model, calls, requests, errors, tokens_in, tokens_out, avg_latency_ms "
            "        FROM cyber_sentinel_dw.fact_llm_daily WHERE day > (now() AT TIME ZONE 'Europe/Warsaw')::date - 30 "
            "         AND day < (now() AT TIME ZONE 'Europe/Warsaw')::date "
            "      UNION ALL "
            "      SELECT * FROM cyber_sentinel_dw.llm_usage(date_trunc('day', now() AT TIME ZONE 'Europe/Warsaw') "
            "                                               AT TIME ZONE 'Europe/Warsaw', now())) u "
            "GROUP BY 1, 2, 3 ORDER BY 1, 2 DESC, 3").fetchall()
    providers = sorted({h["provider"] for h in hours})
    hour_rows = {}
    for h in hours:
        hour_rows.setdefault(h["hour"], {})[h["provider"]] = h["calls"]
    day_rows = {}
    for d in days:
        day_rows.setdefault(d["day"], {})[d["provider"]] = d
    day_providers = sorted({d["provider"] for d in days})
    return render_template("api_usage.html", ready=True, today=today, egress=egress, refused=refused, vt_budget=vt_budget, callers=callers,
                           providers=providers, hour_rows=sorted(hour_rows.items()),
                           day_rows=sorted(day_rows.items(), reverse=True), day_providers=day_providers,
                           problems=problems, alerts=alerts, guard=guard, llm=llm)


# ============================================================
# Routes — browser sandbox (read-only, cyber_sentinel_sandbox)
# ============================================================

SANDBOX_REPORT_PREFIXES = ("https://urlscan.io/", "https://threatfox.abuse.ch/", "https://urlhaus.abuse.ch/",
                           "https://bazaar.abuse.ch/", "https://www.virustotal.com/gui/")
ADHOC_PROVIDERS = {"virustotal": "VirusTotal", "urlhaus": "URLhaus", "threatfox": "ThreatFox", "urlscan": "urlscan.io"}
SANDBOX_VERDICTS = ["", "hit", "clean", "error", "pending", "trusted"]


def _sandbox_report_link(url):
    """Only ever link to the CTI providers (values come from their responses)."""
    return url if isinstance(url, str) and url.startswith(SANDBOX_REPORT_PREFIXES) else None


app.jinja_env.filters["sandbox_report_link"] = _sandbox_report_link


def _adhoc_post():
    """Ad-hoc link scan (#171): preview or request. The pasted link is never
    stored, logged, flashed or sent back: only its reduced form leaves this
    function. Returns (preview, redirect)."""
    action = request.form.get("action")
    if action == "preview":
        try:
            url, host, removed = link_reduce.reduce_link(request.form.get("link", ""))
        except link_reduce.LinkError as exc:
            flash(str(exc), "error")
            return None, redirect(url_for("sandbox_page") + "#adhoc")
        return {"url": url, "host": host, "removed": removed}, None
    if action != "submit":
        abort(400)
    # The hidden field comes back from the browser: reduce it again, so a
    # tampered or hand-made request cannot store or send more than the preview.
    try:
        url, _host, removed = link_reduce.reduce_link(request.form.get("reduced", ""))
    except link_reduce.LinkError as exc:
        flash(str(exc), "error")
        return None, redirect(url_for("sandbox_page") + "#adhoc")
    try:
        with db() as conn:
            new_id = conn.execute(
                "SELECT cyber_sentinel_sandbox.adhoc_scan_request(%s, %s, %s, %s) AS id",
                (url, removed, request.form.get("urlscan") == "1", session.get("user"))).fetchone()["id"]
        flash(f"Link check #{new_id} queued: {url}. The result appears below within a few minutes.", "ok")
    except psycopg.Error as exc:
        diag = getattr(exc, "diag", None)
        flash(diag.message_primary if diag is not None and diag.message_primary
              and "check constraint" not in diag.message_primary else "The link could not be queued.", "error")
    return None, redirect(url_for("sandbox_page") + "#adhoc")


@app.route("/sandbox", methods=["GET", "POST"])
@login_required
def sandbox_page():
    """Ad-hoc link checks; sessions, events of one session, observables and their CTI checks."""
    preview = None
    if request.method == "POST":
        preview, resp = _adhoc_post()
        if resp is not None:
            return resp
    verdict = request.args.get("verdict", "")
    if verdict not in SANDBOX_VERDICTS:
        verdict = ""
    session_arg = request.args.get("session", "")
    with db(readonly=True) as conn:
        if not conn.execute("SELECT to_regclass('cyber_sentinel_sandbox.v_sessions') IS NOT NULL "
                            "AND has_table_privilege('cyber_sentinel_sandbox.v_sessions', 'SELECT') AS ok"
                            ).fetchone()["ok"]:
            flash("The sandbox schema arrives with db_sandbox.sql — run playbooks 04.3 and 04.5.", "error")
            return render_template("sandbox.html", ready=False)
        sessions = conn.execute(
            "SELECT * FROM cyber_sentinel_sandbox.v_sessions ORDER BY session_start DESC LIMIT 30").fetchall()
        counts = conn.execute(
            "SELECT count(*) FILTER (WHERE status = 'active' AND verdict = 'hit') AS hit, "
            "       count(*) FILTER (WHERE status = 'active' AND verdict = 'clean') AS clean, "
            "       count(*) FILTER (WHERE status = 'active' AND verdict = 'error') AS error, "
            "       count(*) FILTER (WHERE status = 'active' AND verdict IS NULL) AS pending, "
            "       count(*) FILTER (WHERE status = 'skipped_trusted') AS trusted "
            "FROM cyber_sentinel_sandbox.observables").fetchone()
        queue = conn.execute("SELECT count(*) AS n FROM cyber_sentinel_sandbox.v_pending_checks").fetchone()["n"]
        budget = conn.execute("SELECT * FROM cyber_sentinel_sandbox.v_urlscan_budget").fetchone()
        ingest = conn.execute(
            "SELECT source, updated_at AT TIME ZONE 'Europe/Warsaw' AS at FROM cyber_sentinel_sandbox.ingest_state "
            "ORDER BY source").fetchall()
        enabled = {r["key"]: r["value"] for r in conn.execute(
            "SELECT key, value FROM ai_settings WHERE starts_with(key, 'sandbox_') OR starts_with(key, 'adhoc_')"
        ).fetchall()}
        adhoc, adhoc_today = None, 0
        if conn.execute("SELECT to_regclass('cyber_sentinel_sandbox.adhoc_scans') IS NOT NULL "
                        "AND has_table_privilege('cyber_sentinel_sandbox.adhoc_scans', 'SELECT') AS ok").fetchone()["ok"]:
            adhoc = conn.execute(
                "SELECT *, requested_at AT TIME ZONE 'Europe/Warsaw' AS at, "
                "       finished_at AT TIME ZONE 'Europe/Warsaw' AS done_at "
                "FROM cyber_sentinel_sandbox.adhoc_scans ORDER BY requested_at DESC LIMIT 20").fetchall()
            adhoc_today = conn.execute(
                "SELECT count(*) AS n FROM cyber_sentinel_sandbox.adhoc_scans "
                "WHERE requested_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'").fetchone()["n"]

        selected, events, dns = None, [], []
        if session_arg:
            selected = next((s for s in sessions if s["session_start"].isoformat() == session_arg), None)
            if selected:
                events = conn.execute(
                    "SELECT e.ts AT TIME ZONE 'Europe/Warsaw' AS at, e.event, e.method, e.url, e.host, e.server_ip, "
                    "       e.status, e.content_type, e.size, e.sha256, e.is_navigation, e.error, "
                    "       e.redirect_location, e.upstream_tls->>'verified' AS tls_verified, "
                    "       e.upstream_tls->>'issuer' AS tls_issuer, "
                    "       (SELECT array_agg(DISTINCT o.kind || ':' || array_to_string(o.hit_providers, ',')) "
                    "          FROM cyber_sentinel_sandbox.observables o "
                    "         WHERE o.verdict = 'hit' AND ((o.kind = 'host' AND o.value = e.host) "
                    "            OR (o.kind = 'url' AND o.value = e.url) OR (o.kind = 'sha256' AND o.value = e.sha256) "
                    "            OR (o.kind = 'ip' AND o.value = e.server_ip))) AS hits "
                    "FROM cyber_sentinel_sandbox.v_event_sessions s "
                    "JOIN cyber_sentinel_sandbox.url_events e ON e.id = s.id AND e.ts = s.ts "
                    "WHERE s.session_start = %s ORDER BY e.ts, e.id LIMIT 1000",
                    (selected["session_start"],)).fetchall()
                dns = conn.execute(
                    "SELECT domain, count(*) FILTER (WHERE query_type = 'query') AS queries, "
                    "       string_agg(DISTINCT answer, ', ') FILTER (WHERE query_type IN ('reply', 'cached')) AS answers "
                    "FROM cyber_sentinel_sandbox.dns_queries WHERE ts BETWEEN %s AND %s "
                    "GROUP BY domain ORDER BY queries DESC, domain LIMIT 200",
                    (selected["session_start"], selected["session_end"])).fetchall()

        observables = conn.execute(
            "SELECT o.*, o.last_seen AT TIME ZONE 'Europe/Warsaw' AS last_local, "
            "       (SELECT json_agg(json_build_object('provider', c.provider, 'outcome', c.outcome, "
            "                'summary', c.summary, 'report_url', c.report_url, 'at', c.checked_at) ORDER BY c.provider) "
            "          FROM cyber_sentinel_sandbox.v_latest_checks c WHERE c.observable_id = o.id) AS checks "
            "FROM cyber_sentinel_sandbox.observables o "
            "WHERE (%s = '' OR (%s = 'trusted' AND o.status = 'skipped_trusted') "
            "       OR (o.status = 'active' AND ((%s = 'pending' AND o.verdict IS NULL) OR o.verdict = %s))) "
            "ORDER BY (o.verdict = 'hit') DESC NULLS LAST, o.last_seen DESC LIMIT 200",
            (verdict, verdict, verdict, verdict)).fetchall()
    return render_template("sandbox.html", ready=True, sessions=sessions, counts=counts, queue=queue,
                           budget=budget, ingest=ingest, settings=enabled, selected=selected, events=events,
                           dns=dns, observables=observables, verdict=verdict, verdicts=SANDBOX_VERDICTS,
                           preview=preview, adhoc=adhoc, adhoc_today=adhoc_today, providers=ADHOC_PROVIDERS,
                           adhoc_open=any(r["status"] in ("queued", "running", "waiting") for r in adhoc or []))


@app.route("/audit")
@login_required
def audit_page():
    table = request.args.get("table", "")
    if table and table not in AUDITED_TABLES:
        table = ""
    with db(readonly=True) as conn:
        rows = conn.execute(
            "SELECT * FROM config_change_log WHERE (%s = '' OR table_name = %s) "
            "ORDER BY changed_at DESC, id DESC LIMIT 200", (table, table)).fetchall()
    for r in rows:
        r["changes"] = _changes(r["old_data"], r["new_data"]) if r["operation"] == "UPDATE" else []
    return render_template("audit.html", rows=rows, table=table, tables=AUDITED_TABLES)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
