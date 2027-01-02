"""What n8n may reach on the internet (#83). Everything else is refused.

The list is the table cyber_sentinel_ai.egress_rules (#220): host, methods and
allowed beginnings of the path. It is edited on the page Internet access of the
AI Config UI; the entries the workflows need come from db_ai_pipeline.sql. A
request without an entry ends in HTTP 403 "egress denied" and shows up there.
"""
import ipaddress
import re
import time
from urllib.parse import urlsplit


def compile_rules(rows):
    """{host: (methods, path)} from rows (host, methods, paths). A path is the
    beginning of the address; * stands for exactly one part of it."""
    return {host: (set(methods), re.compile("|".join("[^/]+".join(re.escape(x) for x in p.split("*")) for p in paths)))
            for host, methods, paths in rows}


def private_address(addresses):
    """True when one of the addresses is not on the public internet. Entries
    made in the UI are names, and a name can point anywhere."""
    return not addresses or any(not ipaddress.ip_address(a.split("%")[0]).is_global for a in addresses)


# rdap.org answers with a redirect to the registry of the domain. There are
# hundreds of registries, so the target of such a redirect is allowed for a
# short time instead of listing them.
REDIRECTING = "rdap.org"
REDIRECT_SECONDS = 120
_HOST = re.compile(r"(?=.*[a-z])[a-z0-9-]+(\.[a-z0-9-]+)+")

PROVIDERS = {
    "www.virustotal.com": "virustotal",
    "threatfox-api.abuse.ch": "abusech",
    "urlhaus-api.abuse.ch": "abusech",
    "mb-api.abuse.ch": "abusech",
    "hole.cert.pl": "certpl",
    "internetdb.shodan.io": "shodan",
    "urlscan.io": "urlscan",
    "rdap.org": "rdap",
    "crt.sh": "crtsh",
    "generativelanguage.googleapis.com": "gemini",
}


# Keys n8n does not have (#147): it sends the placeholder, the proxy puts the
# key in its place. A key goes only to the hosts listed for it.
PLACEHOLDER = "injected-by-egress"
KEYS = {
    "www.virustotal.com": "EGRESS_KEY_VIRUSTOTAL",
    "threatfox-api.abuse.ch": "EGRESS_KEY_ABUSECH",
    "urlhaus-api.abuse.ch": "EGRESS_KEY_ABUSECH",
    "mb-api.abuse.ch": "EGRESS_KEY_ABUSECH",
    "urlscan.io": "EGRESS_KEY_URLSCAN",
    "generativelanguage.googleapis.com": "EGRESS_KEY_GEMINI",
    "api.github.com": "EGRESS_KEY_GITHUB",
}


def put_key(host, path, headers, env):
    """Path and headers of an allowed request with the key in place of the
    placeholder, or None when there is nothing to replace."""
    key = env.get(KEYS.get(host, ""), "")
    if not key or not (PLACEHOLDER in path or any(PLACEHOLDER in v for v in headers.values())):
        return None
    return path.replace(PLACEHOLDER, key), {n: v.replace(PLACEHOLDER, key) for n, v in headers.items() if PLACEHOLDER in v}


class Rules:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.redirects = {}
        self.hosts = None     # nothing is allowed before the list was read

    def load(self, rows):
        """Takes over the list; True when it differs from the one in use."""
        rows = sorted((h, sorted(m), sorted(p)) for h, m, p in rows)
        if self.hosts is not None and rows == self.rows:
            return False
        self.rows, self.hosts = rows, compile_rules(rows)
        if REDIRECTING not in self.hosts:
            self.redirects.clear()
        return True

    def _redirected(self, host):
        until = self.redirects.get(host)
        if until is not None and until < self.clock():
            del self.redirects[host]
            return False
        return until is not None

    def deny_connect(self, host, port):
        """Reason to refuse the connection, or None."""
        if self.hosts is None:
            return "no list"
        if port != 443:
            return "port"
        return None if host in self.hosts or self._redirected(host) else "host"

    def deny_request(self, scheme, host, port, method, path):
        """Reason to refuse the request, or None."""
        if scheme != "https":
            return "not https"
        reason = self.deny_connect(host, port)
        if reason:
            return reason
        if host not in self.hosts:
            return None if method == "GET" and "/domain/" in path.lower() else "path"
        methods, allowed = self.hosts[host]
        if method not in methods:
            return "method"
        plain = path.split("?", 1)[0]
        if ".." in plain or "%2e" in plain.lower() or not allowed.match(plain):
            return "path"
        return None

    def learn_redirect(self, host, location):
        """Allow the target of a redirect that came from rdap.org."""
        if host != REDIRECTING and not self._redirected(host):
            return None
        target = urlsplit(location or "")
        name = (target.hostname or "").lower()
        if target.scheme != "https" or (target.port or 443) != 443 or not _HOST.fullmatch(name):
            return None
        if name in self.hosts or "/domain/" not in target.path.lower():
            return None
        self.redirects[name] = self.clock() + REDIRECT_SECONDS
        return name


def loggable_path(path):
    """The path without the query (it may hold keys). VirusTotal's quota
    address has the API key in the path itself."""
    return re.sub(r"(/users/)[^/]+", r"\1***", path.split("?", 1)[0])[:300]
