"""What n8n may reach on the internet (#83). Everything else is refused.

One rule per host: methods and the beginning of the path (regular expression).
A new source in a workflow needs a rule here, otherwise its requests end in
HTTP 403 "egress denied" and show up on the API usage page.
"""
import re
import time
from urllib.parse import urlsplit

RULES = {
    # Reputation
    "www.virustotal.com": ({"GET"}, r"/api/v3/"),
    "threatfox-api.abuse.ch": ({"POST"}, r"/api/v1/"),
    "urlhaus-api.abuse.ch": ({"POST"}, r"/v1/"),
    "mb-api.abuse.ch": ({"POST"}, r"/api/v1/"),
    "internetdb.shodan.io": ({"GET"}, r"/"),
    "urlscan.io": ({"GET", "POST"}, r"/(api/v1|dom)/"),
    # Registration data and certificates (Deep Recon)
    "rdap.org": ({"GET"}, r"/domain/"),
    "crt.sh": ({"GET"}, r"/"),
    # AI
    "generativelanguage.googleapis.com": ({"POST"}, r"/v1(beta)?/models/"),
    # Own blocklists: only this repository
    "api.github.com": ({"GET", "POST", "PATCH"}, r"/repos/[^/]+/sentinel-blocklists/"),
    # Community node of n8n, installed by playbook 06.2
    "registry.npmjs.org": ({"GET"}, r"/"),
}
RULES = {host: (methods, re.compile(path)) for host, (methods, path) in RULES.items()}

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

    def _redirected(self, host):
        until = self.redirects.get(host)
        if until is not None and until < self.clock():
            del self.redirects[host]
            return False
        return until is not None

    def deny_connect(self, host, port):
        """Reason to refuse the connection, or None."""
        if port != 443:
            return "port"
        return None if host in RULES or self._redirected(host) else "host"

    def deny_request(self, scheme, host, port, method, path):
        """Reason to refuse the request, or None."""
        if scheme != "https":
            return "not https"
        reason = self.deny_connect(host, port)
        if reason:
            return reason
        if host not in RULES:
            return None if method == "GET" and "/domain/" in path.lower() else "path"
        methods, allowed = RULES[host]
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
        if name in RULES or "/domain/" not in target.path.lower():
            return None
        self.redirects[name] = self.clock() + REDIRECT_SECONDS
        return name


def loggable_path(path):
    """The path without the query (it may hold keys). VirusTotal's quota
    address has the API key in the path itself."""
    return re.sub(r"(/users/)[^/]+", r"\1***", path.split("?", 1)[0])[:300]
