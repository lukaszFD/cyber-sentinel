"""Reduce a pasted link to what may leave the stack (#171).

Only ``scheme://host[:port]/path`` is kept. Dropped, with the reason in
``removed`` (names only, never the values):

- ``user:pass@`` (userinfo), the query and the fragment;
- the path from the first segment that looks like a secret: a JWT, a UUID,
  a long hex or base64 blob, a long random-looking string, anything with
  ``@`` (e-mail addresses in unsubscribe links) or ``=`` / ``%``-encoded
  data. Everything after it goes too, since it usually belongs to the same
  token or to the person.

Nothing here opens, fetches or resolves the link. Defanged input
(``hxxp://``, ``[.]``) is accepted. Standard library only.
"""
import ipaddress
import math
import re
import urllib.parse

MAX_LEN = 2000

_JWT = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-+/=.~]+$")
_SLUG_WORD = re.compile(r"^(?:[a-z]+\d{0,3}|\d{1,4}|v\d{1,3})$")
_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


class LinkError(ValueError):
    """The text is not a link that can be checked."""


def _entropy(s):
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def secret_like(segment):
    """True when a path segment probably carries a token or personal data."""
    s = urllib.parse.unquote(segment)
    if not s:
        return False
    if "@" in s or "=" in s or "%" in segment:
        return True
    if _JWT.match(s) or _UUID.match(s) or _HEX.match(s):
        return True
    if len(s) < 16 or not _TOKENISH.match(s):
        return False
    words = [w for w in re.split(r"[-_.]", s.lower()) if w]
    if len(words) > 1 and all(_SLUG_WORD.match(w) for w in words):
        return False                                   # a slug or file name: my-blog-post-2024, setup_v2.exe
    digits = sum(c.isdigit() for c in s)
    letters = sum(c.isalpha() for c in s)
    upper = sum(c.isupper() for c in s)
    mixed = digits >= 2 and letters >= 2 or (upper >= 2 and upper < letters)
    return mixed and _entropy(s) >= 3.3


def reduce_link(text):
    """Returns (reduced_url, host, removed). Raises LinkError."""
    if not isinstance(text, str):
        raise LinkError("Paste a link.")
    s = text.strip()
    if not s:
        raise LinkError("Paste a link.")
    if len(s) > 8192:
        raise LinkError("The link is too long.")
    s = re.sub(r"^hxxp", "http", s, flags=re.I).replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        s = "https://" + s
    try:
        parts = urllib.parse.urlsplit(s)
        port = parts.port
    except ValueError as exc:
        raise LinkError("This is not a valid link.") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise LinkError("Only http and https links can be checked.")
    removed = []
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        removed.append("login in the link (user:password@)")
    if parts.query:
        removed.append("parameters (?…)")
    if parts.fragment:
        removed.append("fragment (#…)")

    raw_host = (parts.hostname or "").rstrip(".")
    if not raw_host:
        raise LinkError("The link has no host name.")
    try:
        ip = ipaddress.ip_address(raw_host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.version != 4:
            raise LinkError("IPv6 addresses are not supported.")
        if not ip.is_global:
            raise LinkError("Private, local and reserved addresses are not checked.")
        host = str(ip)
    else:
        try:
            host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise LinkError("The host name is not valid.") from exc
        if not _HOST.match(host):
            raise LinkError("The host name is not valid.")
        if host.endswith((".local", ".localhost", ".internal", ".lan", ".home", ".arpa", ".invalid", ".test")) \
                or host.endswith((".prod", ".uat", ".zima")):
            raise LinkError("Local names are not checked.")
    netloc = host if port in (None, 80 if scheme == "http" else 443) else f"{host}:{port}"

    kept, cut = [], False
    segments = parts.path.split("/")[1:] if parts.path else []
    for i, seg in enumerate(segments):
        if secret_like(seg):
            removed.append(f"path from segment {i + 1} on (looks like a token or personal data)")
            cut = True
            break
        if re.search(r"[\s\"'<>\\^`{|}]", seg):
            removed.append(f"path from segment {i + 1} on (characters that do not belong in a link)")
            cut = True
            break
        kept.append(seg)
    path = "/" + "/".join(kept) + ("/" if cut and kept else "")
    url = f"{scheme}://{netloc}{path}"
    if len(url) > MAX_LEN:
        raise LinkError("The link is too long.")
    return url, host, removed
