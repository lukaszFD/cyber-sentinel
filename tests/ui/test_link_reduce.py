"""Unit tests for the link reduction of the ad-hoc link scan (#171)."""
import pytest

from link_reduce import LinkError, reduce_link, secret_like

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlMTIzNDU2"


@pytest.mark.parametrize("link, want", [
    ("https://example.com", "https://example.com/"),
    ("https://Example.COM/Path/Page.html", "https://example.com/Path/Page.html"),
    ("example.com/login", "https://example.com/login"),
    ("hxxps://evil[.]example[.]com/a", "https://evil.example.com/a"),
    ("https://example.com:443/a", "https://example.com/a"),
    ("http://example.com:8080/a", "http://example.com:8080/a"),
    ("https://example.com/blog/my-first-post-2024", "https://example.com/blog/my-first-post-2024"),
    ("https://example.com/files/setup_installer_v2.exe", "https://example.com/files/setup_installer_v2.exe"),
    ("http://93.184.216.34/x", "http://93.184.216.34/x"),
])
def test_kept(link, want):
    assert reduce_link(link)[0] == want


def test_everything_secret_is_cut():
    url, host, removed = reduce_link(f"https://user:pw@login.example.com/reset/{JWT}/next?token=abc#frag")
    assert (url, host) == ("https://login.example.com/reset/", "login.example.com")
    assert len(removed) == 4
    assert not any("abc" in r or "pw" in r or JWT in r for r in removed)


@pytest.mark.parametrize("segment", [
    JWT, "3f2504e0-4f89-11d3-9a0c-0305e82c3301", "a3f9c2b18e7d4f60aa12",
    "Xk9pQ2vL7mZr4TnB8wYc", "jan.kowalski@example.com", "dXNlcj1qYW4mZXhwPTE3MDA=", "abc%2Fdef",
])
def test_secret_like(segment):
    assert secret_like(segment)


@pytest.mark.parametrize("segment", ["login", "my-first-post-2024", "index.html", "setup_installer_v2.exe", "2024", "wp-admin"])
def test_not_secret(segment):
    assert not secret_like(segment)


@pytest.mark.parametrize("link", [
    "", "ftp://example.com/a", "javascript:alert(1)", "http://192.168.0.1/", "http://10.10.10.12:8200/",
    "http://127.0.0.1/", "https://pihole.prod/admin", "https://nas.local/", "http://[::1]/", "https://exa mple.com/",
])
def test_refused(link):
    with pytest.raises(LinkError):
        reduce_link(link)
