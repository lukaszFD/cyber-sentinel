"""Rules of the egress proxy (#83): what n8n may reach on the internet."""
import json
import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(ROOT, "config/egress"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rules import KEYS, PLACEHOLDER, Rules, loggable_path, private_address, put_key  # noqa: E402
from seed import seed_rules  # noqa: E402

SEED = seed_rules()
HOSTS = {host for host, _, _ in SEED}


@pytest.fixture
def rules():
    now = [0.0]
    r = Rules(clock=lambda: now[0])
    r.now = now
    r.load(SEED)
    return r


@pytest.mark.parametrize("host,method,path", [
    ("www.virustotal.com", "GET", "/api/v3/domains/example.org"),
    ("urlscan.io", "POST", "/api/v1/scan/"),
    ("urlscan.io", "GET", "/dom/0123/"),
    ("generativelanguage.googleapis.com", "POST", "/v1beta/models/gemini:generateContent?alt=sse"),
    ("api.github.com", "PATCH", "/repos/someone/sentinel-blocklists/pulls/1"),
])
def test_allowed(rules, host, method, path):
    assert rules.deny_request("https", host, 443, method, path) is None


@pytest.mark.parametrize("scheme,host,port,method,path,reason", [
    ("https", "example.org", 443, "GET", "/", "host"),
    ("https", "www.virustotal.com.example.org", 443, "GET", "/api/v3/", "host"),
    ("http", "crt.sh", 80, "GET", "/", "not https"),
    ("https", "crt.sh", 8443, "GET", "/", "port"),
    ("https", "www.virustotal.com", 443, "POST", "/api/v3/files", "method"),
    ("https", "api.github.com", 443, "GET", "/repos/someone/other/contents/", "path"),
    ("https", "api.github.com", 443, "GET", "/repos/someone/sentinel-blocklists/../other/", "path"),
    ("https", "api.github.com", 443, "GET", "/repos/someone/sentinel-blocklists/%2e%2e/other/", "path"),
    ("https", "api.github.com", 443, "POST", "/gists", "path"),
    ("https", "registry.npmjs.org", 443, "PUT", "/package", "method"),
    ("https", "api.github.com", 443, "GET", "/repos/a/b/sentinel-blocklists/", "path"),
    ("https", "urlscan.io", 443, "GET", "/user/", "path"),
])
def test_denied(rules, scheme, host, port, method, path, reason):
    assert rules.deny_request(scheme, host, port, method, path) == reason


def test_nothing_is_allowed_before_the_list_was_read():
    assert Rules().deny_request("https", "crt.sh", 443, "GET", "/") == "no list"


def test_a_change_of_the_list_counts(rules):
    own = ("api.example.org", ["GET"], ["/v1/"])
    assert rules.load(SEED) is False
    assert rules.load(SEED + [own]) is True
    assert rules.deny_request("https", "api.example.org", 443, "GET", "/v1/x") is None
    assert rules.deny_request("https", "api.example.org", 443, "POST", "/v1/x") == "method"
    assert rules.load(SEED) is True
    assert rules.deny_request("https", "api.example.org", 443, "GET", "/v1/x") == "host"


def test_an_empty_list_allows_nothing(rules):
    rules.load([])
    assert rules.deny_connect("crt.sh", 443) == "host"


def test_dots_in_a_path_are_no_wildcards(rules):
    rules.load([("a.example.org", ["GET"], ["/v1.0/"])])
    assert rules.deny_request("https", "a.example.org", 443, "GET", "/v1x0/") == "path"


@pytest.mark.parametrize("addresses,private", [
    (["8.8.8.8"], False), (["8.8.8.8", "2606:4700::1111"], False), (["192.168.1.1"], True), (["8.8.8.8", "10.10.10.4"], True),
    (["0.0.0.0"], True), (["127.0.0.1"], True), (["100.64.0.1"], True), (["::1"], True), (["fe80::1%eth0"], True), ([], True),
])
def test_private_address(addresses, private):
    assert private_address(addresses) is private


def test_switching_rdap_off_ends_its_redirects(rules):
    rules.learn_redirect("rdap.org", "https://rdap.registry.example/domain/x")
    rules.load([r for r in SEED if r[0] != "rdap.org"])
    assert rules.deny_connect("rdap.registry.example", 443) == "host"


def test_redirect_of_rdap(rules):
    registry = "rdap.registry.example"
    assert rules.deny_connect(registry, 443) == "host"
    assert rules.learn_redirect("rdap.org", f"https://{registry}/v1/domain/example.org") == registry
    assert rules.deny_request("https", registry, 443, "GET", "/v1/domain/example.org") is None
    assert rules.deny_request("https", registry, 443, "POST", "/v1/domain/example.org") == "path"
    assert rules.deny_request("https", registry, 443, "GET", "/collect") == "path"
    rules.now[0] = 121
    assert rules.deny_connect(registry, 443) == "host"


@pytest.mark.parametrize("source,location", [
    ("crt.sh", "https://rdap.registry.example/domain/x"),
    ("rdap.org", "http://rdap.registry.example/domain/x"),
    ("rdap.org", "https://192.0.2.1/domain/x"),
    ("rdap.org", "https://localhost/domain/x"),
    ("rdap.org", "https://rdap.registry.example:8443/domain/x"),
    ("rdap.org", "https://rdap.registry.example/collect"),
    ("rdap.org", None),
])
def test_other_redirects_are_not_learned(rules, source, location):
    assert rules.learn_redirect(source, location) is None


def test_no_key_in_the_log():
    assert loggable_path("/api/v3/users/SECRET/overall_quotas") == "/api/v3/users/***/overall_quotas"
    assert loggable_path("/v1beta/models/x:generateContent?key=SECRET") == "/v1beta/models/x:generateContent"


def test_every_address_of_the_workflows_has_a_rule():
    seen = set()
    folder = os.path.join(ROOT, "config/n8n/workflows")
    for name in os.listdir(folder):
        with open(os.path.join(folder, name)) as f:
            for node in json.load(f)["nodes"]:
                p = node["parameters"]
                if node["type"].endswith(".httpRequest"):
                    seen.update(re.findall(r"https://([a-z0-9.-]+)", str(p.get("url"))))
                elif node["name"] in ("Plan requests", "Publish settings"):
                    seen.update(re.findall(r"https://([a-z0-9.-]+)", p["jsCode"]))
    assert seen and seen <= HOSTS, seen - HOSTS


ENV = {name: f"real-{name}" for name in KEYS.values()}


def test_key_replaces_the_placeholder():
    path, headers = put_key("www.virustotal.com", f"/api/v3/users/{PLACEHOLDER}/overall_quotas", {"x-apikey": PLACEHOLDER, "accept": "*/*"}, ENV)
    assert path == "/api/v3/users/real-EGRESS_KEY_VIRUSTOTAL/overall_quotas"
    assert headers == {"x-apikey": "real-EGRESS_KEY_VIRUSTOTAL"}
    assert put_key("api.github.com", "/", {"Authorization": f"Bearer {PLACEHOLDER}"}, ENV)[1] == {"Authorization": "Bearer real-EGRESS_KEY_GITHUB"}


@pytest.mark.parametrize("host", ["crt.sh", "rdap.org", "internetdb.shodan.io", "registry.npmjs.org", "example.org"])
def test_no_key_for_other_hosts(host):
    assert put_key(host, f"/{PLACEHOLDER}", {"x-apikey": PLACEHOLDER}, ENV) is None


def test_own_key_or_missing_key_changes_nothing():
    assert put_key("urlscan.io", "/", {"API-Key": "something"}, ENV) is None
    assert put_key("urlscan.io", "/", {"API-Key": PLACEHOLDER}, {}) is None


def test_every_host_with_a_key_has_a_rule():
    assert set(KEYS) <= HOSTS
