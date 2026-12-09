"""dns_log_processor: Pi-hole log line parser and the log follower (#58)."""
import os

import pytest

import log_processor as lp

P = "Nov 17 10:00:01 dnsmasq[193]: "


@pytest.fixture
def parser():
    return lp.Parser()


def row(r):
    """Drop the timestamp (time of reading) for comparisons."""
    assert r is not None
    return r[1:]


# ---- query / answer lines, Pi-hole v6 with extraLogging -------------------

def test_query_udp(parser):
    r = parser.parse(P + "UDP 4711 192.168.0.10/53123 query[A] example.com from 192.168.0.10")
    assert row(r) == ("query", "A", "example.com", "192.168.0.10", None)


def test_reply_takes_client_and_type_from_its_query(parser):
    parser.parse(P + "UDP 4711 192.168.0.10/53123 query[AAAA] example.com from 192.168.0.10")
    r = parser.parse(P + "UDP 4711 192.168.0.10/53123 reply example.com is 2606:2800:220:1::1")
    assert row(r) == ("reply", "AAAA", "example.com", "192.168.0.10", "2606:2800:220:1::1")


def test_tcp_prefix(parser):
    r = parser.parse(P + "TCP 12 192.168.0.20/40000 query[MX] mail.example.org from 192.168.0.20")
    assert row(r) == ("query", "MX", "mail.example.org", "192.168.0.20", None)


def test_cached(parser):
    parser.parse(P + "UDP 5 192.168.0.11/5000 query[A] example.org from 192.168.0.11")
    r = parser.parse(P + "UDP 5 192.168.0.11/5000 cached example.org is 93.184.216.34")
    assert row(r) == ("cached", "A", "example.org", "192.168.0.11", "93.184.216.34")


def test_cached_stale_is_cached(parser):
    r = parser.parse(P + "UDP 6 192.168.0.11/5000 cached-stale example.org is 93.184.216.34")
    assert row(r)[0] == "cached"


@pytest.mark.parametrize("action", ["gravity blocked", "exactly denied", "regex denied", "regex blacklisted"])
def test_blocked(parser, action):
    parser.parse(P + "UDP 7 192.168.0.12/5000 query[A] ads.example.net from 192.168.0.12")
    r = parser.parse(P + f"UDP 7 192.168.0.12/5000 {action} ads.example.net is 0.0.0.0")
    assert row(r) == ("blocked", "A", "ads.example.net", "192.168.0.12", "0.0.0.0")


@pytest.mark.parametrize("action", ["config", "/etc/hosts", "special domain", "DHCP"])
def test_other_answers_are_skipped(parser, action):
    assert parser.parse(P + f"UDP 8 192.168.0.13/5000 {action} local.lan is 192.168.0.1") is None


def test_idn_punycode_domain(parser):
    r = parser.parse(P + "UDP 9 192.168.0.10/1 query[A] xn--bcher-kva.example from 192.168.0.10")
    assert row(r)[2] == "xn--bcher-kva.example"


# ---- older / plainer formats -------------------------------------------------

def test_dnsmasq_extra_without_protocol_word(parser):
    r = parser.parse(P + "4711 192.168.0.10/53123 query[A] example.com from 192.168.0.10")
    assert row(r) == ("query", "A", "example.com", "192.168.0.10", None)


def test_without_extra_logging_answer_has_no_client(parser):
    assert row(parser.parse(P + "query[A] example.com from 192.168.0.10"))[3] == "192.168.0.10"
    r = parser.parse(P + "reply example.com is 93.184.216.34")
    assert row(r) == ("reply", "A", "example.com", "N/A", "93.184.216.34")


@pytest.mark.parametrize("value,rtype", [
    ("93.184.216.34", "A"), ("2606:2800:220:1::1", "AAAA"), ("NXDOMAIN", "N/A"), ("<CNAME>", "OTHER")])
def test_record_type_inferred_from_answer(parser, value, rtype):
    r = parser.parse(P + f"UDP 99 192.168.0.10/1 reply unseen.example is {value}")
    assert row(r)[1] == rtype
    assert row(r)[3] == "192.168.0.10"     # client from the line itself


# ---- skip list, garbage ------------------------------------------------------

@pytest.mark.parametrize("client", ["127.0.0.1", "::1"])
def test_pihole_own_queries_skipped_with_their_answers(parser, client):
    assert parser.parse(P + f"UDP 30 {client}/1 query[A] pi.hole from {client}") is None
    assert parser.parse(P + f"UDP 30 {client}/1 reply pi.hole is 127.0.0.1") is None


@pytest.mark.parametrize("line", [
    "",
    "\n",
    "garbage without the dnsmasq prefix",
    P,
    P + "UDP 4711 192.168.0.10/531",                     # truncated mid-line
    P + "UDP 4711 192.168.0.10/53123 query[A]",           # truncated query
    P + "UDP 4711 192.168.0.10/53123 reply example.com",  # answer without value
])
def test_empty_and_truncated_lines(parser, line):
    assert parser.parse(line) is None


def test_columns_are_capped(parser):
    long_type = "X" * 40
    r = parser.parse(P + f"UDP 1 192.168.0.10/1 query[{long_type}] a.example from 192.168.0.10")
    assert len(row(r)[1]) == lp.RT_LEN


def test_query_cache_is_bounded(parser, monkeypatch):
    monkeypatch.setattr(lp, "QUERY_CACHE_SIZE", 3)
    for i in range(10):
        parser.parse(P + f"UDP {i} 192.168.0.10/1 query[A] d{i}.example from 192.168.0.10")
    assert list(parser.queries) == ["7", "8", "9"]


# ---- LogFollower: rotation and truncation ---------------------------------

@pytest.fixture
def no_sleep(monkeypatch):
    monkeypatch.setattr(lp.time, "sleep", lambda s: None)


def take(gen, n, limit=50):
    """Next n real lines from the follower (skips the None 'nothing new' ticks)."""
    out = []
    for _ in range(limit):
        v = next(gen)
        if v is not None:
            out.append(v)
            if len(out) == n:
                return out
    return out


def test_follower_starts_at_end_then_reads_new_lines(tmp_path, no_sleep):
    log = tmp_path / "pihole.log"
    log.write_text("old line\n")
    gen = lp.LogFollower(str(log)).lines(lambda: False)
    assert next(gen) is None                  # nothing new: old content skipped
    with open(log, "a") as f:
        f.write("new 1\nnew 2\n")
    assert take(gen, 2) == ["new 1\n", "new 2\n"]


def test_follower_waits_for_a_complete_line(tmp_path, no_sleep):
    log = tmp_path / "pihole.log"
    log.write_text("")
    gen = lp.LogFollower(str(log)).lines(lambda: False)
    next(gen)
    with open(log, "a") as f:
        f.write("half")
    assert take(gen, 1, limit=5) == []        # incomplete line is not yielded
    with open(log, "a") as f:
        f.write(" done\n")
    assert take(gen, 1) == ["half done\n"]


def test_follower_reopens_after_rotation(tmp_path, no_sleep):
    log = tmp_path / "pihole.log"
    log.write_text("")
    gen = lp.LogFollower(str(log)).lines(lambda: False)
    next(gen)
    with open(log, "a") as f:
        f.write("before rotation\n")
    os.rename(log, tmp_path / "pihole.log.1")
    log.write_text("after rotation 1\nafter rotation 2\n")
    assert take(gen, 3) == ["before rotation\n", "after rotation 1\n", "after rotation 2\n"]


def test_follower_rereads_after_truncation(tmp_path, no_sleep):
    log = tmp_path / "pihole.log"
    log.write_text("")
    gen = lp.LogFollower(str(log)).lines(lambda: False)
    next(gen)
    with open(log, "a") as f:
        f.write("a fairly long line before copytruncate\n")
    assert take(gen, 1) == ["a fairly long line before copytruncate\n"]
    with open(log, "w") as f:                 # logrotate copytruncate
        f.write("x\n")
    assert take(gen, 1) == ["x\n"]


def test_follower_waits_for_missing_file(tmp_path, no_sleep):
    log = tmp_path / "pihole.log"
    gen = lp.LogFollower(str(log)).lines(lambda: False)
    assert next(gen) is None                  # file missing: waiting
    log.write_text("")
    with open(log, "a") as f:
        pass
    assert take(gen, 1, limit=5) == []
