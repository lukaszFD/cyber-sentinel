"""sandbox_log_processor: url records, DNS shaping and the resumable follower (#59)."""
import json
import os

import pytest

import sandbox_log_processor as sp

NAV = [["Sec-Fetch-Mode", "navigate"], ["Sec-Fetch-Dest", "document"]]


# ---- url_record / is_navigation ---------------------------------------------

def rec(**kw):
    return json.dumps(kw)


@pytest.mark.parametrize("event", ["http", "error"])
def test_navigation_from_headers_for_http_and_error(event):
    # v2.5.0 fix: a page whose server failed ("error") is still a navigation
    r = sp.url_record(rec(event=event, url="https://phish.example/", req_headers=NAV))
    assert r["is_navigation"] is True
    assert r["event"] == event


def test_header_names_and_values_are_case_insensitive():
    hdrs = [["sec-fetch-mode", "NAVIGATE"], ["SEC-FETCH-DEST", "Document"]]
    assert sp.url_record(rec(event="http", req_headers=hdrs))["is_navigation"] is True


@pytest.mark.parametrize("hdrs", [
    [["Sec-Fetch-Mode", "navigate"], ["Sec-Fetch-Dest", "iframe"]],   # sub-frame
    [["Sec-Fetch-Mode", "cors"], ["Sec-Fetch-Dest", "empty"]],        # XHR / fetch
    [["Sec-Fetch-Mode", "navigate"]],                                 # dest missing
    [],
    None,
    "not a list",
    [["only-one-element"]],
])
def test_not_navigation(hdrs):
    assert sp.url_record(rec(event="http", req_headers=hdrs))["is_navigation"] is False


@pytest.mark.parametrize("line", [
    "", "{", "not json", "[]", '"string"', "42", json.dumps({"url": "https://x.example/"})])
def test_malformed_or_without_event_is_dropped(line):
    assert sp.url_record(line) is None


# ---- DnsShaper -----------------------------------------------------------------

def test_dns_shaper_uses_the_dns_parser():
    shape = sp.DnsShaper()
    line = "Nov 17 10:00:01 dnsmasq[1]: UDP 7 10.20.0.3/1 query[A] phish.example from 10.20.0.3"
    d = shape(line)
    assert {k: d[k] for k in ("query_type", "record_type", "domain", "client", "answer")} == {
        "query_type": "query", "record_type": "A", "domain": "phish.example", "client": "10.20.0.3", "answer": None}
    assert d["ts"].endswith("+00:00")
    assert shape("garbage") is None


# ---- Follower ------------------------------------------------------------------

def write(path, text, mode="a"):
    with open(path, mode, encoding="utf-8") as f:
        f.write(text)


def test_fresh_start_reads_from_the_beginning(tmp_path):
    log = tmp_path / "urls.jsonl"
    write(log, "a\nb\n", "w")
    f = sp.Follower("urls", str(log))
    assert f.start(None)
    lines, switched = f.read(10)
    assert lines == ["a\n", "b\n"] and switched is False
    assert f.position() == (os.stat(log).st_ino, 4)


def test_resume_from_saved_position(tmp_path):
    log = tmp_path / "urls.jsonl"
    write(log, "a\nb\nc\n", "w")
    f = sp.Follower("urls", str(log))
    assert f.start((os.stat(log).st_ino, 2))
    assert f.read(10)[0] == ["b\n", "c\n"]


def test_incomplete_line_is_read_again_later(tmp_path):
    log = tmp_path / "urls.jsonl"
    write(log, "full\nhal", "w")
    f = sp.Follower("urls", str(log))
    f.start(None)
    assert f.read(10)[0] == ["full\n"]
    assert f.read(10) == ([], False)
    write(log, "f\n")
    assert f.read(10)[0] == ["half\n"]


def test_rotation_while_running_switches_to_the_new_file(tmp_path):
    log = tmp_path / "urls.jsonl"
    write(log, "old 1\n", "w")
    f = sp.Follower("urls", str(log))
    f.start(None)
    assert f.read(10)[0] == ["old 1\n"]
    write(log, "old 2\n")
    os.rename(log, tmp_path / "urls.jsonl.2026-12-09")
    write(log, "new 1\n", "w")
    assert f.read(10)[0] == ["old 2\n"]       # rest of the old file first
    assert f.read(10) == ([], True)           # EOF of old file -> switched
    assert f.read(10)[0] == ["new 1\n"]


def test_restart_after_rotation_finishes_the_rotated_file_first(tmp_path):
    log = tmp_path / "urls.jsonl"
    write(log, "old 1\nold 2\n", "w")
    saved = (os.stat(log).st_ino, len("old 1\n"))   # stored before the restart
    os.rename(log, tmp_path / "urls.jsonl.2026-12-09")
    write(log, "new 1\n", "w")
    f = sp.Follower("urls", str(log))
    assert f.start(saved)
    assert f.read(10)[0] == ["old 2\n"]
    assert f.read(10) == ([], True)
    assert f.read(10)[0] == ["new 1\n"]


def test_saved_file_gone_reads_current_from_start(tmp_path):
    log = tmp_path / "urls.jsonl"
    write(log, "x\n", "w")
    f = sp.Follower("urls", str(log))
    assert f.start((999999999, 123))
    assert f.read(10)[0] == ["x\n"]


def test_truncation_restarts_at_zero(tmp_path):
    log = tmp_path / "urls.jsonl"
    write(log, "a long first line\n", "w")
    f = sp.Follower("urls", str(log))
    f.start(None)
    f.read(10)
    write(log, "z\n", "w")
    assert f.read(10) == ([], True)
    assert f.read(10)[0] == ["z\n"]


def test_over_long_line_is_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(sp, "MAX_LINE", 10)
    log = tmp_path / "urls.jsonl"
    write(log, "short\n" + "x" * 50 + "\nnext\n", "w")
    f = sp.Follower("urls", str(log))
    f.start(None)
    lines = []
    for _ in range(10):
        got, _ = f.read(10)
        lines += got
    assert lines[0] == "short\n" and lines[-1] == "next\n"
    assert not any(len(l) > 11 for l in lines)


def test_missing_file_does_not_start(tmp_path):
    assert sp.Follower("urls", str(tmp_path / "urls.jsonl")).start(None) is False
