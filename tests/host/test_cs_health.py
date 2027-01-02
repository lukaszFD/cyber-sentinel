"""config/restart/cs_health.py: what the host reports about its SSD and backup (#229)."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

SRC = Path(__file__).resolve().parents[2] / "config/restart/cs_health.py"
spec = importlib.util.spec_from_file_location("cs_health", SRC)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)


def answer(passed, used):
    return lambda *a, **k: SimpleNamespace(stdout=json.dumps(
        {"smart_status": {"passed": passed}, "nvme_smart_health_information_log": {"percentage_used": used}}))


def test_ssd(monkeypatch):
    monkeypatch.setattr(h.glob, "glob", lambda p: ["/dev/nvme0n1"])
    assert h.smart(answer(True, 3)) == (100, 3)
    assert h.smart(answer(False, 90)) == (0, 90)


def test_no_smartctl(monkeypatch):
    def missing(*a, **k):
        raise FileNotFoundError
    monkeypatch.setattr(h.glob, "glob", lambda p: ["/dev/nvme0n1"])
    assert h.smart(missing) == (None, None)


def test_backup(tmp_path):
    status, timer = tmp_path / "status", tmp_path / "timer"
    assert h.backup(status, timer) is None      # a machine without backups
    timer.touch()
    assert h.backup(status, timer) == 0         # never succeeded
    status.write_text("last_ok=1798900000\nset=a\n")
    assert h.backup(status, timer) == 1798900000


def test_updates(tmp_path):
    state, day = tmp_path / "x/updates.json", 86400

    def policy(installed, candidate):
        text = f"docker-ce:\n  Installed: {installed}\n  Candidate: {candidate}\n  Version table:\n     {candidate} 500\nvault:\n  Installed: (none)\n  Candidate: 2\n"
        return lambda *a, **k: SimpleNamespace(stdout=text)
    assert h.updates(state, 100 * day, policy("1", "1")) == 0
    assert h.updates(state, 100 * day, policy("1", "2")) == 0
    assert h.updates(state, 110 * day, policy("1", "3")) == 10    # a newer one does not start again
    assert h.updates(state, 111 * day, policy("3", "3")) == 0
    assert h.updates(state, 112 * day, policy("3", "4")) == 0
    assert h.updates(state, 112 * day, policy("(none)", "4")) is None
