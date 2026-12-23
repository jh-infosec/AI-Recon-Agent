"""
tests/test_v1101.py
===================
v1.10.1: a session that failed or was stopped must not cost you what the one
before it finished. Until now a rejected API key was enough to do that.
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent  # noqa: E402
import apiclient  # noqa: E402
import menu  # noqa: E402
import state  # noqa: E402
from tests import test_v075 as loop  # noqa: E402
from tests.test_v075 import session  # noqa: E402,F401

NOW = datetime(2026, 12, 23, 21, 0, tzinfo=timezone.utc)
HOST = "10.10.10.10"
FULL = {"scanned": True, "open_ports": [80, 445], "web_ports": [80], "enum_outcome": {"80": "ok"},
        "fingerprint_outcome": {"80": "ok"}, "smb_outcome": "ok", "service_outcome": {"share:Data": "ok"}}
CALLS = [{"tool": "run_gobuster", "input": {"port": 80}}, {"tool": "run_whatweb", "input": {"port": 80}}]


@pytest.fixture
def save(tmp_path, monkeypatch):
    def at(when, surface, calls):
        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return when
        monkeypatch.setattr(state, "datetime", Clock)
        state.save_snapshot(HOST, "thm", surface, {}, calls, tmp_path)
    return at


def test_a_session_where_nothing_ran_is_passed_over(save, tmp_path):
    save(NOW, FULL, CALLS)
    save(NOW + timedelta(minutes=5), {"scanned": False}, [])
    got = state.load_latest(HOST, tmp_path)
    assert got["surface"]["open_ports"] == [80, 445] and got["actions"]["enum_outcome"]


def test_a_stopped_session_keeps_what_was_finished_before(save, tmp_path):
    save(NOW, FULL, CALLS)
    save(NOW + timedelta(hours=1), {"scanned": True, "open_ports": [80], "smb_outcome": "denied"},
         [{"tool": "run_nmap", "input": {}}])
    got = state.load_latest(HOST, tmp_path)
    assert got["surface"]["open_ports"] == [80]              # what is open: the newest scan only
    assert got["actions"]["enum_outcome"] and got["actions"]["service_outcome"] == {"share:Data": "ok"}
    assert got["actions"]["smb_outcome"] == "denied"         # the newer answer wins


def test_work_from_days_ago_is_not_added(save, tmp_path):
    save(NOW, FULL, CALLS)
    save(NOW + timedelta(days=2), {"scanned": True, "open_ports": [80]}, [{"tool": "run_nmap", "input": {}}])
    assert not state.load_latest(HOST, tmp_path)["actions"]["enum_outcome"]


class _Refuses:
    """A client whose every call fails the way the SDK does."""

    def __init__(self, name):
        self.messages, self.error = self, type(name, (Exception,), {})

    def create(self, **_kw):
        raise self.error("no")


@pytest.mark.parametrize("error, code", [("AuthenticationError", 4), ("ValueError", 1)])
def test_failing_before_anything_ran_saves_nothing(session, error, code, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(loop, "FakeClient", lambda _turns: _Refuses(error))
    with pytest.raises(StopIteration) as e:          # the fixture looks for a report; there is none
        session([])
    assert e.traceback[-1].frame.f_locals["code"] == code
    assert not [p for p in tmp_path.rglob("*") if p.is_file()]


def test_the_menu_forgets_a_rejected_key(monkeypatch, capsys):
    monkeypatch.setenv(apiclient.KEY_VAR, "sk-ant-api03-wrong")
    menu.after(agent.EXIT_KEY, "recon", set())
    assert not menu.have_key() and "ask for a new one" in capsys.readouterr().out
