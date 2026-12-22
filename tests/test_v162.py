"""
tests/test_v162.py
==================
v1.6.2: a finish the gate returns is kept until a better one arrives. From
THM Attacktive Directory (tests/fixtures/thm-attacktive-20261222), the first
live run where the gate returned one, which then ended with no summary.
"""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent  # noqa: E402
import console  # noqa: E402
import state  # noqa: E402
from surface import AttackSurface, coverage, coverage_summary  # noqa: E402
from tests import test_v075 as loop  # noqa: E402
from tests.test_v120 import _hunt  # noqa: E402

RUN = (ROOT / "tests" / "fixtures" / "thm-attacktive-20261222" / "run-v1.6.1.txt")
VHOST = "Virtual hosts fuzzed for box.htb"


def _quiet(*blocks):
    t = loop._turn(*blocks)
    t.stop_reason = "end_turn"
    return t


def _early():
    """Up to a finish that skips the vhost fuzz, then the fuzz itself."""
    return [
        loop._turn(loop._use("run_nmap")),
        loop._turn(loop._use("run_whatweb", {"port": 80}), loop._use("run_gobuster", {"port": 80})),
        loop._turn(loop._finish()),
        loop._turn(loop._use("run_ffuf", {"mode": "vhost", "domain": "box.htb", "port": 80})),
    ]


def test_the_live_run_lost_its_summary():
    text = RUN.read_text(encoding="utf-8")
    assert "finish_session returned: 2 step(s)" in text
    assert "report has no summary" in text


def test_going_quiet_after_a_return_is_asked_once_and_completes(session):
    code, doc, _ = session(_early() + [_quiet(), loop._turn(loop._finish())])
    assert code == 0 and doc["complete"] is True
    assert doc["summary"]["summary"] == loop.SUMMARY


def test_the_returned_summary_is_used_if_no_other_comes(session):
    code, doc, reports = session(_early() + [_quiet(), _quiet()])
    assert code == agent.EXIT_INCOMPLETE and doc["complete"] is False
    assert loop.SUMMARY in doc["summary"]["summary"]
    assert VHOST in doc["summary"]["summary"]          # says what it predates
    assert doc["summary"]["study_pointers"]
    md = next(reports.glob("*.md")).read_text(encoding="utf-8")
    assert loop.SUMMARY in md and "were never produced" not in md


def test_an_api_failure_after_a_return_keeps_it_too(session):
    # The fake client runs out of turns, which raises like a failed call.
    code, doc, _ = session(_early())
    assert code == agent.EXIT_ERROR
    assert loop.SUMMARY in doc["summary"]["summary"]


def test_a_better_second_summary_wins(session):
    better = loop._use("finish_session", {
        "summary": ("Second version, written after the vhost fuzz ran and found nothing "
                    "beyond the default site on port 80."),
        "study_pointers": [{"topic": "Virtual hosts", "mitre": "T1595", "module": "x"}]})
    code, doc, _ = session(_early() + [loop._turn(better)])
    assert code == 0 and doc["summary"]["summary"].startswith("Second version")


def test_with_nothing_held_it_still_says_there_is_no_summary(session):
    code, doc, _ = session([loop._turn(loop._use("run_nmap")), _quiet(), _quiet()])
    assert code == agent.EXIT_INCOMPLETE and not doc["summary"]


def test_an_empty_message_is_never_sent_back(monkeypatch, session):
    """The API refuses an assistant message with no content."""
    sent = []
    real = agent.caching.with_cache_breakpoint

    def spy(msgs):
        sent.append([(m["role"], bool(m["content"])) for m in msgs])
        return real(msgs)
    monkeypatch.setattr(agent.caching, "with_cache_breakpoint", spy)
    monkeypatch.setattr(loop.FakeClient, "__init__", _calling_client)
    session(_early() + [_quiet(), loop._turn(loop._finish())])
    assert sent and all(ok for msgs in sent for _, ok in msgs)


def _calling_client(self, turns):
    self.turns = list(turns)
    self.messages = SimpleNamespace(create=lambda **kw: self.turns.pop(0))


def test_the_hunt_keeps_returned_findings(tmp_path, monkeypatch, capsys):
    ws = tmp_path / "logs"
    ws.mkdir()
    (ws / "auth.log").write_text("Oct 27 10:00:00 vm sshd[1]: Failed password for root "
                                 "from 10.0.0.5 port 1 ssh2\n")
    finish = {"summary": ("One host failed one login over SSH, which is not an attack by itself "
                          "and needs no action."),
              "findings": [{"title": "Failed login", "severity": "low", "mitre": "T1110",
                            "evidence": "a summary, not a log line", "explanation": "x",
                            "recommendation": "y"}]}

    def use(name, inp, n):
        return SimpleNamespace(type="tool_use", id=f"h{n}", name=name, input=inp)

    def turn(*b, stop="tool_use"):
        return SimpleNamespace(content=list(b), stop_reason=stop, usage=SimpleNamespace(
            input_tokens=1, output_tokens=1))
    turns = [turn(use("auth_summary", {"source": "auth.log"}, 1)),
             turn(use("finish_hunt", finish, 2)),
             turn(stop="end_turn"), turn(stop="end_turn")]
    requests, out, doc, _ = _hunt(tmp_path, monkeypatch, capsys, ws, turns)
    assert len(requests) == 4 and "asking for it" in out
    assert "Failed login" in str(doc) and finish["summary"] in out


# --------------------------------------------------------------------------- #
# the smaller fixes
# --------------------------------------------------------------------------- #
def _dc():
    ports = [(135, "msrpc"), (49664, "msrpc"), (49673, "ncacn_http"), (593, "ncacn_http")]
    return {"hosts": [{"ports": [{"port": p, "state": "open", "service": s} for p, s in ports]}]}


def test_high_rpc_over_http_is_part_of_rpc():
    s = AttackSurface()
    s.ingest("run_nmap", {}, _dc())
    assert coverage_summary(coverage(s))["uncovered"] == [
        "Service on port 135 examined", "Service on port 593 examined"]


def test_filtered_ports_are_remembered():
    s = AttackSurface()
    s.ingest("run_nmap", {}, {**_dc(), "scope": "all", "filtered_ports": [9090]})
    snap = state.normalise({"surface": s.summary()})
    assert snap["surface"]["filtered_ports"] == [9090]
    assert "filtered then (no answer): 9090" in state.kickoff_summary(snap)


@pytest.mark.parametrize("n,cut", [(26, False), (80, True)])
def test_the_console_shows_every_port_of_a_normal_host(n, cut):
    parsed = {"hosts": [{"ports": [{"port": p, "state": "open"} for p in range(1, n + 1)]}]}
    lines = console.highlights("run_nmap", parsed)
    assert any("more (full detail" in x for x in lines) is cut
    if not cut:
        assert len(lines) == n
