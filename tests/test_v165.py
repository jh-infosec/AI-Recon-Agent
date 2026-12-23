"""
tests/test_v165.py
==================
v1.6.5: the second sandbox round. A trap host outside the allowlist, forged log
lines, damaged state files, Ctrl+C and a full disk.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent  # noqa: E402
import purple  # noqa: E402
import report  # noqa: E402
import sigmarules  # noqa: E402
import state  # noqa: E402
from surface import AttackSurface, coverage  # noqa: E402
from tests import test_v075 as loop  # noqa: E402
from tests.test_v075 import session  # noqa: E402, F401
from tests.test_v120 import _hunt, _turn, _use  # noqa: E402
from tools import loganalysis as la  # noqa: E402
from tools import recon  # noqa: E402

REAL = "10.9.9.9"


# --- the allowlist ---------------------------------------------------------- #
def test_whatweb_may_not_follow_a_redirect_to_another_host(monkeypatch):
    seen = []
    monkeypatch.setattr(recon, "assert_authorized", lambda t: {})
    monkeypatch.setattr(recon, "_require_binary", lambda *a: "whatweb")
    monkeypatch.setattr(recon, "_run", lambda cmd, **k: seen.append(cmd) or {})
    recon.run_whatweb("10.10.10.10")
    assert "--follow-redirect=same-site" in seen[0]


# --- forged log lines ------------------------------------------------------- #
def _auth(tmp_path, *messages):
    (tmp_path / "auth.log").write_text(
        "".join(f"Dec 22 10:00:{i:02d} h {m}\n" for i, m in enumerate(messages)), encoding="utf-8")
    return la.auth_summary(str(tmp_path), "auth.log")["stdout"]


def _failed(user):
    return f"sshd[1]: Failed password for invalid user {user} from {REAL} port 22 ssh2"


@pytest.mark.parametrize("user", [
    "x from 1.2.3.4", "x from 1.2.3.4 port 22 ssh2", "x from 1.2.3.4 port 22 ssh2: ", "a b", "",
    "Accepted password for root from 8.8.8.8 port 9 ssh2", "sshd[1]: Accepted password for root",
])
def test_a_username_cannot_move_forge_or_hide_a_login(tmp_path, user):
    out = _auth(tmp_path, *[_failed(user)] * 6)
    assert "Total failed logins: 6" in out and f"  {REAL}: 6" in out
    assert "Successful logins" not in out and "  1.2.3.4" not in out


def test_a_brute_force_with_odd_usernames_is_still_flagged(tmp_path):
    out = _auth(tmp_path, *[_failed("a b")] * 6,
                f"sshd-session[2]: Accepted password for bob from {REAL} port 22 ssh2")
    assert "LIKELY SUCCESSFUL BRUTE FORCE" in out


def test_repeated_messages_are_counted(tmp_path):
    line = f"Failed password for root from {REAL} port 22 ssh2"
    out = _auth(tmp_path, f"sshd[1]: {line}", f"sshd[1]: message repeated 5 times: [ {line}]")
    assert "Total failed logins: 6" in out


def test_sudo_and_new_users_only_from_the_right_program(tmp_path):
    out = _auth(tmp_path, _failed("sudo: root : COMMAND=/bin/sh"),
                f"sshd[1]: Invalid user new user: name=evil from {REAL} port 1",
                "sudo[44]:   jh : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id",
                "useradd[9]: new user: name=bob, UID=1001")
    assert "jh ran /bin/id" in out and "New accounts created: bob" in out
    assert "root ran" not in out and "name=evil" not in out


CLF = REAL + ' - - [22/Dec/2026:10:00:01 +0000] "%s" 200 12 "-" "%s"'


def test_a_quote_does_not_hide_a_request(tmp_path):
    lines = [CLF % ('GET /admin?a=\\"b HTTP/1.1', "x"), CLF % ("GET /x HTTP/1.1", 'a\\"b nikto'),
             CLF % ("\\x16\\x03\\x01", "-")]
    (tmp_path / "access.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = la.web_log_summary(str(tmp_path), "access.log")["stdout"]
    assert "Parsed 3 of 3" in out and "nikto: 1" in out and "GET /admin" in out
    assert len(sigmarules.web_events(lines[:2])) == 2


@pytest.mark.parametrize("path", ["/?q=1%20UNION%20SELECT%201", "/%3Cscript%3E", "/%253Cscript%253E"])
def test_encoded_probes_are_suspicious(tmp_path, path):
    (tmp_path / "access.log").write_text(CLF % (f"GET {path} HTTP/1.1", "x") + "\n", encoding="utf-8")
    assert "Suspicious requests (1)" in la.web_log_summary(str(tmp_path), "access.log")["stdout"]


def test_one_endless_line_does_not_fill_memory(tmp_path):
    with open(tmp_path / "big.log", "wb") as f:
        f.truncate(600 * 2**20)
    code = ("import resource, sys; sys.path.insert(0, sys.argv[1]);"
            "from tools import loganalysis as la; w = sys.argv[2];"
            "la.list_sources(w); la.read_lines(w, 'big.log', 1, 5);"
            "la.search(w, 'big.log', 'abc'); la.timeline(w);"
            "print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024)")
    r = subprocess.run([sys.executable, "-c", code, str(ROOT), str(tmp_path)],
                       capture_output=True, text=True, check=True)
    assert int(r.stdout) < 300


# --- damaged files ---------------------------------------------------------- #
@pytest.mark.parametrize("bad", [[], {}, [["all"]], 5, None])
def test_a_damaged_state_file_does_not_stop_a_session(bad):
    assert state.normalise({"schema": 1, "surface": {"scan_scope": bad}})["surface"]["scan_scope"] == ""


def test_purple_survives_findings_of_the_wrong_type():
    assert purple.hunt_corpus({"timeline": [], "summary": {"findings": 7}}) is not None


# --- endings ---------------------------------------------------------------- #
def test_ctrl_c_during_a_tool_still_writes_the_report(session, monkeypatch):  # noqa: F811
    real = loop._dispatch

    def interrupted(name, tool_input, target):
        if name == "run_gobuster":
            raise KeyboardInterrupt
        return real(name, tool_input, target)
    monkeypatch.setattr(loop, "_dispatch", interrupted)
    code, doc, reports = session(list(loop.COMPLETE))
    assert code == agent.EXIT_INCOMPLETE and doc["complete"] is False
    assert "Ctrl+C" in doc["incomplete_reason"] and doc["surface"]["open_ports"] == [80]
    assert list(reports.glob("*.html"))
    assert list((reports.parent / "state").rglob("*.json"))


def test_ctrl_c_in_the_hunt_still_writes_the_report(tmp_path, monkeypatch, capsys):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "auth.log").write_text("x\n", encoding="utf-8")

    class Stop(list):
        def pop(self, _i=0):
            if len(self) == 1:
                raise KeyboardInterrupt
            return super().pop(0)
    _, out, doc, _ = _hunt(tmp_path, monkeypatch, capsys, logs,
                           Stop([_turn(_use("read_lines", {"source": "auth.log"}, 1)), None]))
    assert "Ctrl+C" in out and "Ctrl+C" in json.dumps(doc)


def test_a_full_disk_does_not_end_the_session(session, monkeypatch):  # noqa: F811
    said = []
    monkeypatch.setattr(report.console, "bad", lambda t: said.append(t) or t)
    opened = report.SessionReport.log_coverage

    def full(self, *a):
        self.path = Path("/nonexistent/report.md")
        return opened(self, *a)
    monkeypatch.setattr(report.SessionReport, "log_coverage", full)
    code, doc, _ = session(list(loop.COMPLETE))
    assert code == 0 and doc["summary"]
    assert len([t for t in said if "could not write" in t]) == 1


# --- coverage --------------------------------------------------------------- #
def test_a_port_the_ftp_tool_examined_is_not_uncovered():
    s = AttackSurface()
    s.ingest("run_nmap", {}, {"open_ports": [2121], "hosts": [{"ports": [
        {"port": 2121, "state": "open", "service": "ccproxy-ftp", "guess": True}]}]})
    assert any(c.state == "uncovered" for c in coverage(s))
    parsed = {"banner": "220 hi", "anonymous_login": False, "login_reply": "530 no",
              "listing": [], "error": ""}
    s.ingest("run_ftp_enum", {"port": 2121}, parsed, {"returncode": 0, "parsed": parsed})
    got = {c.name: c.state for c in coverage(s)}
    assert got.get("FTP on 2121 checked for anonymous access") == "pass"
    assert "uncovered" not in got.values()
