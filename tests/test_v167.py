"""
tests/test_v167.py
==================
v1.6.7: the fourth sandbox round. A whole engagement with a known answer key,
HTTPS with self-signed certificates, and logs as they really sit in /var/log.
"""

import bz2
import gzip
import json
import lzma
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent  # noqa: E402
import purple  # noqa: E402
import report  # noqa: E402
import state  # noqa: E402
from tests import test_v075 as loop  # noqa: E402
from tests.test_v075 import session  # noqa: E402, F401
from tools import loganalysis as la  # noqa: E402
from tools import recon  # noqa: E402

LINES = "".join(f"Dec 22 10:00:0{i} h sshd[1]: Failed password for root from 10.9.9.9 port 22 ssh2\n"
                for i in range(6))


# --- one address is not another --------------------------------------------- #
@pytest.mark.parametrize("line,yes", [
    ("10.10.10.5 - - x", True), ("from 10.10.10.5 port 22", True), ("SRC=10.10.10.5 DST=x", True),
    ("seen 10.10.10.5.", True), ("10.10.10.50 - - x", False), ("110.10.10.5 - -", False),
    ("10.10.10.5.7", False)])
def test_an_address_is_matched_whole(line, yes):
    assert purple._names_ip(line, "10.10.10.5") is yes


def test_purple_and_timeline_leave_the_neighbour_out(tmp_path):
    ours = '10.10.10.5 - - [22/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "WhatWeb/0.5"'
    text = ours + "\n" + ours.replace("10.10.10.5 ", "10.10.10.50 ")
    hunt = {"timeline": [{"type": "tool", "stdout": text}]}
    step = {"step": 1, "tool": "run_whatweb", "command": "whatweb http://x/"}
    assert purple.step_candidates(step, hunt, "10.10.10.5") == [ours]
    assert purple.evidence_lines(hunt, "10.10.10.5", [step]) == [ours]
    (tmp_path / "access.log").write_text(text + "\n")
    assert la.timeline(str(tmp_path), contains="10.10.10.5")["parsed"]["matched"] == 1


# --- logs as they really are ------------------------------------------------ #
@pytest.mark.parametrize("name,data", [
    ("auth.log.1", LINES.encode()), ("auth.log-20261222", LINES.encode()),
    ("auth.log.2.gz", gzip.compress(LINES.encode())), ("auth.log.3.xz", lzma.compress(LINES.encode())),
    ("auth.log.4.bz2", bz2.compress(LINES.encode())), ("win.log", LINES.encode("utf-16")),
    ("bom.log", b"\xef\xbb\xbf" + LINES.encode()),
])
def test_rotated_compressed_and_windows_logs_are_read(tmp_path, name, data):
    (tmp_path / name).write_bytes(data)
    w = str(tmp_path)
    assert f"{name}\t" in la.list_sources(w)["stdout"]
    assert "Total failed logins: 6" in la.auth_summary(w, name)["stdout"]
    assert la.search(w, name, "Failed")["stdout"].count("Failed") == 6
    assert la.timeline(w)["parsed"]["matched"] == 6


def test_a_damaged_log_says_so(tmp_path):
    (tmp_path / "a.gz").write_bytes(gzip.compress(LINES.encode())[:60])
    assert "DAMAGED" in la.auth_summary(str(tmp_path), "a.gz")["stdout"]


def test_a_file_that_is_not_text_is_refused_by_name_and_does_not_stop_the_rest(tmp_path):
    (tmp_path / "j.log").write_bytes(b"LPKSHHRH" + b"\0" * 100)
    (tmp_path / "auth.log").write_text(LINES)
    w = str(tmp_path)
    with pytest.raises(la.LogSourceError, match="journalctl"):
        la.auth_summary(w, "j.log")
    assert "journalctl" in la.list_sources(w)["stdout"]
    tl = la.timeline(w)
    assert tl["parsed"]["matched"] == 6 and "journalctl" in tl["stdout"]


def test_a_file_with_no_auth_lines_is_not_an_all_clear(tmp_path):
    (tmp_path / "x.log").write_text("hello\nworld\n")
    (tmp_path / "auth.log").write_text("Dec 22 10:00:00 h CRON[1]: pam_unix(cron:session): opened\n")
    assert "NOT AN AUTH LOG" in la.auth_summary(str(tmp_path), "x.log")["stdout"]
    assert "NOT AN AUTH LOG" not in la.auth_summary(str(tmp_path), "auth.log")["stdout"]


def test_repeats_do_not_crowd_out_other_suspicious_requests(tmp_path):
    row = '{} - - [22/Dec/2026:10:00:01 +0000] "GET {} HTTP/1.1" 200 1 "-" "{}"\n'
    (tmp_path / "a.log").write_text(row.format("10.0.0.1", "/admin", "x") * 80
                                    + row.format("10.0.0.2", "/.git/HEAD", "ai-recon-agent (study tool)"))
    out = la.web_log_summary(str(tmp_path), "a.log")["stdout"]
    assert "(x80)" in out and "10.0.0.2 GET /.git/HEAD" in out
    assert "ai-recon-agent: 1 request(s)" in out


# --- reaching the target and nothing else ----------------------------------- #
def test_gobuster_accepts_a_self_signed_certificate(monkeypatch):
    seen = []
    monkeypatch.setattr(recon, "assert_authorized", lambda t: {})
    monkeypatch.setattr(recon, "_require_binary", lambda *a: "gobuster")
    monkeypatch.setattr(recon, "resolve_wordlist", lambda w: Path("/w"))
    monkeypatch.setattr(recon, "_run", lambda cmd, **k: seen.append(cmd) or {"stdout": ""})
    recon.run_gobuster("10.10.10.10", port=443, https=True)
    recon.run_gobuster("10.10.10.10")
    assert "-k" in seen[0] and "-k" not in seen[1]


def test_tools_get_no_proxy_and_no_api_key(monkeypatch):
    for k in ("HTTPS_PROXY", "http_proxy", "ALL_PROXY", "ANTHROPIC_API_KEY"):
        monkeypatch.setenv(k, "http://127.0.0.1:9")
    r = recon._run([sys.executable, "-c", "import json, os; print(json.dumps(list(os.environ)))"])
    names = json.loads(r["stdout"])
    assert not {"HTTPS_PROXY", "http_proxy", "ALL_PROXY", "ANTHROPIC_API_KEY"} & set(names)
    assert "PATH" in names and os.environ["HTTPS_PROXY"]


def test_results_from_the_target_are_labelled(session, monkeypatch):  # noqa: F811
    sent = []
    real = json.dumps
    monkeypatch.setattr(agent.json, "dumps", lambda o, **k: (sent.append(o), real(o, **k))[1])
    session(list(loop.COMPLETE))
    results = [o for o in sent if isinstance(o, dict) and "timed_out" in o and "returncode" in o
               and "command" not in o]
    assert results and all("note" in o or "WARNING" in o for o in results)
    assert "share" in agent.SYSTEM_PROMPT and "never" in agent.SYSTEM_PROMPT


# --- two sessions at once --------------------------------------------------- #
def test_two_sessions_in_one_second_keep_their_own_files(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "REPORTS_DIR", tmp_path)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 23, 12, 0, 0, tzinfo=tz)
    monkeypatch.setattr(report, "datetime", Clock)
    a, b = (report.SessionReport("10.0.0.1", "homelab", n) for n in ("first", "second"))
    assert a.path != b.path and a.json_path != b.json_path
    assert "first" in a.path.read_text() and "second" in b.path.read_text()
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    paths = {state.save_snapshot("10.0.0.1", "homelab", {}, {}, [], root=tmp_path / "s", now=now)
             for _ in range(3)}
    assert len(paths) == 3
