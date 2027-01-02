"""v1.14.1: what a real attack on a real server's logs showed that made-up logs had not."""
from __future__ import annotations

import pytest

import paths
import purple
import report
from tools import loganalysis as la

S = "Jan  2 11:13:{:02} web01 sshd[{}]: "
# Word for word from OpenSSH 9.6 with keyboard-interactive logins: a real account that failed gets
# only PAM's line, an unknown one gets both.
SPRAY = [
    S.format(22, 210) + "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.10.10.66  user=root",
    S.format(24, 208) + "error: PAM: Authentication failure for root from 10.10.10.66",
    S.format(27, 213) + "error: PAM: Authentication failure for illegal user admin from 10.10.10.66",
    S.format(27, 213) + "Failed keyboard-interactive/pam for invalid user admin from 10.10.10.66 port 34711 ssh2",
    S.format(32, 223) + "error: PAM: Authentication failure for alice from 10.10.10.66",
    S.format(34, 228) + "Accepted keyboard-interactive/pam for bob from 10.10.10.66 port 52347 ssh2"]


def auth(tmp_path, lines):
    (tmp_path / "auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return la.auth_summary(str(tmp_path), "auth.log")["stdout"]


def test_a_spray_that_only_pam_reports(tmp_path):
    out = auth(tmp_path, SPRAY)
    assert "10.10.10.66: failed on 3 other account(s), then logged in as bob" in out.splitlines()[1]
    assert "Total failed logins: 3 from 1" in out
    assert "  " + SPRAY[-1] in out.splitlines()          # word for word, ready to quote


def test_one_failure_told_twice_is_counted_once(tmp_path):
    out = auth(tmp_path, [S.format(1, 9) + "error: PAM: Authentication failure for root from 9.9.9.9",
                          S.format(1, 9) + "Failed keyboard-interactive/pam for root from 9.9.9.9 port 5 ssh2",
                          S.format(2, 9) + "Failed password for root from 9.9.9.9 port 5 ssh2"])
    assert "Total failed logins: 2 from 1" in out


def test_a_username_cannot_pass_for_pams_line(tmp_path):
    out = auth(tmp_path, [S.format(1, 9) + "error: PAM: Authentication failure for root from 8.8.8.8 from 9.9.9.9"])
    assert "  9.9.9.9: 1" in out and "  8.8.8.8: 1" not in out


@pytest.mark.parametrize("cmd,kind", [
    ("/usr/bin/find /var/log/apache2/error.log -delete", "LOGS OR AUDITING TAMPERED WITH"),
    ("/usr/bin/find /etc/shadow -exec cp {} /tmp/s ;", "ROOT TOUCHED PASSWORDS OR KEYS")])
def test_what_root_did(cmd, kind):
    p = la._Privilege()
    p.read("sudo", f"bob : PWD=/home/bob ; USER=root ; COMMAND={cmd}")
    assert [a.split(":")[0] for a in p.alerts] == [kind]


def test_each_time_takes_the_offset_of_its_own_season(tmp_path):
    """A UK server: +0000 in winter and +0100 in summer, in one log."""
    web = '1.1.1.1 - - [{} {}] "GET / HTTP/1.1" 200 1 "-" "x"'
    (tmp_path / "access.log").write_text("\n".join(
        [web.format("10/Jul/2026:10:00:00", "+0100")] + [web.format(f"10/Dec/2026:10:00:{i:02}", "+0000") for i in range(9)]) + "\n")
    (tmp_path / "auth.log").write_text("Jul 10 10:00:00 h sshd[1]: summer\nDec 10 10:00:00 h sshd[1]: winter\n")
    out = la.timeline(str(tmp_path), contains="sshd")["stdout"]
    assert "2026-07-10T09:00:00Z  auth.log:1" in out and "2026-12-10T10:00:00Z  auth.log:2" in out
    assert "nearest" in out


def test_search_says_when_there_is_more(tmp_path):
    (tmp_path / "a.log").write_text("".join(f"bob {i}\n" for i in range(900)))
    first = la.search(str(tmp_path), "a.log", "bob")["stdout"]
    assert first.startswith("!! 900 matches, the first 100 shown. The last match is on line 900.") and "start=101" in first
    assert la.search(str(tmp_path), "a.log", "bob", start=850)["stdout"].splitlines()[0] == "850: bob 849"
    assert not la.search(str(tmp_path), "a.log", "bob 89")["stdout"].startswith("!!")


def test_web_attack_lines_can_be_quoted(tmp_path):
    line = '6.6.6.6 - - [02/Jan/2027:11:13:22 +0200] "GET /check.php?host=x%3Bcat+/etc/passwd HTTP/1.1" 200 3427 "-" "Mozilla/5.0"'
    (tmp_path / "access.log").write_text(line + "\n")
    assert "  " + line in la.web_log_summary(str(tmp_path), "access.log")["stdout"].splitlines()


@pytest.mark.parametrize("tool", ["generate_wordlist", "known_vulns_lookup", "searchsploit_lookup"])
def test_a_step_that_sends_nothing_is_no_blind_spot(tool):
    assert not purple._was_sent({"tool": tool, "command": "x", "returncode": 0})


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "REPORTS_DIR", tmp_path, raising=False)
    monkeypatch.setattr(paths, "REPORTS_DIR", tmp_path, raising=False)
    return tmp_path


def test_what_the_crawler_found_is_in_the_report(home):
    """It showed an empty card: the crawler prints nothing and answers in `parsed`."""
    r = report.SessionReport("10.0.0.1", "thm", "x")
    r.log_tool_call("run_crawl", {"port": 80}, {"command": "crawl", "returncode": 0, "stdout": "", "stderr": "", "parsed": {
        "pages": [{"status": 200, "path": "/staff|x", "title": "<b>Staff</b>"}], "parameters": {"/check.php": ["host"]},
        "forms": [], "not_opened": ["/clearLog.php?all=1"]}})
    r.log_tool_call("known_vulns_lookup", {}, {"command": "nvd", "returncode": 0, "stdout": "", "stderr": "", "parsed": {
        "known": [{"id": "CVE-2021-41773", "score": 7.5, "used_in_attacks": True, "about": "x"}], "count": 1, "answered": True}})
    r.log_tool_call("run_door_check", {}, {"command": "door", "returncode": 0, "stdout": "", "stderr": "", "parsed": {
        "service": "docker-registry", "port": 5000, "access": "open", "version": "", "notes": []}})
    r.log_final_summary({"summary": "THE ANSWER", "attack_surface": [], "leads": [], "study_pointers": []})
    r.finalize_note()
    page, md = r.html_path.read_text(encoding="utf-8"), r.path.read_text(encoding="utf-8")
    for text in (page, md):
        assert "/check.php" in text and "/clearLog.php?all=1" in text and "CVE-2021-41773" in text and "5000" in text
    assert "&lt;b&gt;Staff" in page and "<b>Staff" not in page and "/staff\\|x" in md
    assert page.index("THE ANSWER") < page.index("step by step") < page.index("/clearLog.php")


def test_the_hunt_report_starts_with_the_findings(home):
    r = report.HuntReport("logs")
    r.log_tool_call("auth_summary", {}, {"command": "auth", "stdout": "RAW OUTPUT", "stderr": "", "returncode": 0})
    r.log_findings({"summary": "THE ANSWER", "findings": [], "iocs": [], "next_steps": []})
    r.finalize_note()
    page = r.html_path.read_text(encoding="utf-8")
    assert page.index("THE ANSWER") < page.index("RAW OUTPUT")
