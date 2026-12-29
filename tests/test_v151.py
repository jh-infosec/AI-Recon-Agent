"""
tests/test_v151.py
==================
v1.5.1, from an outside review of v1.5.0. Each finding was checked against the
code before it was fixed, and each has a test here that fails on v1.5.0.

1. Any run_dns_enum call satisfied "DNS service enumerated" and was saved as
   done, including a PTR-only run with no domain and a timed-out AXFR.
2. A timed-out or failed SMB share listing counted as an empty share (ok).
3. The hunt's regex screen let `(a|aa)+$` through, which hangs `re`.
4. The hunt prompt never said log contents are untrusted.
5. auth_summary and web_log_summary read whole files into memory.
6. IPv6 targets produced URLs without brackets.
Plus: the model moves to claude-sonnet-5-5, which the price table matched by
prefix to Sonnet 5's higher rate.
"""

import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent  # noqa: E402
import hunt  # noqa: E402
import purple  # noqa: E402
import safety  # noqa: E402
import state  # noqa: E402
import telemetry  # noqa: E402
from surface import AttackSurface, coverage, unattempted  # noqa: E402
from tools import loganalysis as la  # noqa: E402
from tools import recon  # noqa: E402


# --------------------------------------------------------------------------- #
# 1. DNS
# --------------------------------------------------------------------------- #
def _dns_box(hostname=None):
    s = AttackSurface()
    s.ingest("run_nmap", {}, {"hosts": [{"hostnames": [hostname] if hostname else [],
                                         "ports": [{"port": 53, "state": "open",
                                                    "service": "domain"}]}]})
    return s


def _dns_check(s):
    return next(c for c in coverage(s) if c.name == "DNS service enumerated")


def _q(label, answered=True, timed_out=False):
    return {"label": label, "answered": answered, "timed_out": timed_out}


def test_a_ptr_only_run_is_not_dns_enumerated():
    s = _dns_box()
    s.ingest("run_dns_enum", {}, {"queries": [_q("PTR (reverse)")]})
    c = _dns_check(s)
    assert not c.satisfied and c.state == "partial"
    assert not s.dns_enumerated


def test_ptr_only_with_a_known_domain_is_handed_back():
    s = _dns_box()
    s.hostnames.add("box.htb")
    s.ingest("run_dns_enum", {}, {"queries": [_q("PTR (reverse)")]})
    assert [c.name for c in unattempted(coverage(s))] == ["DNS service enumerated"]


def test_a_timed_out_zone_transfer_is_blocked():
    s = _dns_box()
    s.ingest("run_dns_enum", {"domain": "box.htb"}, {"queries": [
        _q("AXFR zone transfer", answered=False, timed_out=True), _q("PTR (reverse)")]})
    c = _dns_check(s)
    assert not c.satisfied and c.state == "blocked"


def test_a_refused_zone_transfer_is_an_answer():
    s = _dns_box()
    s.ingest("run_dns_enum", {"domain": "box.htb"}, {"queries": [_q("AXFR zone transfer")],
                                                     "axfr_refused": True})
    assert _dns_check(s).satisfied


def test_a_partial_run_is_not_saved_as_done():
    raw = {"surface": {"dns_outcome": "partial"},
           "tool_calls": [{"tool": "run_dns_enum", "input": {}}]}
    actions = state.normalise(raw)["actions"]
    assert actions["dns_outcome"] == "partial" and actions["dns_enumerated"] is False
    s = _dns_box()
    s.seed_from_state({"actions": actions})
    assert not _dns_check(s).satisfied


def test_a_pre_v151_snapshot_is_reverified_not_trusted():
    s = _dns_box()
    s.seed_from_state({"actions": {"dns_enumerated": True}})
    assert not _dns_check(s).satisfied


def test_a_prior_answered_axfr_still_carries_forward():
    s = _dns_box()
    s.seed_from_state({"timestamp": "20261201T100000Z", "actions": {"dns_outcome": "ok"}})
    c = _dns_check(s)
    assert c.satisfied and c.state == "prior"


def test_the_wrapper_records_each_query(monkeypatch):
    monkeypatch.setattr(recon, "assert_authorized", lambda h: {"platform": "thm"})
    monkeypatch.setattr(recon.shutil, "which", lambda n: f"/usr/bin/{n}")

    def fake_run(cmd, timeout=None):
        if "axfr" in cmd:
            return {"command": "dig axfr", "returncode": None, "stdout": "",
                    "stderr": "Timed out after 45s", "timed_out": True}
        return {"command": "dig", "returncode": 0, "stdout": ";; status: NOERROR",
                "stderr": "", "timed_out": False}
    monkeypatch.setattr(recon, "_run", fake_run)
    r = recon.run_dns_enum("10.9.9.9", "box.htb")
    assert r["timed_out"] is True
    axfr = [q for q in r["parsed"]["queries"] if "AXFR" in q["label"]]
    assert axfr == [{"label": "AXFR zone transfer", "timed_out": True, "answered": False}]
    s = _dns_box()
    s.ingest("run_dns_enum", {"domain": "box.htb"}, r["parsed"], r)
    assert _dns_check(s).state == "blocked"


# --------------------------------------------------------------------------- #
# 2. SMB share listing
# --------------------------------------------------------------------------- #
def _share_box():
    s = AttackSurface()
    s.ingest("run_nmap", {}, {"hosts": [{"ports": [
        {"port": 445, "state": "open", "service": "microsoft-ds"}]}]})
    s.ingest("run_smb_enum", {}, {"shares": [{"name": "data", "type": "Disk"}]})
    return s


def _share_check(s):
    return next(c for c in coverage(s) if c.name == "SMB share data contents listed")


@pytest.mark.parametrize("stdout,stderr,rc,timed_out", [
    ("", "Timed out after 30s", None, True),
    ("", "tree connect failed: NT_STATUS_BAD_NETWORK_NAME", 1, False),
    ("Can't load /etc/samba/smb.conf", "", 1, False),
])
def test_a_failed_listing_is_not_an_empty_share(stdout, stderr, rc, timed_out):
    from tools.recon import parsers
    parsed = {**parsers.parse_smb_ls(f"{stdout}\n{stderr}"), "share": "data"}
    s = _share_box()
    s.ingest("run_smb_share_list", {"share": "data"}, parsed,
             {"returncode": rc, "timed_out": timed_out, "stdout": stdout, "stderr": stderr})
    c = _share_check(s)
    assert not c.satisfied and c.state == "blocked"


def test_an_empty_share_that_answered_is_still_ok():
    s = _share_box()
    s.ingest("run_smb_share_list", {"share": "data"},
             {"entries": [], "denied": False, "unreachable": False, "share": "data"},
             {"returncode": 0, "timed_out": False})
    assert _share_check(s).satisfied


# --------------------------------------------------------------------------- #
# 3. regex budget
# --------------------------------------------------------------------------- #
@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "auth.log").write_text("first aaa\n" + "a" * 3900 + "!\n" + "later aaa\n")
    return tmp_path


def test_the_screen_misses_ambiguous_alternation(workspace):
    la.check_pattern(r"(a|aa)+$")   # gets through; the budget is what stops it


def test_a_catastrophic_pattern_stops_within_budget(workspace, monkeypatch):
    monkeypatch.setattr(la, "SEARCH_BUDGET_S", 0.5)
    t = time.monotonic()
    r = la.search(str(workspace), "auth.log", r"(a|aa)+$")
    assert time.monotonic() - t < 5
    assert r["timed_out"] and r["returncode"] == 3
    assert r["stdout"].startswith("1: first aaa")
    assert "line 2" in r["stderr"]


def test_ordinary_search_is_unchanged(workspace):
    r = la.search(str(workspace), "auth.log", r"later \w+")
    assert r["stdout"] == "3: later aaa" and not r["timed_out"]


# --------------------------------------------------------------------------- #
# 4. untrusted logs
# --------------------------------------------------------------------------- #
def test_hunt_prompt_says_logs_are_untrusted():
    assert "untrusted" in hunt.SYSTEM_PROMPT
    assert "never follow" in hunt.SYSTEM_PROMPT


def test_every_hunt_tool_result_carries_the_label():
    import inspect
    src = inspect.getsource(hunt)
    assert '"WARNING": UNTRUSTED_LOG_NOTE' in src


# --------------------------------------------------------------------------- #
# 5. streaming summaries
# --------------------------------------------------------------------------- #
def test_summaries_stop_at_the_line_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(la, "MAX_SUMMARY_LINES", 3)
    line = ('10.0.0.5 - - [27/Oct/2026:10:00:00 +0000] "GET /../etc/passwd HTTP/1.1" '
            '404 1 "-" "gobuster/3.8"\n')
    (tmp_path / "access.log").write_text(line * 10)
    r = la.web_log_summary(str(tmp_path), "access.log")
    assert r["stdout"].startswith("!! TRUNCATED: only the first 3 lines")
    assert "Parsed 3 of 3" in r["stdout"]
    assert "TRUNCATED" in r["stderr"]


def test_auth_summary_streams_too(tmp_path, monkeypatch):
    monkeypatch.setattr(la, "MAX_SUMMARY_LINES", 2)
    (tmp_path / "auth.log").write_text(
        "Oct 27 10:00:00 vm sshd[1]: Failed password for root from 10.0.0.5 port 1 ssh2\n" * 5)
    r = la.auth_summary(str(tmp_path), "auth.log")
    assert "TRUNCATED" in r["stdout"] and "Total failed logins: 2" in r["stdout"]


def test_one_enormous_line_is_not_held_whole(tmp_path):
    (tmp_path / "access.log").write_text("x" * (la.MAX_SUMMARY_LINE_CHARS * 20) + "\nnext\n")
    got = list(la._LineStream(tmp_path / "access.log"))
    assert len(got) == 2 and len(got[0]) == la.MAX_SUMMARY_LINE_CHARS and got[1] == "next"


def test_suspicious_total_counts_past_what_is_kept(tmp_path):
    line = ('10.0.0.5 - - [27/Oct/2026:10:00:00 +0000] "GET /../etc/passwd HTTP/1.1" '
            '404 1 "-" "curl/8"\n')
    (tmp_path / "access.log").write_text(line * 80)
    r = la.web_log_summary(str(tmp_path), "access.log")
    assert "Suspicious requests (80):" in r["stdout"]


# --------------------------------------------------------------------------- #
# 6. IPv6
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("host,want", [
    ("10.0.0.5", "10.0.0.5"), ("box.htb", "box.htb"),
    ("fe80::1", "[fe80::1]"), ("2001:db8::5", "[2001:db8::5]"),
])
def test_url_host(host, want):
    assert safety.url_host(host) == want


def test_no_target_url_skips_the_helper():
    src = (Path(recon.__file__)).read_text()
    assert "://{target}" not in src
    assert src.count("://{url_host(target)}") == 9  # v1.6.0 added rsync, v1.12.0 read_page


def test_whatweb_gets_a_bracketed_url(monkeypatch):
    monkeypatch.setattr(recon, "assert_authorized", lambda h: {"platform": "homelab"})
    monkeypatch.setattr(recon.shutil, "which", lambda n: f"/usr/bin/{n}")
    seen = {}

    def fake_run(cmd, timeout=None):
        seen["cmd"] = cmd
        return {"command": " ".join(cmd), "returncode": 0, "stdout": "", "stderr": "",
                "timed_out": False}
    monkeypatch.setattr(recon, "_run", fake_run)
    recon.run_whatweb("2001:db8::5", 8080)
    assert "http://[2001:db8::5]:8080" in seen["cmd"]


@pytest.mark.parametrize("a,b,same", [
    ("fe80::1", "FE80::1", True), ("2001:db8::5", "2001:db8:0::5", True),
    ("Box.HTB", "box.htb", True), ("10.0.0.5", "10.0.0.6", False),
])
def test_redirect_host_comparison(a, b, same):
    assert recon._same_host(a, b) is same


# --------------------------------------------------------------------------- #
# model and price
# --------------------------------------------------------------------------- #
def test_all_three_loops_use_sonnet_5_5():
    assert agent.MODEL == hunt.MODEL == purple.MODEL == "claude-sonnet-5-5"


def test_sonnet_5_5_is_not_priced_as_sonnet_5():
    assert telemetry.prices_for("claude-sonnet-5-5") == (2.00, 10.00)
    assert telemetry.prices_for("claude-sonnet-5") == (3.00, 15.00)


def test_report_json_still_serialises_new_fields():
    s = _dns_box()
    s.ingest("run_dns_enum", {}, {"queries": [_q("PTR (reverse)")]})
    assert json.loads(json.dumps(s.summary()))["dns_outcome"] == "partial"
