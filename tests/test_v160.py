"""
tests/test_v160.py
==================
v1.6.0, from THM VulnNet Internal (tests/fixtures/thm-vulnnet-internal-20261222).
The agent scanned the top 1000 ports, missed Redis on 6379 and Java RMI on
42929, and nothing in the report said ports had been left out.
"""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent  # noqa: E402
import console  # noqa: E402
import envelope  # noqa: E402
import parsers  # noqa: E402
import safety  # noqa: E402
import state  # noqa: E402
from surface import AttackSurface, coverage, coverage_summary, unattempted  # noqa: E402
from tools import recon  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "thm-vulnnet-internal-20261222"
TARGET = "10.112.191.160"
SCOPE = "Every TCP port checked"


def xml(ports, pad=0):
    """ports: (number, state, service, product)"""
    rows = "".join(
        f'<port protocol="tcp" portid="{n}"><state state="{st}"/>'
        f'<service name="{svc}" product="{prod}"/></port>' for n, st, svc, prod in ports)
    return (f'<?xml version="1.0"?>\n<nmaprun><!-- {"x" * pad} --><host>'
            f'<address addr="{TARGET}"/><ports>{rows}</ports></host></nmaprun>')


def from_terminal(text):
    """nmap's normal output, as pasted, to rows for xml()."""
    return [(int(m[1]), m[2], m[3], "") for m in
            re.finditer(r"^(\d+)/tcp\s+(open|filtered)\s+(\S+)", text, re.MULTILINE)]


@pytest.fixture(scope="module")
def by_hand():
    text = (FIXTURE / "by-hand.txt").read_text(encoding="utf-8")
    sweep = text.split("Nmap done")[1]
    detail = text.split("Nmap done")[2]
    return {"sweep": from_terminal(sweep), "high": from_terminal(detail), "text": text}


@pytest.fixture
def nmap(monkeypatch):
    """Fake _run: hands back queued outputs and records the commands."""
    monkeypatch.setattr(recon, "assert_authorized", lambda h: {"platform": "thm"})
    monkeypatch.setattr(recon.shutil, "which", lambda n: f"/usr/bin/{n}")
    calls, queue = [], []

    def fake(cmd, timeout=None, max_stdout=20000):
        calls.append(cmd)
        out = queue.pop(0)
        if out == "timeout":
            return {"command": " ".join(cmd), "returncode": None, "stdout": "",
                    "stderr": f"Timed out after {timeout}s", "timed_out": True}
        return {"command": " ".join(cmd), "returncode": 0, "stdout": out[-max_stdout:],
                "stderr": "", "timed_out": False}
    monkeypatch.setattr(recon, "_run", fake)
    return calls, queue


def _scope_check(parsed):
    s = AttackSurface()
    s.ingest("run_nmap", {}, parsed)
    return s, next(c for c in coverage(s) if c.name == SCOPE)


# --------------------------------------------------------------------------- #
# the sweep
# --------------------------------------------------------------------------- #
def test_the_live_box_is_seen_whole(nmap, by_hand):
    calls, queue = nmap
    names = {n: svc for n, _, svc, _ in by_hand["high"]}
    opened = [(n, st, names.get(n, svc), "") for n, st, svc, _ in by_hand["sweep"]
              if st == "open"]
    # v1.6.3 sends the filtered port along for a second look.
    filtered = [r for r in by_hand["sweep"] if r[1] == "filtered"]
    queue += [xml(by_hand["sweep"]), xml(opened + filtered)]
    r = recon.run_nmap(TARGET)
    p = r["parsed"]
    assert 6379 in p["open_ports"] and 42929 in p["open_ports"]
    assert p["scope"] == "all" and p["filtered_ports"] == [9090]
    assert "-p-" in calls[0] and "-sV" not in calls[0]
    assert calls[1][calls[1].index("-p") + 1] == ",".join(
        str(n) for n in sorted(n for n, *_ in opened + filtered))

    s = AttackSurface()
    s.ingest("run_nmap", {}, p, r)
    checks = coverage(s)
    # v1.6.1 gave Redis a check of its own, so only Java RMI is left.
    assert coverage_summary(checks)["uncovered"] == ["Service on port 42929 examined"]
    assert "rsync modules listed on 873" in [c.name for c in unattempted(checks)]


def test_the_v152_run_missed_both():
    run = (FIXTURE / "run-v1.5.2.txt").read_text(encoding="utf-8")
    assert "6379" not in run and "42929" not in run and "6/7 checks" in run


def test_all_is_the_default_everywhere(nmap):
    calls, queue = nmap
    queue += [xml([(22, "open", "ssh", "")])] * 2
    agent.dispatch_tool("run_nmap", {}, TARGET)
    assert "-p-" in calls[0]
    tool = next(t for t in agent.TOOLS if t["name"] == "run_nmap")
    assert tool["input_schema"]["properties"]["ports"]["default"] == "all"
    assert safety.validate_ports("all") == "all"


def test_a_failed_sweep_falls_back_and_says_so(nmap):
    calls, queue = nmap
    queue += ["timeout", xml([(22, "open", "ssh", "")])]
    p = recon.run_nmap(TARGET)["parsed"]
    assert "--top-ports" in calls[1]
    s, c = _scope_check(p)
    assert (c.satisfied, c.state) == (False, "partial")
    assert "Timed out" in c.detail and "1000 most common" in c.detail
    assert SCOPE not in [x.name for x in unattempted(coverage(s))]


def test_zero_hosts_scanned_is_not_65535_closed_ports(nmap):
    """nmap exits 0 here. Found by running it with no network."""
    calls, queue = nmap
    queue += ["<nmaprun></nmaprun>"] * 2
    p = recon.run_nmap(TARGET)["parsed"]
    assert p["scope"] != "all" and "could not scan the target" in p["scope_note"]
    assert not _scope_check(p)[1].satisfied


def test_a_firewall_answering_everywhere_is_not_version_scanned(nmap):
    calls, queue = nmap
    queue += [xml([(n, "open", "x", "") for n in range(1, 500)]),
              xml([(80, "open", "http", "")])]
    p = recon.run_nmap(TARGET)["parsed"]
    # Since v1.6.6 it is the 100 most common ports: 1000 ran past ten minutes.
    assert p["scope"] == "list" and "firewall" in p["scope_note"]
    assert "100" in calls[1] and "-sC" not in calls[1]


def test_open_ports_survive_a_failed_version_scan(nmap):
    calls, queue = nmap
    queue += [xml([(6379, "open", "redis", "")]), "timeout"]
    p = recon.run_nmap(TARGET)["parsed"]
    assert p["open_ports"] == [6379] and p["scope"] == "all"
    assert "guess" in p["scope_note"]


def test_nothing_open_needs_no_second_scan(nmap):
    calls, queue = nmap
    queue += [xml([])]
    p = recon.run_nmap(TARGET)["parsed"]
    assert len(calls) == 1 and p["scope"] == "all" and p["open_ports"] == []


def test_long_xml_is_parsed_whole(nmap):
    calls, queue = nmap
    queue += [xml([(22, "open", "ssh", "")], pad=60000)]
    r = recon.run_nmap(TARGET, "22")
    assert r["parsed"]["open_ports"] == [22] and "parse_error" not in r["parsed"]
    assert len(r["stdout"]) <= recon.MAX_OUTPUT_CHARS


# --------------------------------------------------------------------------- #
# the gate
# --------------------------------------------------------------------------- #
def test_choosing_a_narrow_scan_is_handed_back():
    s, c = _scope_check({**parsers.parse_nmap_xml(xml([(22, "open", "ssh", "")])),
                         "scope": "top1000"})
    assert c.state == "miss" and SCOPE in [x.name for x in unattempted(coverage(s))]


def test_a_second_look_does_not_undo_the_sweep():
    s = AttackSurface()
    base = parsers.parse_nmap_xml(xml([(22, "open", "ssh", "")]))
    s.ingest("run_nmap", {}, {**base, "scope": "all"})
    s.ingest("run_nmap", {"ports": "22"}, {**base, "scope": "list"})
    assert s.scan_scope == "all"


def test_old_reports_get_no_scope_check():
    s = AttackSurface()
    s.ingest("run_nmap", {}, parsers.parse_nmap_xml(xml([(22, "open", "ssh", "")])))
    assert SCOPE not in [c.name for c in coverage(s)]


def test_windows_dynamic_rpc_is_not_a_dozen_gaps():
    s = AttackSurface()
    s.ingest("run_nmap", {}, parsers.parse_nmap_xml(xml(
        [(135, "open", "msrpc", "")] + [(n, "open", "msrpc", "") for n in range(49664, 49674)])))
    assert coverage_summary(coverage(s))["uncovered"] == ["Service on port 135 examined"]


def test_new_check_names_survive_validation():
    names = [SCOPE, "rsync modules listed on 873"]
    assert state.normalise({"coverage": {"missed": names}})["coverage"]["missed"] == names


# --------------------------------------------------------------------------- #
# comparing sessions
# --------------------------------------------------------------------------- #
def _surf(scope, services):
    return {"scanned": True, "scan_scope": scope, "open_ports": list(services),
            "services": services}


def test_a_wider_scan_does_not_claim_the_box_changed():
    before = {"surface": _surf("", {22: "ssh"})}
    d = state.diff(before, _surf("all", {22: "ssh", 6379: "redis"}))
    line = state.delta_summary(d)[0]
    assert "6379" in line and "may always have been open" in line and "NEW" not in line


def test_a_narrower_scan_does_not_close_ports():
    before = {"surface": _surf("all", {22: "ssh", 6379: "redis"})}
    assert state.diff(before, _surf("top1000", {22: "ssh"}))["ports_gone"] == []
    assert state.diff(before, _surf("all", {22: "ssh"}))["ports_gone"] == [6379]


def test_nfs_helpers_moving_port_is_not_a_change():
    before = {"surface": _surf("all", {22: "ssh", 42209: "mountd 1-3"})}
    assert state.diff(before, _surf("all", {22: "ssh", 51111: "mountd 1-3"}))["unchanged"]


def test_scope_is_kept_in_a_snapshot_and_validated():
    keep = state.normalise({"surface": {"scan_scope": "all"}})["surface"]["scan_scope"]
    drop = state.normalise({"surface": {"scan_scope": "x; rm"}})["surface"]["scan_scope"]
    assert (keep, drop) == ("all", "")


# --------------------------------------------------------------------------- #
# rsync
# --------------------------------------------------------------------------- #
# Captured from a real rsync 3.2.8 daemon with a message of the day.
RSYNC = ("Welcome to the server\nplease behave\n\n"
         "files          \tNecessary home interaction\na_really_long_module_name\t\n")


def test_rsync_modules_without_the_welcome_message(by_hand):
    p = parsers.parse_rsync_modules(RSYNC)
    assert [m["name"] for m in p["modules"]] == ["files", "a_really_long_module_name"]
    assert p["modules"][0]["comment"] in by_hand["text"]


def test_rsync_never_enters_a_module(nmap):
    calls, queue = nmap
    queue += [RSYNC]
    r = recon.run_rsync_list("2001:db8::5")
    assert calls[0][-1] == "rsync://[2001:db8::5]:873/" and "--list-only" in calls[0]
    assert r["parsed"]["module_count"] == 2


def test_rsync_checks_the_allowlist_first(monkeypatch):
    def deny(host):
        raise recon.NotAuthorizedError(host)
    monkeypatch.setattr(recon, "assert_authorized", deny)
    with pytest.raises(recon.NotAuthorizedError):
        recon.run_rsync_list("10.9.9.9")


@pytest.mark.parametrize("parsed,state_,ok", [
    ({"modules": [{"name": "files"}], "answered": True}, "pass", True),
    ({"modules": [], "answered": True}, "pass", True),
    ({"modules": [], "answered": False}, "blocked", False),
])
def test_rsync_outcomes(parsed, state_, ok):
    s = AttackSurface()
    s.ingest("run_nmap", {}, parsers.parse_nmap_xml(xml([(873, "open", "rsync", "")])))
    s.ingest("run_rsync_list", {}, parsed)
    c = next(c for c in coverage(s) if c.name.startswith("rsync"))
    assert (c.state, c.satisfied) == (state_, ok)


def test_rsync_reaches_the_envelope():
    report = {"target": TARGET, "platform": "thm", "started": "2026-12-22T15:51:33+00:00",
              "surface": {"service_outcome": {"rsync:873": "ok"}}}
    f = [x for x in envelope.from_recon(report)["findings"] if x["key"] == "rsync_modules_listed"]
    assert len(f) == 1 and f[0]["severity"] == "low"


# --------------------------------------------------------------------------- #
# console
# --------------------------------------------------------------------------- #
def test_searchsploit_shows_on_the_console():
    p = parsers.parse_searchsploit(
        " Exploit Title | Path\n---- ----\n\x1b[01;31m\x1b[KProFTPd\x1b[m\x1b[K 1.3.5 - "
        "File Copy | linux/remote/36742.txt\nShellcodes: No Results\n")
    assert console.highlights("searchsploit_lookup", p) == ["exploit-db: ProFTPd 1.3.5 - File Copy"]
    assert console.highlights("searchsploit_lookup", parsers.parse_searchsploit(
        "Exploits: No Results\n")) == ["no matching titles"]


def test_console_says_how_much_was_scanned():
    p = {**parsers.parse_nmap_xml(xml([(22, "open", "ssh", "")])), "scope": "all"}
    assert console.highlights("run_nmap", p)[0] == "all 65,535 TCP ports checked, 1 open"
