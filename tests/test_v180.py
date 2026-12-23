"""
tests/test_v180.py
==================
v1.8.0: Active Directory, tested against a real domain controller (Samba AD) in
the sandbox. The LDAP, RPC and SRV text here is what that server sent.
"""

import json
import os
import socket
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import ad  # noqa: E402
import console  # noqa: E402
import contained  # noqa: E402
import parsers  # noqa: E402
from surface import AttackSurface, coverage  # noqa: E402
from tools import recon  # noqa: E402

NOW = datetime(2026, 12, 23, 13, 0, 0, tzinfo=timezone.utc)
DC = (53, 88, 135, 139, 389, 445, 464, 593, 636, 3268, 9389)


# --- what nmap says about the machine --------------------------------------- #
def _xml(signing="Message signing enabled and required", ahead=0, ntlm=""):
    seen = (NOW + timedelta(seconds=ahead)).strftime("%Y-%m-%dT%H:%M:%S")
    start, end = int(NOW.timestamp()) - 60, int(NOW.timestamp())
    ports = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/>'
                    f'<service name="x{p}" method="probed"/></port>' for p in DC)
    return (f'<nmaprun start="{start}"><host><address addr="10.0.0.1"/><ports>{ports}'
            f'<port protocol="tcp" portid="3389"><state state="open"/>'
            f'<service name="ms-wbt-server" method="probed"/>'
            f'<script id="rdp-ntlm-info" output="{ntlm}"/></port></ports><hostscript>'
            f'<script id="smb2-security-mode" output="&#xa;  3:1:1: &#xa;    {signing}"/>'
            f'<script id="smb2-time" output="&#xa;  date: {seen}&#xa;  start_date: N/A"/>'
            f'</hostscript></host><runstats><finished time="{end}"/></runstats></nmaprun>')


@pytest.mark.parametrize("text,want", [
    ("Message signing enabled and required", "required, so"),
    ("Message signing enabled but not required", "NOT required")])
def test_smb_signing_reaches_the_model_and_the_screen(text, want):
    p = parsers.parse_nmap_xml(_xml(signing=text))
    assert parsers.compact_for_model("run_nmap", p)["smb_signing"].startswith(want)
    assert any(want in line for line in console.highlights("run_nmap", p))


@pytest.mark.parametrize("ahead,offset", [(0, None), (200, None), (-300, None),
                                          (3600, 3600), (-7260, -7200)])
def test_a_clock_kerberos_would_refuse_is_named(ahead, offset):
    clock = parsers.parse_nmap_xml(_xml(ahead=ahead))["clock"]
    assert clock.get("offset_seconds") == offset
    assert ("Kerberos refuses" in clock["result"]) == (offset is not None)


def test_names_and_windows_version_come_from_ntlm():
    p = parsers.parse_nmap_xml(_xml(ntlm="&#xa;  DNS_Domain_Name: corp.local&#xa;  "
                                         "DNS_Computer_Name: DC01.corp.local&#xa;  "
                                         "Product_Version: 10.0.17763"))
    assert {"corp.local", "dc01.corp.local"} <= set(p["hostnames"])
    assert "Server 2019" in p["windows"]


# --- LDAP ------------------------------------------------------------------- #
ROOTDSE = ("### rootDSE\ndn:\ndefaultNamingContext: DC=corp,DC=local\n"
           "dnsHostName: dc01.corp.local\nnamingContexts: DC=corp,DC=local\n"
           "domainFunctionality: 7\n\n")
LONG = "this service account runs the nightly backup on every file server, password in vault: no"


def test_descriptions_are_whole_and_decoded():
    p = parsers.parse_ldap_enum(
        ROOTDSE + "### users\n"
        "dn: CN=Guest,DC=corp,DC=local\nsAMAccountName: Guest\ndescription: Built-in\n\n"
        "dn: CN=j,DC=corp,DC=local\nsAMAccountName: j\n\n"
        f"dn: CN=svc,DC=corp,DC=local\nsAMAccountName: svc\ndescription: {LONG}\n\n"
        "dn: CN=h,DC=corp,DC=local\nsAMAccountName: h\n"
        "description:: R2Vyw6R0IGltIELDvHJv\n\n"
        "### computers\ndn: CN=FS01,DC=corp,DC=local\nname: FS01\n"
        "dNSHostName: fs01.corp.local\noperatingSystem: Windows Server 2019\n")
    view = parsers.compact_for_model("run_ldap_enum", p)
    notes = {u["name"]: u.get("description") for u in view["users_with_notes"]}
    assert notes["svc"] == LONG and notes["h"] == "Ger\u00e4t im B\u00fcro"
    assert list(notes)[-1] == "Guest" and view["other_users"] == ["j"]
    assert view["computers"] == [{"name": "FS01", "dns": "fs01.corp.local",
                                  "os": "Windows Server 2019"}]
    assert "2016" in view["domain_functional_level"] and "ANSWERED" in view["result"]
    assert "fs01.corp.local" in p["hostnames"]


def test_a_search_that_shows_no_accounts_is_not_an_open_directory():
    p = parsers.parse_ldap_enum(
        ROOTDSE + "### users\n# refldap://corp.local/CN=Configuration,DC=corp,DC=local\n\n"
        "### computers\n\n### objects\ndn: DC=a.root-servers.net,CN=System,DC=corp,DC=local\n")
    assert p["nothing_visible"]
    assert "restricted" in parsers.compact_for_model("run_ldap_enum", p)["result"]
    s = AttackSurface()
    s.ingest("run_ldap_enum", {}, p, {"returncode": 0})
    assert s.ldap_outcome == "restricted"


def test_openldap_is_still_judged_by_its_objects():
    p = parsers.parse_ldap_enum("### rootDSE\ndn:\nnamingContexts: dc=lab,dc=htb\n\n"
                                "### users\n\n### objects\ndn: ou=people,dc=lab,dc=htb\n")
    assert not p["nothing_visible"] and p["entry_count"] == 1


def test_a_search_cut_short_says_so():
    p = parsers.parse_ldap_enum(ROOTDSE + "### users\ndn: CN=a,DC=corp,DC=local\n"
                                "sAMAccountName: a\n\nSize limit exceeded (4)\n")
    assert "more objects" in parsers.compact_for_model("run_ldap_enum", p)["cut_short"]


def test_ldap_asks_for_unfolded_lines_and_tries_tls(monkeypatch):
    seen = []
    monkeypatch.setattr(recon, "assert_authorized", lambda t: {})
    monkeypatch.setattr(recon, "_require_binary", lambda b, *a: b)

    def run(cmd, **k):
        seen.append(cmd)
        down = "ldap://10.0.0.1" in cmd
        return {"command": "x", "returncode": 255 if down else 0, "stdout": "",
                "stderr": "ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)" if down else ""}
    monkeypatch.setattr(recon, "_run", run)
    r = recon.run_ldap_enum("10.0.0.1", "DC=corp,DC=local")
    assert all("ldif-wrap=no" in c for c in seen) and r["returncode"] == 0
    assert [("ldaps://10.0.0.1" in c) for c in seen][:3] == [False, True, True]
    assert not any("-w" in c or "-D" in c for c in seen)


# --- the null session ------------------------------------------------------- #
RPC = ("### domain users\nuser:[svc] rid:[0x44f]\nuser:[Guest] rid:[0x1f5]\n\n"
       "### user notes\nindex: 0x1 RID: 0x44f acb: 0x00000010 Account: svc\tName: Backup\t"
       "Desc: rotate me\nindex: 0x2 RID: 0x1f5 acb: 0x00000215 Account: Guest\tName: \tDesc: \n\n"
       "### password policy\nMinimum password length:\t\t\t7\n"
       "Password uniqueness (remember x passwords):\t24\n"
       "password_properties: 0x00000001\n\tDOMAIN_PASSWORD_COMPLEX\n"
       "Lockout after bad attempts:                  {lock}\n\n"
       "### domain sid\nDomain Name: CORP\nDomain Sid: S-1-5-21-28698-6932-6688\n")


@pytest.mark.parametrize("lock,text", [(0, "never locks out"), (5, "locks after 5 bad attempts")])
def test_descriptions_policy_and_sid_from_a_null_session(lock, text):
    p = parsers.parse_smb_enum(RPC.format(lock=lock))
    view = parsers.compact_for_model("run_smb_enum", p)
    assert view["users_with_notes"] == [
        {"name": "svc", "rid": "0x44f", "full_name": "Backup", "description": "rotate me"}]
    assert view["user_count"] == 2 and view["password_policy"]["lockout_after"] == lock
    assert view["password_policy"]["complexity_required"] is True
    assert p["server"]["domain_sid"].startswith("S-1-5-21-")
    assert any(text in line for line in console.highlights("run_smb_enum", p))


def test_a_refused_null_session_has_no_policy():
    p = parsers.parse_smb_enum("### password policy\nresult was NT_STATUS_ACCESS_DENIED\n")
    assert "password_policy" not in p and p["denied"] == ["password policy"]


# --- DNS -------------------------------------------------------------------- #
def test_srv_records_name_the_domain_controllers_and_are_not_websites():
    p = parsers.parse_dig(
        "### SRV _ldap._tcp.dc._msdcs\n;; ANSWER SECTION:\n"
        "_ldap._tcp.dc._msdcs.corp.local. 900 IN SRV 0 100 389 dc01.corp.local.\n"
        "_ldap._tcp.dc._msdcs.corp.local. 900 IN SRV 0 100 389 dc02.corp.local.\n")
    assert p["domain_services"] == {"ldap": ["dc01.corp.local:389", "dc02.corp.local:389"]}
    assert not [h for h in p["hostnames"] if h.startswith("_")]
    assert "allowlist" in parsers.compact_for_model("run_dns_enum", p)["domain_services_note"]


# --- the gate --------------------------------------------------------------- #
def test_quiet_domain_controller_ports_are_explained_once():
    s = AttackSurface()
    p = parsers.parse_nmap_xml(_xml(ntlm="x"))
    s.ingest("run_nmap", {}, p, {"returncode": 0})
    got = {c.name: c for c in coverage(s)}
    assert "464" in got["Domain controller ports accounted for"].detail
    assert "RDP on 3389 fingerprinted" in got
    assert not [n for n in got if n.startswith("Service on port")]


def test_the_same_ports_on_an_ordinary_machine_are_still_uncovered():
    s = AttackSurface()
    s.ingest("run_nmap", {}, {"open_ports": [464], "hosts": [{"ports": [
        {"port": 464, "state": "open", "service": "kpasswd5"}]}]}, {"returncode": 0})
    assert any(c.state == "uncovered" for c in coverage(s))


# --- staying on the target -------------------------------------------------- #
def _contained(port, *cmd):
    return subprocess.run([sys.executable, str(ROOT / "contained.py"), "127.0.0.1", str(port),
                           "--", *cmd], capture_output=True, text=True, timeout=30)


CONNECT = ("import socket,sys; s=socket.create_connection((sys.argv[1], int(sys.argv[2])), 3);"
           "s.sendall(b'hi'); print(s.recv(9).decode())")


def test_a_contained_program_reaches_the_target_and_nothing_else():
    servers = [socket.create_server(("127.0.0.1", 0)) for _ in range(2)]
    hits = [0, 0]

    def serve(i):
        while True:
            c, _ = servers[i].accept()
            hits[i] += 1
            c.sendall(b"hello" if c.recv(9) else b"")
            c.close()
    for i in (0, 1):
        threading.Thread(target=serve, args=(i,), daemon=True).start()
    ok, other = (s.getsockname()[1] for s in servers)
    r = _contained(ok, sys.executable, "-c", CONNECT, "127.0.0.1", "{port}")
    if r.returncode == contained.UNAVAILABLE:
        pytest.skip("this system does not allow unprivileged network namespaces")
    assert r.stdout.strip() == "hello" and hits == [1, 0]
    assert _contained(ok, sys.executable, "-c", CONNECT, "127.0.0.1", str(other)).returncode != 0
    assert hits == [1, 0]
    assert _contained(ok, sys.executable, "-c", "raise SystemExit(7)").returncode == 7


def test_without_a_private_network_the_program_is_not_run(monkeypatch, tmp_path, capsys):
    mark = tmp_path / "ran"
    refused = (("a", lambda c, cmd: contained.UNAVAILABLE),)
    monkeypatch.setattr(contained, "METHODS", refused)
    assert contained.main(["127.0.0.1", "9", "--", "touch", str(mark)]) == contained.UNAVAILABLE
    assert not mark.exists() and "not run" in capsys.readouterr().err


def test_a_namespace_with_a_real_network_is_not_trusted(monkeypatch, tmp_path):
    monkeypatch.setattr(contained.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    mark = tmp_path / "ran"
    assert contained._inside(None, ["touch", str(mark)]) == contained.UNAVAILABLE
    assert not mark.exists()


def test_a_share_that_points_elsewhere_is_named_and_not_followed(monkeypatch):
    seen = []
    monkeypatch.setattr(recon, "assert_authorized", lambda t: {})
    monkeypatch.setattr(recon, "_require_binary", lambda b, *a: b)
    monkeypatch.setattr(recon, "_run", lambda cmd, **k: seen.append(cmd) or {
        "command": "x", "returncode": 1, "stdout": "", "stderr":
        "do_connect: Connection to fs02.corp.local failed (Error NT_STATUS_NETWORK_UNREACHABLE)"})
    r = recon.run_smb_share_list("10.0.0.1", "Files")
    assert seen[0][1].endswith("contained.py") and seen[0][2] == "10.0.0.1"
    assert r["parsed"]["elsewhere"] == "fs02.corp.local" and "allowlist" in r["parsed"]["result"]
    assert any("fs02" in x for x in console.highlights("run_smb_share_list", r["parsed"]))


def test_the_ad_module_only_reads():
    src = (ROOT / "ad.py").read_text(encoding="utf-8")
    for word in ("import socket", "import subprocess", "urllib"):
        assert word not in src
    assert json.dumps(ad.with_notes_first([])) and os.name
