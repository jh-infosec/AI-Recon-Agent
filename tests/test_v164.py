"""
tests/test_v164.py
==================
v1.6.4: bugs found by running every tool against real services and hostile
servers in an isolated sandbox. The servers here are real sockets on loopback.
"""

import json
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import console  # noqa: E402
import parsers  # noqa: E402
from surface import AttackSurface, coverage  # noqa: E402
from tests import test_v075 as loop  # noqa: E402
from tests.test_v075 import session  # noqa: E402, F401
from tests.test_v120 import _hunt, _turn, _use  # noqa: E402
from tools import recon  # noqa: E402

HOST = "127.0.0.1"
EVIL = "\x1b]0;owned\x07\x1b[2Jhello\r\x9b\u202e"


@pytest.fixture
def serve(monkeypatch):
    """serve(handler) runs handler(conn) for each connection; returns the port."""
    monkeypatch.setattr(recon, "assert_authorized", lambda t: {})
    monkeypatch.setattr(recon, "PAGE_DEADLINE", 1.0, raising=False)
    monkeypatch.setattr(recon, "FTP_DEADLINE", 1.0, raising=False)
    socks = []

    def _serve(handler):
        s = socket.create_server((HOST, 0))
        socks.append(s)

        def one(conn):
            with conn:
                try:
                    handler(conn)
                except OSError:
                    pass

        def loop_():
            while True:
                try:
                    conn, _ = s.accept()
                except OSError:
                    return
                threading.Thread(target=one, args=(conn,), daemon=True).start()
        threading.Thread(target=loop_, daemon=True).start()
        return s.getsockname()[1]
    yield _serve
    for s in socks:
        s.close()


def _drip(conn, first, piece):
    conn.sendall(first)
    for _ in range(200):
        conn.sendall(piece)
        time.sleep(0.05)


# --- servers that never finish ---------------------------------------------- #
def test_a_dripping_page_ends_and_keeps_what_came(serve):
    def handler(c):
        c.recv(4096)
        _drip(c, b"HTTP/1.1 200 OK\r\nServer: slow\r\n\r\n<title>Lab</title>", b"x")
    t = time.time()
    r = recon.fetch_page(HOST, serve(handler))
    assert time.time() - t < 4
    assert r["parsed"]["status"] == 200 and r["parsed"]["title"] == "Lab"
    assert r["parsed"]["truncated"] is True


def test_endless_headers_time_out(serve):
    def handler(c):
        c.recv(4096)
        _drip(c, b"HTTP/1.1 200 OK\r\n", b"X-A")
    t = time.time()
    r = recon.fetch_page(HOST, serve(handler))
    assert time.time() - t < 4 and r["timed_out"] is True


def test_an_endless_ftp_banner_times_out(serve):
    t = time.time()
    r = recon.run_ftp_enum(HOST, serve(lambda c: _drip(c, b"220-hi\r\n", b"220-more\r\n")))
    assert time.time() - t < 4
    assert r["timed_out"] is True and r["parsed"]["anonymous_login"] is False


def test_only_web_redirects_are_followed(serve):
    hits = []
    other = serve(lambda c: hits.append(1))

    def handler(c):
        c.recv(4096)
        c.sendall(f"HTTP/1.1 302 Found\r\nLocation: ftp://{HOST}:{other}/\r\n"
                  "Content-Length: 0\r\n\r\n".encode())
    r = recon.fetch_page(HOST, serve(handler))
    time.sleep(0.1)
    assert hits == [] and r["parsed"]["status"] == 302


# --- text that attacks the reader ------------------------------------------- #
def _raw(text):
    return [ch for ch in text if ch not in "\n\t" and
            (ord(ch) < 32 or 127 <= ord(ch) < 160 or 0x202A <= ord(ch) <= 0x202E)]


def test_visible_shows_control_characters_and_leaves_the_rest():
    out = parsers.visible({"a": [EVIL, 5, None, True], "b": "tab\tline\r\nnext caf\u00e9"})
    assert _raw(json.dumps(out, ensure_ascii=False)) == []
    assert out["a"][0].startswith("\\x1b]0;owned\\x07\\x1b[2Jhello")
    assert out["a"][1:] == [5, None, True] and out["b"] == "tab\tline\nnext caf\u00e9"


def test_a_target_cannot_send_escape_codes_to_the_terminal(session, monkeypatch, capsys):  # noqa: F811
    def evil(name, tool_input, target):
        r = loop._dispatch_real(name, tool_input, target)
        r["stdout"] = r["stderr"] = EVIL
        if name == "run_whatweb":
            r["parsed"] = {"plugins": {"Title": [EVIL]}}
        return r
    monkeypatch.setattr(loop, "_dispatch_real", loop._dispatch, raising=False)
    monkeypatch.setattr(loop, "_dispatch", evil)
    shown = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: shown.append(" ".join(map(str, a))))
    _, doc, reports = session(list(loop.COMPLETE))
    screen = "\n".join(shown)
    assert "\\x1b]0;owned" in screen and "\x1b]" not in screen and "\x1b[2J" not in screen
    for p in reports.iterdir():
        assert _raw(p.read_text(encoding="utf-8")) == [], p.name


def test_the_hunt_cleans_log_text_too(tmp_path, monkeypatch, capsys):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "auth.log").write_text(
        "Dec 22 10:00:01 h sshd[1]: Failed password for \x1b[2Jroot from 10.9.9.9 port 22 ssh2\n",
        encoding="utf-8")
    use = [_use("read_lines", {"source": "auth.log"}, 1)]
    requests, out, _, _ = _hunt(tmp_path, monkeypatch, capsys, logs,
                                [_turn(*use), _turn(stop="end_turn"), _turn(stop="end_turn")])
    sent = json.loads(requests[1]["messages"][2]["content"][0]["content"])
    assert "\\x1b[2Jroot" in json.dumps(sent, ensure_ascii=False).replace("\\\\", "\\")
    assert "\x1b[2J" not in str(sent) + out
    for p in (tmp_path / "reports").iterdir():
        assert "\x1b[2J" not in p.read_text(encoding="utf-8")


# --- tool output ------------------------------------------------------------ #
def test_output_in_another_encoding_is_not_lost():
    r = recon._run([sys.executable, "-c",
                    r"import sys; sys.stdout.buffer.write(b'caf\xe9 open\n')"])
    assert "open" in r["stdout"]


def test_progress_line_codes_are_dropped():
    r = recon._run([sys.executable, "-c", r"print('\x1b[2K/admin (Status: 301)')"])
    assert r["stdout"].startswith("/admin")


def test_gobuster_paths_have_no_escape_codes():
    p = parsers.parse_gobuster("\x1b[2K/admin  (Status: 301) [Size: 178]\n")
    assert [x["path"] for x in p["results"]] == ["/admin"]


def test_ldap_counts_records_not_searches():
    body = ("### users: ldapsearch\n"
            "dn: cn=a,dc=lab,dc=htb\ncn: a\n\ndn: cn=b,dc=lab,dc=htb\ncn: b\n")
    assert parsers.parse_ldap_enum(body)["entry_count"] == 2


def test_share_names_may_contain_spaces():
    p = parsers.parse_smb_enum(
        "\tSharename       Type      Comment\n\t---------       ----      -------\n"
        "\tmy files        Disk      \n\tIPC$            IPC       IPC Service\n")
    assert [s["name"] for s in p["shares"]] == ["my files", "IPC$"]


def test_a_port_table_guess_is_marked():
    xml = ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
           '<address addr="10.0.0.1" addrtype="ipv4"/><ports>'
           '<port protocol="tcp" portid="31337"><state state="open"/>'
           '<service name="Elite" method="table" conf="3"/></port>'
           '</ports></host></nmaprun>')
    p = parsers.parse_nmap_xml(xml)
    assert any("Elite?" in line for line in console.highlights("run_nmap", p))
    s = AttackSurface()
    s.ingest("run_nmap", {}, p)
    detail = " ".join(c.detail for c in coverage(s))
    assert "could not identify (usually Elite)" in detail


@pytest.mark.parametrize("parse,text", [
    (parsers.parse_smb_enum, "files" + "\n" * 100_000),
    (parsers.parse_smb_enum, "\tSharename  Type  Comment\n\t" + "a " * 50_000),
    (parsers.parse_smb_ls, "  " + "a " * 50_000),
    (parsers.parse_smb_ls, "  a" + " D" * 50_000),
])
def test_crafted_listings_parse_quickly(parse, text):
    t = time.time()
    parse(text)
    assert time.time() - t < 2


def test_a_huge_number_in_json_is_not_a_crash():
    parsers.parse_whatweb_json('[{"target":"x","http_status":' + "9" * 5000 + "}]")
