"""v1.11.0: doors.py asks one question, tells the truth about the answer, and does nothing else."""
from __future__ import annotations

import socket
import threading
import time

import pytest

import agent
import console
import doors
import envelope
import state
import surface

HTTP = b"HTTP/1.1 %s\r\n%sContent-Length: %d\r\n\r\n%s"


def http(status=b"200 OK", head=b"", body=b""):
    return HTTP % (status, head, len(body), body)


@pytest.fixture
def server(monkeypatch):
    """server(first, reply) greets with `first`, answers whatever comes with `reply`."""
    monkeypatch.setattr(doors, "assert_authorized", lambda host: {})
    monkeypatch.setattr(doors, "TIMEOUT", 1.0)
    monkeypatch.setattr(doors, "TLS_FIRST", set())
    socks, got = [], []

    def start(first=b"", reply=b"", talk=None):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(8)
        socks.append(s)

        def one(c):
            with c:
                try:
                    if talk:
                        return talk(c)
                    if first:
                        c.sendall(first)
                    c.settimeout(2)
                    for part in reply if isinstance(reply, list) else [reply]:
                        got.append(c.recv(4096))
                        c.sendall(part)
                    got.append(c.recv(4096))
                except OSError:
                    pass

        def run():
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                threading.Thread(target=one, args=(c,), daemon=True).start()
        threading.Thread(target=run, daemon=True).start()
        return s.getsockname()[1]
    start.got = got
    yield start
    for s in socks:
        s.close()


MYSQL = b"\x0a8.0.46\0" + b"\1\0\0\0" + b"12345678" + b"\0"
CASES = [
    ("memcached", b"", b"VERSION 1.6.24\r\n", "open"),
    ("memcached", b"", b"CLIENT_ERROR unauthenticated\r\n", "login"),
    ("mqtt", b"", b"\x20\x02\0\0", "open"),
    ("mqtt", b"", b"\x20\x02\0\x05", "login"),
    ("mqtt", b"", b"\x20\x02\0\x02", "refused"),
    ("vnc", b"RFB 003.008\n", b"\x02\x01\x02", "open"),
    ("vnc", b"RFB 003.008\n", b"\x01\x02", "login"),
    ("vnc", b"RFB 003.008\n", b"\x00\0\0\0\x04nope", "refused"),
    ("vnc", b"RFB 003.003\n", b"\0\0\0\x01", "open"),
    ("mysql", b"\x17\0\0\0" + MYSQL + b"\xff\xff", b"", "info"),
    ("mysql", b"\x0c\0\0\0\xff\x6a\x04not today", b"", "refused"),
    ("postgresql", b"", b"S", "info"),
    ("zookeeper", b"", b"srvr is not executed because it is not in the whitelist.\n", "info"),
    ("smtp", b"220 mail ESMTP\r\n", b"250-mail\r\n250 STARTTLS\r\n", "info"),
    ("smtp", b"554 go away\r\n", b"", "refused"),
    ("imap", b"* OK ready\r\n", b"* CAPABILITY IMAP4rev1 LOGINDISABLED\r\na OK\r\n", "info"),
    ("imap", b"* PREAUTH hello\r\n", b"", "open"),
    ("pop3", b"+OK ready\r\n", b"+OK\r\nUSER\r\n.\r\n", "info"),
    ("docker", b"", http(body=b'{"ApiVersion":"1.56","Version":"29.9.3"}'), "open"),
    ("docker", b"", http(body=b'{"hello":"world"}'), ""),
    ("docker-registry", b"", http(b"401 no", b"Docker-Distribution-Api-Version: registry/2.0\r\n"), "login"),
    ("docker-registry", b"", http(body=b"{}"), ""),
    ("proxy", b"", http(b"503 no", b"X-Squid-Error: ERR_CONNECT_FAIL 111\r\n"), "open"),
    ("proxy", b"", http(b"403 no", b"X-Squid-Error: ERR_ACCESS_DENIED 0\r\n"), "refused"),
    ("proxy", b"", http(b"407 who"), "login"),
    # An ordinary web server with its backend down is not an open proxy.
    ("proxy", b"", http(b"502 Bad Gateway", b"Server: nginx\r\n"), ""),
    ("proxy", b"", http(b"404 no", b"Server: Apache\r\n"), ""),
]


@pytest.mark.parametrize("service,first,reply,access", CASES)
def test_what_each_service_said(server, service, first, reply, access):
    r = doors.ask("127.0.0.1", service, server(first, reply))
    assert r["parsed"]["access"] == access
    assert r["returncode"] == (0 if access else 1)
    assert ("means" in r["parsed"]) == (access == "open")
    console.highlights("run_door_check", r["parsed"])


def test_logins_in_the_clear_are_noted(server):
    r = doors.ask("127.0.0.1", "smtp", server(b"220 x\r\n", b"250-x\r\n250 AUTH PLAIN\r\n"))
    assert r["parsed"]["notes"] == ["it accepts logins before encryption starts",
                                    "it offers no encryption"]


def test_the_proxy_is_only_asked_for_the_target_itself(server):
    doors.ask("127.0.0.1", "proxy", server(b"", http(b"407 who")))
    assert server.got[0].startswith(b"GET http://127.0.0.1:65535/ HTTP/1.0\r\n")


def test_mqtt_sends_no_user_name_or_password(server):
    doors.ask("127.0.0.1", "mqtt", server(b"", b"\x20\x02\0\0"))
    time.sleep(0.1)
    assert server.got[0][9] == 0x02            # clean session, and neither login flag
    assert server.got[1:2] == [b"\xe0\x00"]    # then it leaves


def test_a_redirect_is_not_followed(server):
    p = server(b"", http(b"302 Found", b"Location: http://10.99.99.99/\r\n"))
    for service in ("docker", "docker-registry", "proxy"):
        assert doors.ask("127.0.0.1", service, p)["parsed"]["access"] == ""


@pytest.mark.parametrize("drip", [b"X-A: b\r\n", b"2"])
def test_a_slow_drip_cannot_hold_it(server, drip):
    def talk(c):
        c.sendall(b"HTTP/1.1 200 OK\r\n")
        while True:
            c.sendall(drip)
            time.sleep(0.05)
    p = server(talk=talk)
    for service in ("docker", "smtp"):
        began = time.monotonic()
        assert doors.ask("127.0.0.1", service, p)["parsed"]["access"] == ""
        assert time.monotonic() - began < 4


def test_escape_codes_and_junk_do_not_get_through(server):
    r = doors.ask("127.0.0.1", "memcached", server(b"", b"VERSION \x1b[2J" + b"A" * 900 + b"\r\n"))
    assert "\x1b" not in str(r) and len(r["parsed"]["version"]) <= 60
    deep = doors.ask("127.0.0.1", "docker", server(b"", http(body=b"[" * 30_000)))
    assert deep["parsed"]["access"] == ""


def test_the_allowlist_comes_first(monkeypatch):
    def deny(host):
        raise doors_error(host)
    doors_error = type("Denied", (Exception,), {})
    monkeypatch.setattr(doors, "assert_authorized", deny)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("connected"))
    with pytest.raises(doors_error):
        doors.ask("10.9.9.9", "docker", 2375)


def test_the_tool_has_no_room_for_a_login():
    tool = next(t for t in agent.TOOLS if t["name"] == "run_door_check")
    props = tool["input_schema"]["properties"]
    assert set(props) == {"service", "port"} and props["service"]["enum"] == list(doors.SERVICES)
    assert set(doors._ASKS) == set(doors.SERVICES) == set(doors._TALK) | set(doors._WEB)
    assert set(doors.FIX) == set(doors.OPEN_MEANS)


def scan(*ports):
    s = surface.AttackSurface()
    s.ingest("run_nmap", {}, {"hosts": [{"ports": [
        {"port": p, "state": "open", "service": svc, "product": prod, "guess": guess}
        for p, svc, prod, guess in ports]}]})
    return s


def states(s):
    return {c.name: c.state for c in surface.coverage(s)}


def test_a_proxy_is_not_a_website_but_a_web_server_is():
    s = scan((3128, "http-proxy", "Squid http proxy", False), (5000, "http", "Docker Registry", False),
             (8080, "http-proxy", "HAProxy http proxy", False), (80, "http", "nginx", False))
    assert set(s.web_ports) == {80, 8080}
    assert s.doors == {3128: "proxy", 5000: "docker-registry"}


def test_guessed_ports_use_the_port_and_known_ones_do_not():
    s = scan((2181, "eforward", "", True), (11211, "http", "nginx", False))
    assert s.doors == {2181: "zookeeper"} and set(s.web_ports) == {11211}


def test_the_gate_asks_until_it_has_been_done():
    s = scan((2375, "docker", "Docker", False), (3632, "distccd", "distccd", False))
    name = "docker on 2375 asked who it lets in"
    assert states(s)[name] == "miss"
    s.ingest("run_door_check", {}, {"service": "docker", "port": 2375, "access": ""})
    assert states(s)[name] == "blocked"
    s.ingest("run_door_check", {}, {"service": "docker", "port": 2375, "access": "open"})
    assert states(s)[name] == "pass"
    left = next(c for c in surface.coverage(s) if c.state == "uncovered")
    assert "3632" in left.name and "compile server" in left.detail


def test_asking_a_website_the_wrong_question_keeps_it_a_website():
    s = scan((80, "http", "nginx", False))
    s.ingest("run_door_check", {}, {"service": "proxy", "port": 80, "access": ""})
    assert 80 in s.web_ports and not s.doors


def test_the_answer_survives_to_the_next_session_and_junk_does_not():
    kept = state._service_outcome_map({"door:docker:2375": "ok", "door:x y:1": "ok",
                                       "door:docker:2375\n": "ok"})
    assert "door:docker:2375" in kept and "door:x y:1" not in kept


@pytest.mark.parametrize("outcome,found", [("ok", True), ("refused", False), ("blocked", False)])
def test_only_an_open_one_is_a_finding(outcome, found):
    report = {"target": "10.10.10.10", "started": "2026-12-24T10:00:00",
              "surface": {"service_outcome": {"door:docker:2375": outcome}}}
    hits = [f for f in envelope.from_recon(report)["findings"]
            if "Docker controls the whole machine" in str(f)]
    assert bool(hits) is found
