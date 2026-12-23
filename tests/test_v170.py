"""
tests/test_v170.py
==================
v1.7.0: named sites. A lab box usually redirects to a hostname and serves its
real content only under that name; until now no tool could open one.
"""

import json
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent  # noqa: E402
import parsers  # noqa: E402
import safety  # noqa: E402
import state  # noqa: E402
from surface import AttackSurface, coverage  # noqa: E402
from tests import test_v075 as loop  # noqa: E402
from tests.test_v075 import session  # noqa: E402, F401
from tools import recon  # noqa: E402

HOST = "127.0.0.1"


@pytest.fixture
def box(monkeypatch):
    """A server that redirects to box.htb and serves pages only by name."""
    monkeypatch.setattr(recon, "assert_authorized", lambda t: {})
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            name = self.headers.get("Host", "")
            seen.append((name, self.path))
            port = self.server.server_port
            where = {"/away": "http://elsewhere.htb/", "/login": f"http://box.htb:{port}/in",
                     "/trick": "http://box.htb@10.10.10.66/"}.get(self.path)
            if name != "box.htb":
                where = "http://box.htb" + self.path
            body = b"<title>Real site</title>"
            if self.path == "/app.js":
                body = b"var x;\n" * 200 + b"fetch('/api/v2/users?id=1')"
            if self.path == "/long.txt":
                body = b"line\n" * 300 + b"THE END"
            self.send_response(302 if where else 200)
            if where:
                self.send_header("Location", where)
            self.send_header("X-Backend-Server", "office.box.htb")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer((HOST, 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_port, seen
    srv.shutdown()


# --- opening a named site --------------------------------------------------- #
def test_a_redirect_to_a_name_says_how_to_follow_it(box):
    p = recon.fetch_page(HOST, box[0])["parsed"]
    assert p["wants_vhost"] == "box.htb" and "vhost='box.htb'" in p["result"]


def test_the_named_site_opens_and_its_own_redirects_are_followed(box):
    port, seen = box
    r = recon.fetch_page(HOST, port, vhost="Box.HTB.", path="/login")
    assert r["parsed"]["title"] == "Real site" and r["parsed"]["status"] == 200
    assert seen[-1] == ("box.htb", "/in") and "(Host: box.htb)" in r["command"]


@pytest.mark.parametrize("path", ["/away", "/trick"])
def test_a_named_site_cannot_send_it_elsewhere(box, path):
    port, seen = box
    r = recon.fetch_page(HOST, port, vhost="box.htb", path=path)
    assert r["parsed"]["status"] == 302 and seen[-1][1] == path


@pytest.mark.parametrize("bad", ["10.10.10.66", "[::1]", "a b", "x\r\nY: z", "box.htb:80",
                                 "http://box.htb", "-x", "box.htb@10.0.0.1"])
def test_a_vhost_must_be_a_plain_name(bad):
    with pytest.raises(safety.NotAuthorizedError):
        safety.validate_vhost(bad)


def test_every_web_tool_connects_to_the_target_and_only_names_the_site(monkeypatch):
    seen = []
    monkeypatch.setattr(recon, "assert_authorized", lambda t: {})
    monkeypatch.setattr(recon, "_require_binary", lambda b, *a: b)
    monkeypatch.setattr(recon, "resolve_wordlist", lambda w: Path("/w"))
    monkeypatch.setattr(recon, "_run", lambda cmd, **k: seen.append(cmd) or {"stdout": ""})
    for name in ("run_whatweb", "run_gobuster", "run_ffuf"):
        agent.dispatch_tool(name, {"vhost": "dev.box.htb", "https": True, "port": 443}, "10.0.0.1")
        cmd = seen[-1]
        assert any("https://10.0.0.1:443" in a for a in cmd)
        assert any(a.replace(" ", "") == "Host:dev.box.htb" for a in cmd)
    assert "-sni" in seen[-1]


# --- reading more of what comes back ---------------------------------------- #
def test_unusual_headers_and_names_reach_the_model(box):
    p = recon.fetch_page(HOST, box[0], vhost="box.htb")["parsed"]
    assert p["headers"]["X-Backend-Server"] == "office.box.htb"
    assert "office.box.htb" in p["hostnames_seen"] and "Date" not in p["headers"]


def test_plain_text_and_script_paths_are_not_cut_off(box):
    assert "THE END" in recon.fetch_page(HOST, box[0], vhost="box.htb",
                                         path="/long.txt")["parsed"]["preview"]
    assert "/api/v2/users" in recon.fetch_page(HOST, box[0], vhost="box.htb",
                                               path="/app.js")["parsed"]["endpoints"]


def test_hostnames_from_a_page_are_lab_names_only():
    text = "dev.box.htb cdn.jquery.com me@mail.box.htb 10.10.10.5 app.js http://api.box.htb/x"
    assert parsers.hostnames_in(text) == ["dev.box.htb", "api.box.htb"]


# --- the gate --------------------------------------------------------------- #
def _surface():
    s = AttackSurface()
    s.ingest("run_nmap", {}, {"open_ports": [80], "scope": "all", "hosts": [{"ports": [
        {"port": 80, "state": "open", "service": "http"}]}]}, {"returncode": 0})
    return s


def _states(s):
    return {c.name: c.state for c in coverage(s)}


HITS = {"results": [{"input": "admin", "status": 200}]}
SITE = "Site dev.box.htb on 80 content-enumerated"


def test_a_site_that_was_found_must_be_opened():
    s = _surface()
    s.ingest("run_ffuf", {"mode": "vhost", "domain": "box.htb"},
             {"results": [{"input": "dev", "status": 200}]}, {"returncode": 0})
    assert _states(s)[SITE] == "miss"
    s.ingest("run_ffuf", {"vhost": "dev.box.htb"}, HITS, {"returncode": 0})
    got = _states(s)
    assert got[SITE] == "pass"
    assert got["Web service on 80 content-enumerated"] == "miss"     # a different site
    assert s.summary()["site_paths"] == {"dev.box.htb:80": {"/admin": 200}}
    assert not s.summary()["paths"].get(80)


def test_scanning_the_site_a_port_redirects_to_covers_the_port():
    s = _surface()
    s.ingest("fetch_page", {}, {"status": 301, "wants_vhost": "box.htb"}, {"returncode": 301})
    s.ingest("run_gobuster", {"vhost": "box.htb"}, HITS, {"returncode": 0})
    got = _states(s)
    assert got["Site box.htb on 80 content-enumerated"] == "pass"
    assert got["Web service on 80 content-enumerated"] == "pass"


def test_a_port_that_serves_nothing_without_a_name_is_covered_by_its_site():
    s = _surface()
    s.ingest("run_gobuster", {"vhost": "box.htb"}, HITS, {"returncode": 0})
    assert _states(s)["Web service on 80 content-enumerated"] == "miss"
    s.ingest("fetch_page", {}, None, {"returncode": None, "stderr": "closed"})
    assert _states(s)["Web service on 80 content-enumerated"] == "pass"


def test_a_wildcard_does_not_create_hundreds_of_sites():
    s = _surface()
    s.ingest("run_ffuf", {"mode": "vhost", "domain": "box.htb"},
             {"results": [{"input": f"a{i}", "status": 200} for i in range(200)]}, {"returncode": 0})
    assert not s.sites


def test_an_opened_site_is_remembered(tmp_path):
    s = _surface()
    s.ingest("run_gobuster", {"vhost": "dev.box.htb"}, HITS, {"returncode": 0})
    state.save_snapshot("10.0.0.1", "htb", s.summary(), {}, [
        {"tool": "run_gobuster", "input": {"vhost": "dev.box.htb"}}], root=tmp_path,
        now=datetime.now(timezone.utc))
    later = _surface()
    later.seed_from_state(state.load_latest("10.0.0.1", tmp_path))
    later.sites[("dev.box.htb", 80)] = False
    got = _states(later)
    assert got[SITE] == "prior" and got["Web service on 80 content-enumerated"] == "miss"


# --- SNMP ------------------------------------------------------------------- #
def test_snmp_asks_only_for_the_public_description(monkeypatch):
    seen = []
    monkeypatch.setattr(recon, "assert_authorized", lambda t: {})
    monkeypatch.setattr(recon, "_require_binary", lambda b, *a: b)
    monkeypatch.setattr(recon, "_run", lambda cmd, **k: seen.append(cmd) or {
        "stdout": '.1.3.6.1.2.1.1.1.0 "Linux box 5.4\nsecond line"\n.1.3.6.1.2.1.1.4.0 joe\n'})
    p = agent.dispatch_tool("run_snmp_check", {"community": "private"}, "10.0.0.1")["parsed"]
    assert p["answered"] and p["contact"] == "joe" and "second line" in p["description"]
    assert seen[0][seen[0].index("-c") + 1] == "public" and "private" not in seen[0]


def test_snmp_silence_is_not_called_closed():
    p = parsers.parse_snmp_system("", recon.SNMP_OIDS)
    assert not p["answered"] and "cannot tell" in p["result"]


# --- running out of turns --------------------------------------------------- #
def test_the_model_is_warned_before_the_last_turns(session, monkeypatch):  # noqa: F811
    monkeypatch.setattr(agent, "MAX_TURNS", agent.WRAP_UP_AT + 1)
    texts = []
    real = agent.caching.with_cache_breakpoint
    monkeypatch.setattr(agent.caching, "with_cache_breakpoint",
                        lambda m: (texts.append(json.dumps(m, default=str)), real(m))[1])
    session(list(loop.COMPLETE))
    assert "turns are left" in texts[1] and texts[-1].count("turns are left") == 1
