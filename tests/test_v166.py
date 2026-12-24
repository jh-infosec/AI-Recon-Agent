"""
tests/test_v166.py
==================
v1.6.6: the third sandbox round. Servers that lie about what exists, an API
that dies mid-session, a model that sends nonsense, and zips with traps in them.
"""

import json
import os
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent  # noqa: E402
import collect  # noqa: E402
import completeness  # noqa: E402
import parsers  # noqa: E402
from surface import AttackSurface, coverage  # noqa: E402
from tests import test_v075 as loop  # noqa: E402
from tests.test_v075 import session  # noqa: E402, F401
from tools import recon  # noqa: E402


# --- servers that lie ------------------------------------------------------- #
def _hits(n, status=200, length=20, words=3, lines=1, name="w"):
    return [{"input": f"{name}{i}", "status": status, "length": length,
             "words": words, "lines": lines} for i in range(n)]


def _judge(results, sent=300, errors=0, mode="dir"):
    err = f":: Progress: [1/{sent}] :: Errors: 0 ::\r:: Progress: [{sent}/{sent}] :: Errors: {errors} ::"
    return parsers.judge_fuzz_result(
        {"results": results, "count": len(results), "mode": mode}, err)


def test_a_site_that_finds_everything_keeps_only_what_differs():
    p = _judge(_hits(299) + _hits(1, length=900, words=80, name="admin"))
    assert [r["input"] for r in p["results"]] == ["admin0"] and p["count"] == 1
    assert "299 of 300" in p["result"] and not p.get("partial")


def test_a_page_that_echoes_the_address_is_still_the_same_page():
    hits = _hits(300)
    for i, r in enumerate(hits):
        r["length"] = 100 + i % 13
    assert _judge(hits)["results"] == []


def test_random_answers_are_not_reported_as_paths():
    hits = [{**r, "status": (200, 301, 403)[i % 3], "words": i} for i, r in enumerate(_hits(200))]
    p = _judge(hits)
    assert p["results"] == [] and "cannot be told" in p["parse_warning"]


def test_an_ordinary_site_is_left_alone():
    hits = _hits(25) + _hits(12, status=403, length=277, name="ht")
    p = _judge(hits, sent=4600)
    assert p["results"] == hits and "same_answer" not in p and not p.get("partial")


@pytest.mark.parametrize("mode", ["dir", "vhost"])
@pytest.mark.parametrize("hits,errors", [(_hits(200, status=429), 0), ([], 80)])
def test_lost_or_refused_requests_make_it_partial(mode, hits, errors):
    p = _judge(hits, errors=errors, mode=mode)
    assert p["partial"] is True and p["results"] == [] and "MISSING DOES NOT MEAN" in p["result"]


def test_an_unfinished_vhost_fuzz_is_not_a_pass():
    def state(parsed, result):
        s = AttackSurface()
        s.hostnames.add("box.htb")
        s.web_ports[80] = False
        s.open_ports.add(80)
        s.scanned = True
        s.ingest("run_ffuf", {"mode": "vhost", "domain": "box.htb"}, parsed, result)
        return {c.name: c.state for c in coverage(s)}["Virtual hosts fuzzed for box.htb"]
    assert state({"results": []}, {"returncode": 0}) == "pass"
    assert state({"results": [], "partial": True}, {"returncode": 0}) == "partial"
    assert state({"results": [], "parse_error": "x"}, {"returncode": 1}) == "partial"
    assert state(None, {"returncode": None}) == "partial"


def test_gobuster_keeps_what_it_found_before_the_limit():
    r = recon._run([sys.executable, "-uc",
                    "import time; print('/admin (Status: 301)'); time.sleep(30)"], timeout=2)
    assert r["timed_out"] is True and "/admin" in r["stdout"]


# --- decoy ports ------------------------------------------------------------ #
def _scan(ports):
    return {"open_ports": [p["port"] for p in ports], "hosts": [{"ports": ports}]}


def _port(n, **k):
    return {"port": n, "state": "open", "service": "ssh", "product": "OpenSSH", "version": "9", **k}


def test_identical_banners_in_bulk_are_folded_and_said():
    p = parsers.fold_decoys(_scan([_port(n) for n in [22, *range(20000, 20150)]]
                                  + [_port(8009, service="ajp13", product="Jserv")]))
    assert p["open_ports"] == [22, 8009] and p["decoy_count"] == 150
    assert "20000 to 20149" in p["scope_note"]


def test_a_sweep_where_every_port_answers_is_read_whole():
    # 65,535 ports of nmap XML; a shorter cut made the sweep look failed.
    line = ('<port protocol="tcp" portid="65535"><state state="open" reason="syn-ack" '
            'reason_ttl="63"/><service name="unknown" method="table" conf="3"/></port>\n')
    assert recon.NMAP_PARSE_CHARS > 65535 * len(line)


@pytest.mark.parametrize("ports", [
    [_port(n, product="", guess=True) for n in range(1, 60)],
    [_port(n, service="msrpc", product="Microsoft Windows RPC") for n in range(49152, 49200)],
])
def test_a_big_real_host_is_not_a_decoy(ports):
    assert parsers.fold_decoys(_scan(ports))["open_ports"] == [p["port"] for p in ports]


# --- the API and the model -------------------------------------------------- #
def test_an_api_failure_still_saves_state_and_coverage(session, monkeypatch):  # noqa: F811
    turns = [t for t in loop.COMPLETE][:1]

    class Dies(list):
        def pop(self, _i=0):
            if not self:
                raise PermissionError("key revoked")
            return super().pop(0)
    code, doc, reports = session(Dies(turns))
    assert code == agent.EXIT_ERROR and "API call failed" in doc["incomplete_reason"]
    assert doc["coverage"] and list((reports.parent / "state").rglob("*.json"))


@pytest.mark.parametrize("bad", [[1], None, "x", {"port": {"a": 1}}, {"port": float("inf")},
                                 {"port": [80]}])
def test_nonsense_arguments_are_named(bad):
    assert completeness.input_problem(bad)


def test_ordinary_arguments_pass():
    assert completeness.input_problem({"port": 80, "https": False, "sources": ["a"], "x": None}) == ""


@pytest.mark.parametrize("bad", [[1], None, {"port": {"a": 1}}, {"port": "80/tcp"}])
def test_a_malformed_call_does_not_end_the_session(session, monkeypatch, bad):  # noqa: F811
    real = loop._dispatch
    monkeypatch.setattr(loop, "_dispatch", lambda n, i, t: (
        real(n, i, t) if i.get("port") != "80/tcp" else (_ for _ in ()).throw(ValueError("port"))))
    first = loop.COMPLETE[0]
    call = SimpleNamespace(type="tool_use", id="bad1", name="run_whatweb", input=bad)
    odd = SimpleNamespace(**{**vars(first), "content": [*first.content, call]})
    code, doc, _ = session([odd, *loop.COMPLETE[1:]])
    assert code == 0 and doc["summary"]


# --- collecting twice ------------------------------------------------------- #
def test_collecting_twice_does_not_nest_a_second_copy(tmp_path, monkeypatch, capsys):
    now = datetime.now(timezone.utc)
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps({"target": "10.9.9.1", "ended": (now - timedelta(minutes=9)).isoformat(),
                               "started": (now - timedelta(minutes=12)).isoformat()}))
    monkeypatch.setattr(collect.paths, "HOME", tmp_path)
    monkeypatch.setattr(collect, "assert_authorized", lambda h: {"platform": "homelab"})
    monkeypatch.setattr(collect, "is_this_machine", lambda h: False)

    def run(cmd, **_k):
        if cmd[0] == "scp":
            dest = Path(cmd[-1])
            dest = dest / "inner" if dest.exists() else dest
            dest.mkdir()
            (dest / "ssh.log").write_text("x\n")
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(collect.subprocess, "run", run)
    for _ in range(2):
        assert collect.main(["--recon", str(rep), "--user", "kali"]) == 0
    assert len(list((tmp_path / "logs").iterdir())) == 2
    assert not list((tmp_path / "logs").glob("*/inner"))


# --- ship.sh ---------------------------------------------------------------- #
@pytest.fixture
def shop(tmp_path):
    if not all(shutil.which(x) for x in ("bash", "git", "unzip")):
        pytest.skip("needs bash, git and unzip")

    def git(*a, cwd):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=cwd,
                       check=True, capture_output=True)
    remote, repo = tmp_path / "remote.git", tmp_path / "repo"
    git("init", "-q", "--bare", "-b", "main", str(remote), cwd=tmp_path)
    git("init", "-q", "-b", "main", str(repo), cwd=tmp_path)
    shutil.copy(ROOT / "ship.sh", repo)
    (repo / "version.py").write_text('__version__ = "1.6.6"\n')
    (repo / ".gitignore").write_text("config/targets.yaml\n")
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "v1.6.6", cwd=repo)
    git("tag", "v1.6.6", cwd=repo)
    git("remote", "add", "origin", str(remote), cwd=repo)
    git("push", "-q", "origin", "main", "v1.6.6", cwd=repo)
    (repo / "config").mkdir()
    (repo / "config" / "targets.yaml").write_text("mine\n")
    (tmp_path / "Downloads").mkdir()

    def ship(version, extra=()):
        with zipfile.ZipFile(tmp_path / "Downloads" / f"ai-recon-agent-v{version}.zip", "w") as z:
            z.writestr("version.py", f'__version__ = "{version}"\n')
            for name in extra:
                z.writestr(name, "planted\n")
        r = subprocess.run(["bash", str(repo / "ship.sh")], input="n\n", text=True,
                           capture_output=True, env={**os.environ, "HOME": str(tmp_path),
                                                      "SHIP_SHARE": str(tmp_path / "share")})
        return r.stdout + r.stderr
    return repo, ship


def test_an_older_leftover_zip_is_not_an_upgrade(shop):
    repo, ship = shop
    assert "nothing new" in ship("1.6.5")
    assert '"1.6.6"' in (repo / "version.py").read_text()


@pytest.mark.parametrize("name", ["./config/targets.yaml", "config//targets.yaml",
                                  "a/../config/targets.yaml", ".git/hooks/pre-commit", "/tmp/x"])
def test_a_zip_cannot_reach_private_files_or_git(shop, name):
    repo, ship = shop
    assert "unsafe file names" in ship("1.6.7", [name])
    assert (repo / "config" / "targets.yaml").read_text() == "mine\n"
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()
