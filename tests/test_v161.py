"""
tests/test_v161.py
==================
v1.6.1: ship.sh, the Redis password check, and two fixes from the first live
run of v1.6.0 (tests/fixtures/thm-vulnnet-internal-20261222/run-v1.6.0.txt).
"""

import os
import shutil
import socket
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent  # noqa: E402
import console  # noqa: E402
import envelope  # noqa: E402
import parsers  # noqa: E402
import state  # noqa: E402
from surface import AttackSurface, coverage, coverage_summary  # noqa: E402
from tools import recon  # noqa: E402

RUN = ROOT / "tests" / "fixtures" / "thm-vulnnet-internal-20261222" / "run-v1.6.0.txt"


# --------------------------------------------------------------------------- #
# the model knows how much the last scan covered
# --------------------------------------------------------------------------- #
def _prior(scope):
    return state.normalise({"timestamp": "20261222T155235Z", "surface": {
        "scanned": True, "scan_scope": scope, "open_ports": [22, 873]}})


def test_the_live_run_made_the_wrong_claim():
    text = RUN.read_text(encoding="utf-8")
    assert "probably redeployed" in text and "may always have been open" in text


@pytest.mark.parametrize("scope", ["top1000", "list", ""])
def test_a_narrow_prior_scan_is_declared(scope):
    text = state.kickoff_summary(_prior(scope))
    assert "may have been open all along" in text and "do not call it new" in text


def test_a_full_prior_scan_needs_no_caveat():
    text = state.kickoff_summary(_prior("all"))
    assert "all 65,535" in text and "open all along" not in text


def _surf(label):
    return {"scanned": True, "scan_scope": "all", "open_ports": [2049],
            "services": {2049: label}}


def test_nmap_naming_port_2049_either_way_is_not_a_change():
    before = {"surface": _surf("nfs 3-4")}
    assert state.diff(before, _surf("nfs_acl 3"))["unchanged"]
    assert state.diff(before, _surf("nfs 4"))["services_changed"]


# --------------------------------------------------------------------------- #
# Redis
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("reply,access", [
    ("+PONG", "open"), ("-NOAUTH Authentication required.", "password"),
    ("-DENIED Redis is running in protected mode", "protected"),
    ("HTTP/1.1 400 Bad Request", ""), ("", ""),
])
def test_what_redis_said(reply, access):
    assert parsers.parse_redis_ping(reply)["access"] == access


@pytest.fixture
def fake_redis(monkeypatch):
    monkeypatch.setattr(recon, "assert_authorized", lambda h: {"platform": "homelab"})
    got = []
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        c, _ = srv.accept()
        with c:
            got.append(c.recv(512))
            c.sendall(b"-NOAUTH Authentication required.\r\n")
            c.settimeout(2)
            try:
                got.append(c.recv(512))
            except OSError:
                pass
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1], got, t
    srv.close()


def test_ping_is_the_only_thing_sent(fake_redis):
    port, got, t = fake_redis
    r = recon.run_redis_check("127.0.0.1", port)
    t.join(3)
    assert got == [b"PING\r\n", b""]
    assert r["parsed"]["access"] == "password"
    assert console.highlights("run_redis_check", r["parsed"]) == ["Redis wants a password"]


def test_redis_checks_the_allowlist_first(monkeypatch):
    def deny(host):
        raise recon.NotAuthorizedError(host)
    monkeypatch.setattr(recon, "assert_authorized", deny)
    with pytest.raises(recon.NotAuthorizedError):
        recon.run_redis_check("10.9.9.9")


def test_the_redis_tool_takes_no_credentials():
    tool = next(t for t in agent.TOOLS if t["name"] == "run_redis_check")
    assert set(tool["input_schema"]["properties"]) == {"port"}


@pytest.mark.parametrize("access,ok", [("open", True), ("password", True),
                                       ("protected", True), ("", False)])
def test_redis_and_the_gate(access, ok):
    s = AttackSurface()
    s.ingest("run_nmap", {}, {"hosts": [{"ports": [
        {"port": 6379, "state": "open", "service": "redis"}]}]})
    name = "Redis on 6379 checked for a password"
    assert name in coverage_summary(coverage(s))["missed"]
    s.ingest("run_redis_check", {}, {"access": access})
    c = next(c for c in coverage(s) if c.name == name)
    assert c.satisfied is ok
    assert state.normalise({"coverage": {"missed": [name]}})["coverage"]["missed"] == [name]


def test_only_an_open_redis_is_a_finding():
    def keys(outcome):
        rep = {"target": "10.0.0.5", "platform": "thm", "started": "2026-12-22T16:11:48+00:00",
               "surface": {"service_outcome": {"redis:6379": outcome}}}
        return [f["key"] for f in envelope.from_recon(rep)["findings"]]
    assert "redis_without_password" in keys("ok")
    assert "redis_without_password" not in keys("refused")


# --------------------------------------------------------------------------- #
# ship.sh, against a throwaway repo and a local "GitHub"
# --------------------------------------------------------------------------- #
needs_tools = pytest.mark.skipif(
    os.name == "nt" or not all(shutil.which(t) for t in ("bash", "git", "unzip")),
    reason="ship.sh needs bash, git and unzip")


class Lab:
    def __init__(self, tmp):
        self.home, self.repo, self.remote = tmp / "home", tmp / "repo", tmp / "remote.git"
        (self.home / "Downloads").mkdir(parents=True)
        self.env = {**os.environ, "HOME": str(self.home), "SHIP_YES": "1",
                    "SHIP_SHARE": str(tmp / "share"),
                    "GIT_CONFIG_GLOBAL": str(self.home / ".gitconfig"),
                    "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}
        (self.home / ".gitconfig").write_text(
            "[user]\nname=t\nemail=t@example.com\n[init]\ndefaultBranch=main\n")
        self.git("init", "-q", "--bare", str(self.remote), cwd=tmp)
        self.git("init", "-q", str(self.repo), cwd=tmp)
        self.write(self.repo, "1.0.0")
        shutil.copy(ROOT / "ship.sh", self.repo / "ship.sh")
        self.git("add", "-A")
        self.git("commit", "-qm", "v1.0.0")
        self.git("tag", "v1.0.0")
        self.git("remote", "add", "origin", str(self.remote))
        self.git("push", "-q", "origin", "main", "v1.0.0")
        self.start = self.git("rev-parse", "HEAD")

    def write(self, where, version, test="def test_ok():\n    assert True\n"):
        (where / "version.py").write_text(f'__version__ = "{version}"\n')
        (where / "test_it.py").write_text(test)
        (where / ".gitignore").write_text("__pycache__/\n.pytest_cache/\n.ruff_cache/\n"
                                          "config/targets.yaml\n")
        (where / "CHANGELOG.md").write_text(
            f"# Changelog\n\n## [{version}] - 2026-12-22 - a title\n")

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def zip(self, version="1.1.0", extra=None, **kw):
        src = self.home / "src"
        src.mkdir(exist_ok=True)
        self.write(src, version, **kw)
        z = self.home / "Downloads" / f"ai-recon-agent-v{version}.zip"
        with zipfile.ZipFile(z, "w") as f:
            for p in src.iterdir():
                f.write(p, p.name)
            for name, body in (extra or {}).items():
                f.writestr(name, body)
        return z

    def ship(self, *args, answer=None):
        env = dict(self.env)
        if answer is not None:
            env.pop("SHIP_YES")
        r = subprocess.run(["bash", str(self.repo / "ship.sh"), *args], env=env, text=True,
                           input=answer or "", capture_output=True, timeout=120)
        return r.returncode, r.stdout + r.stderr

    def untouched(self):
        return (self.git("rev-parse", "HEAD") == self.start
                and self.git("ls-remote", "origin", "main").split()[0] == self.start
                and self.git("status", "--porcelain") == "")


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


@needs_tools
def test_ship_releases_a_zip(lab):
    z = lab.zip()
    (lab.repo / "config").mkdir()
    (lab.repo / "config" / "targets.yaml").write_text("mine")
    code, out = lab.ship()
    assert code == 0, out
    refs = lab.git("ls-remote", "origin")
    assert lab.git("rev-parse", "HEAD") in refs and "refs/tags/v1.1.0" in refs
    assert lab.git("log", "-1", "--format=%s") == "v1.1.0: a title"
    assert not z.exists()
    assert (lab.repo / "config" / "targets.yaml").read_text() == "mine"


@needs_tools
def test_ship_releases_a_branch(lab):
    lab.zip("1.0.0")   # an old release still in Downloads must not get in the way
    lab.git("checkout", "-qb", "work")
    lab.write(lab.repo, "1.2.0")
    lab.git("commit", "-qam", "v1.2.0: from a branch")
    lab.git("push", "-q", "origin", "work:claude/release")
    lab.git("checkout", "-q", "main")
    code, out = lab.ship()
    assert code == 0, out
    assert "refs/tags/v1.2.0" in lab.git("ls-remote", "origin")
    assert lab.git("log", "-1", "--format=%s") == "v1.2.0: from a branch"


@needs_tools
@pytest.mark.parametrize("kw,says", [
    ({"test": "def test_bad():\n    assert False\n"}, "Tests failed"),
    ({"extra": {"config/targets.yaml": "x"}}, "private files"),
    ({"extra": {"reports/2026.json": "x"}}, "private files"),
    ({"extra": {"notes.txt": "sk-ant-" + "a" * 30}}, "API key"),
    ({"version": "1.0.0", "extra": {"new.txt": "x"}}, "nothing new"),
])
def test_ship_refuses_and_puts_everything_back(lab, kw, says):
    lab.zip(**kw)
    code, out = lab.ship()
    assert code == 1 and says in out, out
    assert lab.untouched()


@needs_tools
def test_ship_does_nothing_without_a_yes(lab):
    lab.zip()
    code, out = lab.ship(answer="n\n")
    assert code == 1 and "You said no" in out and lab.untouched()


@needs_tools
def test_ship_puts_things_back_when_the_push_is_refused(lab):
    lab.zip()
    hook = lab.remote / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\nexit 1\n")
    hook.chmod(0o755)
    code, out = lab.ship()
    assert code == 1 and "push was refused" in out and lab.untouched()
    assert "v1.1.0" not in lab.git("tag")


@needs_tools
def test_ship_will_not_run_over_unsaved_work(lab):
    lab.zip()
    (lab.repo / "mine.txt").write_text("half done")
    code, out = lab.ship()
    assert code == 1 and "unsaved changes" in out
    assert (lab.repo / "mine.txt").read_text() == "half done"


@needs_tools
def test_ship_spots_an_empty_download(lab):
    (lab.home / "Downloads" / "ai-recon-agent-v1.1.0.zip").write_text("")
    code, out = lab.ship()
    assert code == 1 and "empty" in out and lab.untouched()


@needs_tools
def test_ship_takes_a_zip_from_the_shared_folder_and_leaves_it_there(lab, tmp_path):
    kept = tmp_path / "share" / "RELEASES" / "ai-recon-agent-v1.1.0.zip"
    kept.parent.mkdir(parents=True)
    shutil.move(lab.zip(), kept)
    code, out = lab.ship()
    assert code == 0, out
    assert "v1.1.0 is on GitHub" in out and kept.exists()


def test_no_test_runs_ship_against_the_real_shared_folder():
    """v1.10.7: one did, found the real release there, and tested it forever."""
    for f in (ROOT / "tests").glob("test_*.py"):
        body = f.read_text(encoding="utf-8")
        if '"ship.sh")' in body and "subprocess" in body and "HOME" in body:
            assert '"SHIP_SHARE"' in body, f.name
