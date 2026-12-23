"""
tests/test_v1100.py
===================
v1.10.0: `./start`, the menu, and commands that say what to type next. What
matters most here is what the menu must not do: add a target, save the key, or
spend money without a yes.
"""

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import apiclient  # noqa: E402
import console  # noqa: E402
import menu  # noqa: E402
import paths  # noqa: E402
import safety  # noqa: E402

KEY = "sk-ant-api03-" + "A" * 90
GOOD = "authorized_targets:\n  - host: 10.10.10.10\n    platform: homelab\n    note: lab\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    for name, sub in (("HOME", ""), ("CONFIG_DIR", "config"), ("REPORTS_DIR", "reports"), ("STATE_DIR", "state"),
                      ("WORDLISTS_DIR", "wordlists"), ("TARGETS_FILE", "config/targets.yaml")):
        monkeypatch.setattr(paths, name, tmp_path / sub)
    monkeypatch.setattr(safety, "CONFIG_PATH", paths.TARGETS_FILE)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("AI_RECON_MENU_TEST", "1")
    paths.init_home()
    return tmp_path


def play(monkeypatch, *answers, keys=()):
    """Answer the menu's questions in order; running out is Ctrl+D. Returns what ran."""
    left, ks, ran = list(answers), list(keys), []

    def fake_input(prompt=""):
        print(prompt, end="")
        if not left:
            raise EOFError
        return left.pop(0)

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr("getpass.getpass", lambda *_: ks.pop(0) if ks else "")
    monkeypatch.setattr(menu, "run", lambda *a: ran.append(a) or 0)
    monkeypatch.setattr(menu, "network_hint", lambda *_: "")
    assert menu.main([]) == 0
    return ran


def test_a_scan_from_the_menu(home, monkeypatch, capsys):
    paths.TARGETS_FILE.write_text(GOOD, encoding="utf-8")
    assert play(monkeypatch, "1", "1", "y", "q", keys=[KEY]) == [("agent.py", "--target", "10.10.10.10")]
    assert KEY not in capsys.readouterr().out


@pytest.mark.parametrize("answers", [("1", "1", ""), ("1", "1", "n"), ("2", "s", "", ""), ("1", ""), ("1", "7")])
def test_nothing_runs_without_a_yes(home, monkeypatch, answers):
    paths.TARGETS_FILE.write_text(GOOD, encoding="utf-8")
    assert play(monkeypatch, *answers, keys=[KEY]) == []


def test_no_key_means_no_run(home, monkeypatch):
    paths.TARGETS_FILE.write_text(GOOD, encoding="utf-8")
    assert play(monkeypatch, "1", "1", "y", "y", "q", keys=["", ""]) == []


def test_the_menu_never_writes_a_target(home, monkeypatch):
    """Only the editor changes the file. An address typed at any question is not added."""
    before = paths.TARGETS_FILE.read_bytes()
    monkeypatch.setenv("EDITOR", "true")
    monkeypatch.delenv("VISUAL", raising=False)
    assert play(monkeypatch, "1", "10.10.10.5", "e", "", "10.10.10.5", "", "10.10.10.5", "q") == []
    assert paths.TARGETS_FILE.read_bytes() == before
    source = (ROOT / "menu.py").read_text(encoding="utf-8")
    assert "write_text" not in source and "write_bytes" not in source and '"w"' not in source


def test_the_key_is_never_stored(home, monkeypatch):
    paths.TARGETS_FILE.write_text(GOOD, encoding="utf-8")
    play(monkeypatch, "6", "2", "", "1", "1", "y", "q", keys=[KEY])
    assert not [p for p in home.rglob("*") if p.is_file() and KEY.encode() in p.read_bytes()]


def test_key_cleanup_and_half_a_key(monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    given = ["hello", KEY[:20], f'  "{KEY[:50]}\n{KEY[50:]}" ']
    monkeypatch.setattr("getpass.getpass", lambda *_: given.pop(0))
    assert apiclient.ask_for_key() == KEY and os.environ["ANTHROPIC_API_KEY"] == KEY
    out = capsys.readouterr().out
    assert out.count("doesn't look like a whole key") == 2 and "sk-ant-api03" not in out


def test_without_a_terminal_the_key_is_not_asked_for(monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert apiclient.get_key() == ""
    assert "read -rs ANTHROPIC_API_KEY" in capsys.readouterr().out


def test_out_of_credit_is_said_plainly():
    e = type("BadRequestError", (Exception,), {})("Error code: 400 - Your credit balance is too low to access")
    assert "out of credit" in apiclient.explain(e) and "bug in the agent" not in apiclient.explain(e)


@pytest.mark.parametrize("text, says", [
    ("authorized_targets:\n\t- host: 10.10.10.10\n", "line 2. There is a Tab"),
    ("authorized_targets:\n  - host: 10.10.10.10\n     platform: thm\n", "line 3"),
])
def test_a_broken_allowlist_names_the_line_and_allows_nothing(home, text, says):
    paths.TARGETS_FILE.write_text(text, encoding="utf-8")
    with pytest.raises(safety.NotAuthorizedError, match=says):
        safety.assert_authorized("10.10.10.10")


def test_an_entry_without_host_is_pointed_out(home, capsys):
    paths.TARGETS_FILE.write_text("authorized_targets:\n  - 10.10.10.10\n", encoding="utf-8")
    with pytest.raises(safety.NotAuthorizedError):
        safety.assert_authorized("10.10.10.10")
    assert "write it as `- host:" in capsys.readouterr().err
    assert "write it as" in menu.allowed()[1]


def _report(d, name, **kw):
    doc = {"schema": "ai-recon-agent/recon-report", "target": "10.10.10.10", "platform": "homelab",
           "started": "2026-12-23T20:00:00+00:00", "summary": {"summary": "s"}, **kw}
    (d / name).write_text(json.dumps(doc), encoding="utf-8")


def test_reports_are_listed_newest_first_and_junk_is_skipped(home):
    d = paths.REPORTS_DIR
    _report(d, "a.json", started="2026-12-01T00:00:00+00:00")
    _report(d, "b.json", target="\x1b[2Jevil", incomplete_reason="x")
    _report(d, "h.json", schema="ai-recon-agent/hunt-report", summary=None, started=None)
    _report(d, "x.findings.json")
    (d / "bad.json").write_text("{", encoding="utf-8")
    (d / "list.json").write_text("[]", encoding="utf-8")
    found = menu.reports()
    assert [r["path"].name for r in found] == ["b.json", "a.json", "h.json"]
    assert "\x1b" not in menu.label(found[0]) and "incomplete" in menu.label(found[0])
    assert "unknown date" in menu.label(found[2])


def test_purple_from_the_menu_uses_the_chosen_reports(home, monkeypatch):
    _report(paths.REPORTS_DIR, "r.json")
    _report(paths.REPORTS_DIR, "hunt_1.json", schema="ai-recon-agent/hunt-report", workspace="logs/x")
    monkeypatch.setattr(menu, "my_address", lambda _h: "10.10.10.5")
    (ran,) = play(monkeypatch, "3", "1", "1", "", "y", "q", keys=[KEY])
    assert ran[0] == "purple.py" and ran[-2:] == ("--attacker-ip", "10.10.10.5")
    assert ran[2].endswith("r.json") and ran[4].endswith("hunt_1.json")


def test_the_timer_shows_only_on_a_terminal(monkeypatch):
    class Tty(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setattr(console, "WORKING_DELAY", 0.01)
    for out, shown in ((Tty(), True), (io.StringIO(), False)):
        monkeypatch.setattr(sys, "stdout", out)
        with console.working("Scanning ports"):
            time.sleep(0.1)
        assert ("Scanning ports, 0s" in out.getvalue()) == shown
        assert not shown or out.getvalue().endswith("\r\033[K")


def test_every_tool_has_a_plain_name():
    import agent
    assert {t["name"] for t in agent.TOOLS} - {"finish_session"} <= set(console.TOOL_LABELS)


@pytest.mark.parametrize("args, says", [
    (["agent.py"], "which box?"), (["hunt.py"], "which logs?"), (["purple.py"], "--latest"),
    (["agent.py", "10.0.0.1", "--target", "10.0.0.2"], "two different boxes"),
])
def test_a_missing_argument_gets_an_example(args, says):
    r = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and says in r.stderr


def test_a_box_can_be_given_without_target(tmp_path):
    env = {**os.environ, "AI_RECON_HOME": str(tmp_path)}
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "targets.yaml").write_text("authorized_targets: []\n", encoding="utf-8")
    r = subprocess.run([sys.executable, "agent.py", "10.9.9.9"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "- host: 10.9.9.9" in r.stdout and "Traceback" not in r.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="file modes")
def test_start_is_ready_to_run():
    assert os.access(ROOT / "start", os.X_OK)
    subprocess.run(["bash", "-n", str(ROOT / "start")], check=True, timeout=30)
