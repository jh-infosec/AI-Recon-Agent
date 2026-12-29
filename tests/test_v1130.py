"""v1.13.0: adding a box from the menu. It has to be easy, and still be the person's own doing."""
from __future__ import annotations

import ast
import random
from pathlib import Path

import pytest
import yaml

import paths
import safety
import targets
from tests.test_v1100 import GOOD, KEY, ROOT, home, play  # noqa: F401  (home is a fixture)


def write(text):
    paths.TARGETS_FILE.write_text(text, encoding="utf-8")


def listed():
    return list(safety.load_allowlist())


def test_first_box_from_nothing_to_scanning(home, monkeypatch, capsys):  # noqa: F811
    ran = play(monkeypatch, "1", "10.10.55.7", "1", "Umbrella", "y", "y", "q", keys=[KEY])
    assert ran == [("agent.py", "--target", "10.10.55.7")]
    entry = safety.assert_authorized("10.10.55.7")
    assert entry["platform"] == "thm" and entry["note"].startswith("Umbrella, added 20")
    assert paths.TARGETS_FILE.stat().st_mode & 0o077 == 0
    assert paths.TARGETS_FILE.read_text().startswith("# ====")     # the notes at the top survive


@pytest.mark.parametrize("answers", [
    ("a", "10.10.55.7", "1", "", "y", "n"), ("10.10.55.7", "2", "", "y"),     # from the first screen
    ("6", "1", "10.10.55.7", "3", "", "y"), ("1", "10.10.55.7", "1", "", "y", "n", "n"),
    ("1", "a", " 10.10.55.7 ", "1", "", "y")])
def test_every_way_in(home, monkeypatch, answers):  # noqa: F811
    write(GOOD)
    assert play(monkeypatch, *answers) == []
    assert listed() == ["10.10.55.7", "10.10.10.10"]


@pytest.mark.parametrize("answers", [("a", "10.10.55.7"), ("a", "10.10.55.7", "1"), ("a", "10.10.55.7", "1", "x"),
                                     ("a", "10.10.55.7", "1", "x", ""), ("a", "10.10.55.7", "1", "x", "n"), ("a", "")])
def test_stopping_half_way_adds_nothing(home, monkeypatch, answers):  # noqa: F811
    write(GOOD)
    play(monkeypatch, *answers)
    assert paths.TARGETS_FILE.read_text() == GOOD


def test_old_boxes_are_offered_up_and_the_homelab_is_not(home, monkeypatch, capsys):  # noqa: F811
    write(GOOD + "  - host: 10.10.1.1\n    platform: thm\n    note: old\n")
    play(monkeypatch, "a", "10.10.55.7", "2", "", "y", "y")
    assert listed() == ["10.10.55.7", "10.10.10.10"]
    assert "Still on the list: 10.10.1.1." in capsys.readouterr().out


def test_taking_one_off(home, monkeypatch):  # noqa: F811
    write(GOOD)
    play(monkeypatch, "6", "4", "1", "", "q")
    assert listed() == []


@pytest.mark.parametrize("bad", ["10.10.10.0/24", "10.10.10.*", "10.10.10.1-50", "10.10.10.1, 10.10.10.2", "http://10.1.1.1/",
                                 "10.10.10", "10.10.10.300", "8.8.8.8", "2606:4700::1111", "google.com", "0.0.0.0",
                                 "224.0.0.1", "255.255.255.255", "-oN", "a;id", "", "box.htb.evil.com", "10.1.1.1\nx"])
def test_what_is_not_one_lab_box_is_refused(home, bad):  # noqa: F811
    before = paths.TARGETS_FILE.read_bytes()
    with pytest.raises(targets.CantEdit):
        targets.add(bad, "thm", "")
    assert paths.TARGETS_FILE.read_bytes() == before


@pytest.mark.parametrize("ok", ["10.10.11.5", "192.168.56.101", "172.16.0.9", "fe80::1", "box.htb", "metasploitable", "100.80.1.2"])
def test_lab_addresses_are_fine(home, ok):  # noqa: F811
    targets.add(ok, "homelab", "")
    assert listed() == [ok]


@pytest.mark.parametrize("note", ['say "hi"', "a: b # c", "- x", "{}", "\u00e9t\u00e9 \U0001f600", "back\\slash", "x\n  - host: 8.8.8.8", "\x1b[2J", "'"])
def test_a_note_can_hold_anything(home, note):  # noqa: F811
    targets.add("10.1.1.1", "thm", note)
    assert listed() == ["10.1.1.1"]


COMMENTED = ("# mine\nauthorized_targets:  # the list\n  # first\n  - host: 10.0.0.1\n    platform: thm\n    note: a\n"
             "  # second\n  - {host: 10.0.0.2, platform: htb}\n\n  - host: 10.0.0.3   # keep\n    platform: homelab\n"
             "    note: |\n      two\n      lines\n# the end\nother: 1\n")


@pytest.mark.parametrize("text", [
    "", "# only a comment\n", "authorized_targets:", "authorized_targets: []\n", "authorized_targets: [ ]  # none\nother: 1\n",
    GOOD, GOOD.rstrip("\n"), COMMENTED, "authorized_targets:\n- host: 10.0.0.1\n  platform: thm\n",
    "other: 1\nauthorized_targets: null\n", "---\nauthorized_targets: ~\n", GOOD.replace("\n", "\r\n")])
def test_the_rest_of_the_file_is_kept(home, text):  # noqa: F811
    write(text)
    was = yaml.safe_load(text) or {}
    comments = [x for x in text.splitlines() if x.strip().startswith("#")]
    targets.add("10.9.9.9", "thm", "new")
    after = yaml.safe_load(paths.TARGETS_FILE.read_text())
    assert after["authorized_targets"][1:] == (was.get("authorized_targets") or [])
    assert after.get("other") == was.get("other")
    now = paths.TARGETS_FILE.read_text().splitlines()
    assert all(c in now for c in comments)
    targets.remove(["10.9.9.9"])
    back = yaml.safe_load(paths.TARGETS_FILE.read_text())
    assert (back["authorized_targets"] or []) == (was.get("authorized_targets") or [])
    assert all(c in paths.TARGETS_FILE.read_text().splitlines() for c in comments)


def test_any_mix_of_adding_and_removing(home):  # noqa: F811
    rng = random.Random(7)
    write(COMMENTED)
    want = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    for i in range(150):
        if want and rng.random() < 0.5:
            gone = rng.sample(want, rng.randint(1, min(3, len(want))))
            targets.remove(gone)
            want = [h for h in want if h not in gone]
        else:
            targets.add(f"10.1.{i}.1", "thm", "n")
            want.insert(0, f"10.1.{i}.1")
        assert listed() == want
    assert "# mine\n" in paths.TARGETS_FILE.read_text() and "# the end\nother: 1\n" in paths.TARGETS_FILE.read_text()


@pytest.mark.parametrize("text", [
    "authorized_targets:\n\t- host: 1\n", "authorized_targets: hello\n", "- a\n- b\n", "authorized_targets: [{host: 10.0.0.1, platform: thm}]\n",
    "authorized_targets: [\n  {host: 10.0.0.1, platform: thm}]\n"])
def test_a_file_it_cannot_change_safely_is_left_alone(home, text):  # noqa: F811
    write(text)
    with pytest.raises(targets.CantEdit):
        targets.add("10.9.9.9", "thm", "")
    assert paths.TARGETS_FILE.read_text() == text


def test_a_full_or_read_only_disk_loses_nothing(home, monkeypatch):  # noqa: F811
    write(GOOD)

    def full(*_):
        raise OSError("No space left on device")
    monkeypatch.setattr(targets.os, "replace", full)
    with pytest.raises(targets.CantEdit, match="No space"):
        targets.add("10.9.9.9", "thm", "")
    assert paths.TARGETS_FILE.read_text() == GOOD and [p.name for p in paths.CONFIG_DIR.iterdir()] == ["targets.yaml"]


def test_only_the_menu_can_add_a_box():
    """The agent decides what to run from text a target controls, so it must have no way to widen the list."""
    users = []
    for p in [*ROOT.glob("*.py"), *(ROOT / "tools").glob("*.py")]:
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) else []
            if "targets" in names:
                users.append(p.name)
    assert users == ["menu.py"]
    assert "sys.argv" not in Path(targets.__file__).read_text()
