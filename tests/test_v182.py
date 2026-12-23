"""
tests/test_v182.py
==================
v1.8.2: other Linux systems. `--check` on a machine that has nothing yet, the
wordlists wherever they are, and a second way to make a private network.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import contained  # noqa: E402
import doctor  # noqa: E402
import paths  # noqa: E402
import safety  # noqa: E402


def _os(tmp_path, text):
    f = tmp_path / "os-release"
    f.write_text(text, encoding="utf-8")
    return doctor.system(str(f))


@pytest.mark.parametrize("text,family", [
    ('ID=kali\nID_LIKE=debian\nPRETTY_NAME="Kali GNU/Linux Rolling"\n', "debian"),
    ("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n", "debian"),
    ('ID=linuxmint\nID_LIKE="ubuntu debian"\n', "debian"), ("ID=debian\n", "debian"),
    ("ID=fedora\n", "fedora"), ('ID="rocky"\nID_LIKE="rhel centos fedora"\n', "fedora"),
    ("ID=manjaro\nID_LIKE=arch\n", "arch"),
    ('ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n', "suse"), ("ID=alpine\n", ""),
])
def test_the_package_manager_is_worked_out(tmp_path, text, family):
    assert _os(tmp_path, text)["family"] == family


def test_no_os_release_is_not_a_crash(tmp_path):
    assert doctor.system(str(tmp_path / "none"))["family"] == ""


def test_a_missing_tool_is_explained_for_this_system(monkeypatch):
    monkeypatch.setattr(doctor, "system", lambda *a: {"family": "fedora"})
    assert "dnf install bind-utils" in doctor.install_hint("dig")
    assert "github.com" in doctor.install_hint("gobuster")
    monkeypatch.setattr(doctor, "system", lambda *a: {"family": "debian"})
    monkeypatch.setattr(doctor, "_in_apt", lambda p: p != "exploitdb")
    assert "apt install snmp" in doctor.install_hint("snmpget")
    assert "exploit-database" in doctor.install_hint("searchsploit")


def _report(monkeypatch, have, info, how="built in"):
    monkeypatch.setattr(doctor, "system", lambda *a: info)
    monkeypatch.setattr(doctor, "_in_apt", lambda p: p != "exploitdb")
    monkeypatch.setattr(doctor.shutil, "which", lambda n: f"/usr/bin/{n}" if n in have else None)
    monkeypatch.setattr(doctor.contained, "available", lambda: how)
    lines = []
    return doctor.check(lines.append), "\n".join(lines)


UBUNTU = {"name": "Ubuntu 24.04", "version": "24.04", "id": "ubuntu", "family": "debian"}


def test_the_report_gives_one_command_and_never_the_key(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-SECRET")
    code, text = _report(monkeypatch, {"nmap"}, UBUNTU, how="")
    assert code == 1 and "SECRET" not in text and "API key: set" in text
    install = next(x for x in text.splitlines() if "sudo apt install gobuster" in x)
    assert install.count("smbclient") == 1 and "exploitdb" not in install
    assert "bwrap-userns-restrict" in text


def test_a_complete_machine_passes(monkeypatch, tmp_path):
    words = tmp_path / "w.txt"
    words.write_text("a\n")
    monkeypatch.setattr(doctor.paths, "relocate_wordlist", lambda p: str(words))
    code, text = _report(monkeypatch, {t[0] for t in doctor.TOOLS}, UBUNTU)
    assert code == 0 and "Everything is here" in text


def test_check_works_before_the_packages_are_installed():
    # -S hides site-packages, which is what a new machine looks like.
    r = subprocess.run([sys.executable, "-S", str(ROOT / "agent.py"), "--check"],
                       capture_output=True, text=True, timeout=60,
                       env={**os.environ, "PYTHONPATH": ""})
    assert "Traceback" not in r.stderr and "pip install -r" in r.stdout


# --- wordlists -------------------------------------------------------------- #
def test_wordlists_are_found_where_this_system_keeps_them(monkeypatch, tmp_path):
    clone = tmp_path / "SecLists"
    for name in ("Discovery/Web-Content/common.txt",
                 "Discovery/DNS/subdomains-top1million-5000.txt"):
        (clone / name).parent.mkdir(parents=True, exist_ok=True)
        (clone / name).write_text("admin\n")
    monkeypatch.setattr(paths, "WORDLIST_ROOTS", (clone,))
    monkeypatch.setattr(safety, "ALLOWED_WORDLIST_ROOTS", (clone,))
    monkeypatch.setattr(paths, "COMMON_WORDLIST", "/nowhere/common.txt")
    monkeypatch.setattr(paths, "_KALI_SECLISTS", Path("/nowhere/seclists"))
    # Kali has this one, and it is tried before a clone.
    monkeypatch.setattr(paths, "_DIRB_COMMON", tmp_path / "no-dirb-here.txt")
    assert safety.resolve_wordlist("/nowhere/common.txt").parent.name == "Web-Content"
    found = safety.resolve_wordlist("/nowhere/seclists/Discovery/DNS/subdomains-top1million-5000.txt")
    assert clone.resolve() in found.parents
    for bad in ("/nowhere/seclists/../../etc/passwd", "/nowhere/other.txt", "/etc/passwd"):
        with pytest.raises(safety.NotAuthorizedError):
            safety.resolve_wordlist(bad)


# --- the private network ---------------------------------------------------- #
def test_the_second_method_is_tried_when_the_first_is_refused(monkeypatch):
    ran = []
    monkeypatch.setattr(contained, "METHODS", (
        ("a", lambda c, cmd: contained.UNAVAILABLE), ("b", lambda c, cmd: ran.append(cmd) or 3)))
    assert contained.run("127.0.0.1", 9, ["x"]) == (3, "b") and ran == [["x"]]


def test_bubblewrap_refused_or_absent_is_unavailable(monkeypatch):
    chan = contained.socket.socketpair()[0]
    monkeypatch.setattr(contained.shutil, "which", lambda n: None)
    assert contained._bubblewrap(chan, ["x"]) == contained.UNAVAILABLE
    monkeypatch.setattr(contained.shutil, "which", lambda n: "/usr/bin/bwrap")
    monkeypatch.setattr(contained.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a, 1, stderr=b"bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted\n"))
    assert contained._bubblewrap(chan, ["x"]) == contained.UNAVAILABLE
