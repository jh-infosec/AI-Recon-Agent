"""
tests/test_v190.py
==================
v1.9.0: Linux privilege escalation. foothold.sh and privesc.py, tested on real
output from systems with weaknesses planted in them, from the same systems
left clean, and from a BusyBox one; and the hunt's reading of sudo, su and
account changes, tested on logs those programs really wrote.

The fixtures in fixtures/privesc are verbatim output. Planted passwords all
contained the word CANARY, so a leak is easy to look for.
"""

import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import privesc as pe  # noqa: E402
from tools import loganalysis as la  # noqa: E402

DATA = ROOT / "tests" / "fixtures" / "privesc"
SCRIPT = ROOT / "foothold.sh"


def report(name):
    rep, _ctx = pe.analyse((DATA / f"{name}.txt").read_text(encoding="utf-8"))
    return rep


def said(rep, level=None):
    return "\n".join(f"{f.title}: {e}" for f in rep.sorted() if level in (None, f.level) for e in f.evidence)


# --------------------------------------------------------------------------- #
# the answer key
# --------------------------------------------------------------------------- #
WEAK_HIGH = [
    "/usr/bin/less /var/log/dpkg.log", "/opt/tools/report.sh", "/usr/local/bin/find-files (SUID root), a copy of find",
    "/usr/bin/python3-suid", "/opt/py-cap cap_setuid", "/usr/local/bin/cleanup.sh", "/srv/data/missing.sh",
    "/opt/jobs: used for rotate-logs", "tar czf /opt/backup/data.tgz *", "/etc/systemd/system/app.service",
    "/opt/app2/start", "/etc/passwd: the file is writable", "/etc/profile.d/site.sh", "/opt/libs",
    "/usr/lib/python3/dist-packages", "/run/docker.sock", "no_root_squash", "/var/backups/shadow.bak",
    "second account with root's number: eve", "member of the group docker",
]
WEAK_MEDIUM = ["/usr/local/bin/statusview", "//nas/x /mnt cifs", "/home/bob/.ssh/id_ed25519 (owner bob, no passphrase)",
               "/home/bob/.ssh/locked (owner bob, has a passphrase)", "/home/bob/.bash_history:2",
               "/var/www/html/config.php:3", "--password[hidden"]


@pytest.mark.parametrize("name", ["weak-ubuntu2204", "weak-ubuntu2604"])
def test_every_planted_weakness_is_found(name):
    rep = report(name)
    high, medium = said(rep, pe.HIGH), said(rep, pe.MEDIUM)
    assert [w for w in WEAK_HIGH if w not in high] == []
    assert [w for w in WEAK_MEDIUM if w not in medium] == []
    assert "127.0.0.1:8443" in said(rep, pe.LOOK)
    assert ("LD_PRELOAD" in high) == (name == "weak-ubuntu2204")   # planted only there: sudo-rs refuses it
    assert rep.unchecked == []


@pytest.mark.parametrize("name", ["clean-ubuntu2204", "clean-ubuntu2604"])
def test_a_clean_install_raises_nothing(name):
    rep = report(name)
    assert [f.title for f in rep.sorted() if f.level != pe.LOOK] == []
    assert len(rep.unchecked) == 1 and "sudo rules" in rep.unchecked[0]


def test_the_harder_box_and_its_traps():
    rep = report("hard-ubuntu2204")
    high, medium, everything = said(rep, pe.HIGH), said(rep, pe.MEDIUM), said(rep)
    for want in ("chown web:web *", "/opt/tasks/settings.env", "/etc/cron.hourly", "/etc/update-motd.d",
                 "/opt/odd dir/ba sh (SUID root), a copy of bash", "SETENV: /usr/local/sbin/deploy.py",
                 "systemctl status nginx", "/usr/bin/vim /etc/motd (this user's password is needed)",
                 "sudoedit /var/www/*/config.php", "/etc/shadow", "/run/tmux-0/default (root)", "/opt/web/x.conf"):
        assert want in high, want
    for want in ("(carol) ALL", "/home/carol/bin/poll.sh", "/home/carol/.ssh/authorized_keys",
                 "service running as web uses a file this user can change: /opt/web/run"):
        assert want in medium, want
    # Look bad, are not: no SUID bit, a sticky folder, * where only root writes,
    # one fixed harmless command, an argument list sudo pins to nothing.
    for trap in ("find2", "/srv/pub", "ok2.sh", "restart nginx", "apt-get update", "/srv/ro"):
        assert trap not in everything, trap
    assert "nosuid: /mnt/usb/bash" in said(rep, pe.LOOK)


def test_busybox_output_is_read_and_missing_tools_are_named():
    rep = report("busybox")
    assert all(x in said(rep, pe.HIGH) for x in ("/opt/vi", "/opt/j.sh", "/etc/shadow"))
    assert any("getcap is not installed" in u for u in rep.unchecked)


def test_no_planted_password_was_printed():
    for f in DATA.glob("*.txt"):
        assert "CANARY" not in f.read_text(encoding="utf-8"), f.name


# --------------------------------------------------------------------------- #
# what was not checked is never called clean
# --------------------------------------------------------------------------- #
def test_output_cut_short_is_incomplete(tmp_path, capsys, monkeypatch):
    text = (DATA / "clean-ubuntu2204.txt").read_text(encoding="utf-8")
    f = tmp_path / "x.txt"
    f.write_text(text[: text.index("DONE|systemd")], encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["privesc.py", str(f)])
    assert pe.main() == pe.EXIT_INCOMPLETE
    out = capsys.readouterr().out
    assert "systemd: the output stops inside it" in out and "secrets: not in the file" in out


def test_timeouts_and_root_are_said():
    text = (DATA / "clean-ubuntu2204.txt").read_text(encoding="utf-8")
    rep, _ = pe.analyse(text + "TIMEOUT|find after 120s\nCUT|SUID\n")
    assert any("find after 120s" in u for u in rep.unchecked) and any(u.startswith("SUID") for u in rep.unchecked)
    rep, _ = pe.analyse(text.replace("ID|uid=1000(low)", "ID|uid=0(root)"))
    assert any("collected as root" in u for u in rep.unchecked)


def test_sudo_rules_pasted_by_hand_are_read():
    text = (DATA / "clean-ubuntu2204.txt").read_text(encoding="utf-8").replace("\n", "\r\n")
    text += ("[sudo] password for low:\r\nMatching Defaults entries for low on box:\r\n    env_reset\r\n\r\n"
             "User low may run the following commands on box:\r\n    (ALL : ALL) ALL\r\n")
    rep, _ = pe.analyse(text)
    assert "every command as root: (ALL : ALL) ALL" in said(rep, pe.HIGH)
    assert not any("sudo rules" in u for u in rep.unchecked)


def test_other_files_are_refused(tmp_path, capsys, monkeypatch):
    f = tmp_path / "x.txt"
    f.write_text("hello\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["privesc.py", str(f)])
    assert pe.main() == pe.EXIT_ERROR
    assert "not output from foothold.sh" in capsys.readouterr().err


def test_json_output(tmp_path, monkeypatch, capsys):
    out = tmp_path / "o.json"
    monkeypatch.setattr(sys, "argv", ["privesc.py", str(DATA / "weak-ubuntu2204.txt"), "--json", str(out)])
    assert pe.main() == pe.EXIT_OK
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["user"] == "low" and doc["findings"][0]["level"] == "HIGH"


# --------------------------------------------------------------------------- #
# hostile input
# --------------------------------------------------------------------------- #
HEAD = "FOOTHOLD|1|x\nID|uid=1000(low) gid=1000(low)\n"


@pytest.mark.parametrize("line", [
    "CAP|/" + " " * 1900 + "=",                    # took 252 seconds before the fix
    "SUDO|    (root) NOPASSWD: " + "\\" * 1900,
    "DOAS|permit" + " as" * 600,
    "CRON|/etc/crontab|* * * * * root " + "a;" * 900,
    "WRITE|cron|file|root|/" + "a/" * 900,
])
def test_no_line_makes_it_hang(line):
    t = time.monotonic()
    rep, ctx = pe.analyse(HEAD + (line + "\n") * 1000)
    pe.show(rep, ctx)
    assert time.monotonic() - t < 10


def test_a_huge_file_stays_quick_and_says_it_was_cut():
    rows = "".join(f"WRITE|cron|file|root|/opt/{i}\nWRITABLE|777|root|root|/o/{i}\n" for i in range(20000))
    t = time.monotonic()
    rep, _ = pe.analyse(HEAD + rows)
    assert time.monotonic() - t < 10
    assert any(u.startswith("WRITE:") for u in rep.unchecked)


def test_control_characters_never_reach_the_terminal():
    rep, ctx = pe.analyse(HEAD + "SUID|4755|root|root|/opt/\x1b[2Jx\x07\n")
    assert "\x1b[2J" not in pe.show(rep, ctx) and "\x07" not in pe.show(rep, ctx)


def test_a_busy_machine_does_not_cry_wolf():
    """From running it on an ordinary workstation, which the tidy lab boxes did not show."""
    rep, _ = pe.analyse(HEAD + "CAPSTATE|checked\nCAP|/srv/root/usr/bin/ping cap_net_raw=ep\nCAP|/opt/all =ep\n"
                        "SUID|4755|root|root|/srv/root/usr/bin/passwd\nSUID|4755|root|root|/opt/x/thing\n")
    assert said(rep, pe.HIGH) == "file with a root-like capability: /opt/all =ep"
    assert "/srv/root/usr/bin/passwd" in said(rep, pe.LOOK)


def test_a_file_name_cannot_forge_a_finding():
    text = (DATA / "hard-ubuntu2204.txt").read_text(encoding="utf-8")
    assert "\\nWRITE|system|file|root|_etc_shadow" in text      # the planted name
    assert not [x for x in text.splitlines() if x.startswith("WRITE|") and "_etc_shadow" in x]


# --------------------------------------------------------------------------- #
# the script itself
# --------------------------------------------------------------------------- #
needs_sh = pytest.mark.skipif(not shutil.which("sh") or sys.platform == "win32", reason="needs a POSIX shell")


def run_part(tail, stdin="", shell="sh"):
    """The script's functions without main, then one line of ours."""
    body = SCRIPT.read_text(encoding="utf-8").rsplit("main \"$@\"", 1)[0]
    return subprocess.run([shell, "-c", body + tail], input=stdin, capture_output=True, text=True, timeout=60).stdout


@needs_sh
@pytest.mark.parametrize("line", [
    "$db_password = 'CANARY';", '"password": "CANARY",', "<password>CANARY</password>", "define('DB_PASSWORD', 'CANARY');",
    "$cfg['Servers'][$i]['password'] = 'CANARY';", "PGPASSWORD=CANARY psql", "mysql -u root -pCANARY db",
    "mysql -uroot --password CANARY", "sshpass -p CANARY ssh x", "sshpass -pCANARY ssh x", "curl -u admin:CANARY http://x",
    "ftp://bob:CANARY@host/", "echo CANARY | sudo -S id", "CREATE USER a IDENTIFIED BY 'CANARY'", "API_TOKEN=CANARY",
    "Authorization: Basic CANARY", "smbclient -U bob%CANARY //h/s", "xfreerdp /u:bob /p:CANARY /v:h",
    "redis-cli -h x -a CANARY", "ldapsearch -D cn=x -w CANARY", "aws_secret_access_key = CANARY",
    "username=svc,password=CANARY,uid=0", "requirepass CANARY",
])
def test_passwords_are_hidden(line):
    out = run_part("hide", line + "\n")
    assert "CANARY" not in out and "[hidden, " in out


@needs_sh
@pytest.mark.parametrize("line", ["mysql -u root -pCANARY1 db; sshpass -p CANARY2 ssh x", "mysql -pCANARY1 a; mysql -pCANARY2 b",
                                  "curl -u a:CANARY1 x; password=CANARY2", "echo CANARY1 | sudo -S id; pass=CANARY2",
                                  "pass=CANARY1; token=", "sshpass -p CANARY1 x; secret:"])
def test_two_passwords_on_one_line_are_both_hidden(line):
    assert "CANARY" not in run_part("hide", line + "\n")


@needs_sh
@pytest.mark.skipif(not shutil.which("busybox"), reason="needs busybox")
def test_hiding_works_with_busybox_awk(tmp_path):
    """Its awk reads a bracket differently, and once printed every one of these."""
    fake = tmp_path / "awk"
    fake.write_text('#!/bin/sh\nexec busybox awk "$@"\n', encoding="utf-8")
    fake.chmod(0o755)
    out = run_part(f"PATH={tmp_path}:$PATH; hide", "$db_password = 'CANARY';\nAPI_TOKEN=CANARY\n<password>CANARY</password>\n")
    assert "CANARY" not in out and out.count("[hidden, ") == 3


@needs_sh
def test_a_script_uses_no_unportable_bracket():
    assert "\\]]" not in SCRIPT.read_text(encoding="utf-8")


@needs_sh
def test_ordinary_lines_are_left_alone():
    text = "low ALL=(root) NOPASSWD: /usr/bin/id\nPWD=/tmp ; USER=root\n* * * * * root /opt/run.sh\nExecStart=/usr/sbin/sshd -D\ncd /srv && tar czf /x.tgz *\n"
    assert run_part("hide", text) == text


@needs_sh
def test_a_backslash_n_in_a_name_stays_one_line(tmp_path):
    (tmp_path / "x\\nWRITE|system|file|root|z").write_text("", encoding="utf-8")
    out = run_part(f"can cron '{tmp_path}/x\\nWRITE|system|file|root|z'")
    assert out and all(x.startswith("WRITE|cron|") for x in out.splitlines())


def test_the_script_writes_no_file_and_contacts_nothing():
    """Also checked on a real system: every file's size, mode and times, before and after."""
    code = "\n".join(x for x in SCRIPT.read_text(encoding="utf-8").splitlines() if not x.lstrip().startswith("#"))
    assert re.findall(r">>?[ ]*(\"?\$|/(?!dev/null)|\.{1,2}/|~|\w+\.\w)", code) == []
    starts = re.findall(r"(?:^|[;|&(]|\bdo|\bthen)[ ]*(tee|touch|mkdir|mktemp|rm|mv|cp|chmod|chown|ln|install|dd|curl|"
                        r"wget|nc|scp|ssh|kill|crontab)[ ]+[-$\"/]", code, re.M)
    assert starts == []
    assert "sudo -n -l" in code and "sudo -S" not in code
    assert code.rstrip().endswith('main "$@" </dev/null')      # half a download runs nothing


# --------------------------------------------------------------------------- #
# the hunt: who became root, and who was refused
# --------------------------------------------------------------------------- #
def summary(name, tmp_path=None, text=None):
    if text is not None:
        (tmp_path / name).write_text(text, encoding="utf-8")
        return la.auth_summary(str(tmp_path), name)["stdout"]
    return la.auth_summary(str(DATA), name)["stdout"]


def test_a_refused_sudo_command_is_not_reported_as_run():
    """Until v1.9.0 this said 'carol ran /usr/bin/id' for a line saying NOT in sudoers."""
    out = summary("auth-ubuntu2204.log")
    ran = out.split("Privilege escalation (sudo) events:")[1].split("Tried and refused")[0]
    refused = out.split("Tried and refused")[1].split("Account, password")[0]
    assert "carol" not in ran and "/etc/shadow" not in ran and "low ran /usr/bin/id" in ran
    for want in ("carol, sudo /usr/bin/id: user NOT in sudoers", "low, sudo /usr/bin/cat /etc/shadow: command not allowed",
                 "low, sudo /usr/bin/id: 3 incorrect password attempts", "low, su to root: failed"):
        assert want in refused


@pytest.mark.parametrize("name", ["auth-ubuntu2204.log", "auth-ubuntu2604.log"])
def test_every_way_of_becoming_root_is_read(name):
    out = summary(name)
    first = out.split("TO READ FIRST:")[1].split("Privilege escalation")[0]
    for want in ("root shell through sudo: bob ran /usr/bin/bash", "root shell through sudo: bob ran /usr/bin/su",
                 "(uid 0): sysd, by useradd", "(uid 0): carol, by usermod", "low added to group sudo",
                 "carol added to group docker", "carol added to group disk", "password changed for root"):
        assert want in first, want
    assert "low became bob with su" in out and "root became" not in out


def test_sudo_rs_silence_and_forged_lines_are_pointed_out():
    out = summary("auth-ubuntu2604.log")
    assert "does not log a refused command" in out
    assert "1 sudo command line(s) have no session line" in out          # written with `logger`
    old = summary("auth-ubuntu2204.log")
    assert "does not log a refused" not in old and "no session line" not in old


def test_cron_jobs_from_temporary_places():
    out = summary("syslog-ubuntu2604.log")
    assert "temporary or hidden place: low: /tmp/.x" in out and "low changed the crontab of low" in out
    assert "NOT AN AUTH LOG" not in out


def test_a_flood_cannot_push_the_new_root_account_out(tmp_path):
    h = "2026-12-23T20:09:04.44+00:00 h "
    text = "".join(f"{h}sudo:  u{i} : PWD=/ ; USER=root ; COMMAND=/bin/c{i}\n" for i in range(5000))
    assert "evil" in summary("a.log", tmp_path, text + h + "useradd[1]: new user: name=evil, UID=0, GID=0\n")


def test_a_line_with_two_commands_is_flagged(tmp_path):
    line = "Dec 23 10:00:00 h sudo:  eve : PWD=/tmp/ ; USER=root ; COMMAND=/bin/ls ; USER=root ; COMMAND=/bin/bash\n"
    assert "more than one COMMAND=" in summary("a.log", tmp_path, line)
