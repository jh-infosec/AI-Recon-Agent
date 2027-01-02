"""
privesc.py
==========
Reads what foothold.sh printed on a Linux box and says which of it could let
that user become root, why, how to fix it and what to study.

It works on a text file on this machine. It contacts nothing, needs no API key
and costs nothing. It names weaknesses and never says how to use one: that part
is the exercise.

    ssh user@TARGET 'sh -s' < foothold.sh > logs/box.txt
    python privesc.py logs/box.txt

Two rules it follows. A section that is missing, cut short or ran out of time
is listed as NOT CHECKED, never as clean. And the file comes from the target,
so everything in it is data: control characters are shown as text.
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

import console
from parsers import visible
from version import __version__

EXIT_OK, EXIT_ERROR, EXIT_INCOMPLETE = 0, 1, 3
MAX_BYTES = 20_000_000
MAX_LINE = 2_000
MAX_ROWS = 3_000            # of one kind; foothold.sh itself stops at 1,500 a time
MODULE = "Linux Privilege Escalation"
SECTIONS = ("system", "accounts", "sudo", "suid", "suidstrings", "cron", "systemd", "files",
            "writable", "processes", "shares", "secrets")
HIGH, MEDIUM, LOOK = "HIGH", "MEDIUM", "LOOK"
ORDER = {HIGH: 0, MEDIUM: 1, LOOK: 2}
MAX_EVIDENCE = 8

SUDO = "T1548.003 - Sudo and Sudo Caching"
SUID = "T1548.001 - Setuid and Setgid"
CAPS = "T1548 - Abuse Elevation Control Mechanism"
CRON = "T1053.003 - Cron"
UNIT = "T1543.002 - Systemd Service"
HIJACK = "T1574 - Hijack Execution Flow"
PRELOAD = "T1574.006 - Dynamic Linker Hijacking"
PATHENV = "T1574.007 - Path Interception by PATH Environment Variable"
ACCOUNT = "T1098 - Account Manipulation"
VALID = "T1078.003 - Local Accounts"
HASHES = "T1003.008 - /etc/passwd and /etc/shadow"
FILES = "T1552.001 - Credentials In Files"
HISTORY = "T1552.003 - Shell History"
KEYS = "T1552.004 - Private Keys"
ESCAPE = "T1611 - Escape to Host"
EXPLOIT = "T1068 - Exploitation for Privilege Escalation"
SERVICES = "T1049 - System Network Connections Discovery"
SHELLRC = "T1546.004 - Unix Shell Configuration Modification"

# SUID and SGID programs a normal install of Debian, Ubuntu, Kali, Fedora, Arch
# or openSUSE has. Matched on name and only in a system folder.
NORMAL_SUID = set("""
at bwrap ksu.mit ksu.heimdal chage chfn chkpwd chromium-sandbox chrome-sandbox chsh crontab
dbus-daemon-launch-helper expiry fusermount fusermount3 gpasswd ksu mount mount.cifs
mount.ecryptfs_private mount.nfs mount.ntfs-3g mtr newgidmap newgrp newuidmap ntfs-3g passwd ping
ping6 pkexec polkit-agent-helper-1 pppd snap-confine ssh-keysign su sudo sudo.ws sudo-rs sudoedit
sg traceroute6.iputils umount umount.cifs umount.nfs unix_chkpwd userhelper usernetctl
vmware-user-suid-wrapper Xorg.wrap pam_timestamp_check grub2-set-bootflag exim4 sendmail suexec
kismet_cap_linux_wifi kismet_cap_linux_bluetooth rsh-redone-rlogin rsh-redone-rsh nvidia-modprobe
pam_extrausers_chkpwd ssh-agent wall write write.ul bsd-write dotlockfile mlock
postdrop postqueue procmail lockfile screen utempter plocate locate mlocate slocate
unix2_chkpwd sssd_pam krb5_child ldap_child proxy_child selinux_child p11_child auth_pam_tool
camel-lock-helper-1.2 lockspool cockpit-session gnome-pty-helper mail-lock mail-unlock mail-touchlock
staprun VBoxHeadless VBoxNetAdpCtl VBoxNetDHCP VBoxNetNAT VBoxSDL VBoxVolInfo VirtualBoxVM
""".split())
SYSTEM_DIRS = re.compile(r"^(/usr)?/(s?bin|lib(exec|32|64|x32)?)/|^/opt/google/chrome/|^/snap/[^/]+/\d+/usr/|^/snap/snapd/")
NORMAL_CAPS = {"ping", "mtr-packet", "gst-ptp-helper", "dumpcap", "snap-confine", "newuidmap",
               "newgidmap", "arping", "clockdiff", "traceroute6.iputils", "ubuntu-core-launcher",
               "suexec", "rlogin", "rsh", "rcp", "gnome-keyring-daemon", "kwin_wayland", "sway"}
STRONG_CAPS = ("cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search",
               "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_chown", "cap_fowner",
               "cap_setfcap", "cap_setpcap", "cap_mknod", "cap_sys_rawio")

# Programs that can start another program, or read or write any file, when they
# run with someone else's rights. OPENS does it from inside the program, so
# fixed arguments do not help. ANYARG needs the caller to choose arguments.
OPENS = set("""less more most man vi vim view vimdiff nvim nano pico emacs ed ex joe mc ftp sftp gdb
irb python perl ruby lua node php bash sh dash zsh ksh fish csh tcsh ash busybox screen tmux script
mysql mariadb psql sqlite3 crash cpan gem pip ghci julia R octave scapy su""".split())
ANYARG = set("""find awk gawk mawk nawk sed cp mv dd tee tar zip unzip 7z rsync scp env nice ionice
nohup setarch stdbuf timeout taskset time watch xargs strace ltrace nmap tcpdump wget curl git ssh
socat nc ncat docker podman lxc systemctl journalctl service apt apt-get dpkg yum dnf rpm snap npm
make gcc cc chmod chown chroot cat head tail base64 base32 xxd od hexdump strings cut sort uniq diff
grep egrep fgrep install ln mount openssl logrotate flock run-parts start-stop-daemon unshare nsenter
crontab at visudo sudoedit ansible-playbook terraform puppet knife rake pkexec doas capsh
ld ldconfig insmod modprobe kmod ip iptables-save dmesg debugfs fdisk file jq links lynx mail
mutt msfconsole neofetch pg screenfetch tac tail tcpreplay useradd usermod adduser passwd chpasswd
vipw wall wireshark write xmllint yarn restic borg rclone fail2ban-client""".split())
PAGERS = {"systemctl": "status", "journalctl": "", "git": "", "dmesg": ""}
RISKY_ENV = ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PERL5LIB", "PERLLIB", "RUBYLIB",
             "NODE_PATH", "BASH_ENV", "PYTHONINPUT", "GCONV_PATH", "PATH", "JAVA_TOOL_OPTIONS")
GLOB_TOOLS = re.compile(r"\b(tar|7z[ar]?|zip|rsync|chown|chmod|scp|cp|find|bsdtar)\b")
GLOB = re.compile(r"(^|[\s/\"'])\*(\s|$|[|;&)\"'])|/\*\.\w+|\s\*\.\w+")
BUILTINS = {"cd", "test", "[", "[[", "if", "for", "while", "echo", "true", "false", "exit", "set",
            "export", "umask", "exec", "eval", ".", "source", "command", "(", "{", "then", "do", ":",
            "return", "read", "printf", "trap", "wait", "ulimit", "unset", "shift"}

GROUPS = {
    "docker": (HIGH, ESCAPE, "Members control the Docker service, which runs as root."),
    "podman": (LOOK, ESCAPE, "Podman normally runs as the user, so check whether a root service is on."),
    "lxd": (HIGH, ESCAPE, "Members can create containers with access to the host's disk."),
    "lxc": (MEDIUM, ESCAPE, "Members may control containers."),
    "incus-admin": (HIGH, ESCAPE, "Members can create containers with access to the host's disk."),
    "libvirt": (HIGH, ESCAPE, "Members manage virtual machines as root, host disks included."),
    "disk": (HIGH, "T1006 - Direct Volume Access",
             "Members read and write the raw disk, which goes around every file permission."),
    "shadow": (HIGH, HASHES, "Members can read every password hash."),
    "root": (MEDIUM, VALID, "Any file root's group may write is writable by this user."),
    "sudo": (MEDIUM, SUDO, "Full sudo, once this user's own password is known."),
    "wheel": (MEDIUM, SUDO, "Usually full sudo, once this user's own password is known."),
    "admin": (MEDIUM, SUDO, "Full sudo on older Ubuntu, once this user's own password is known."),
    "staff": (MEDIUM, PATHENV, "On Debian this group may write to /usr/local, which is first in root's PATH."),
    "adm": (LOOK, FILES, "Members can read the logs in /var/log, where passwords sometimes end up."),
    "systemd-journal": (LOOK, FILES, "Members can read the whole system journal."),
    "video": (LOOK, "T1113 - Screen Capture", "Members can read what is on the console's screen."),
    "kmem": (HIGH, EXPLOIT, "Members can read kernel memory."),
}
SYSTEM_FILES = (
    (r"/etc/(passwd|shadow|group|gshadow)$", HIGH, ACCOUNT, "This file decides who is root."),
    (r"/etc/(sudoers(\.d(/.*)?)?|doas\.conf)$", HIGH, SUDO, "This file decides who may act as root."),
    (r"/etc/ld\.so\.", HIGH, PRELOAD, "It decides which libraries every program loads, root's included."),
    (r"/etc/(pam\.d|security)\b", HIGH, "T1556.003 - Pluggable Authentication Modules",
     "It decides how logins are checked."),
    (r"/etc/(profile|environment|bash\.bashrc|bashrc)", HIGH, SHELLRC,
     "Its lines run in every login shell, including root's next one."),
    (r"/etc/(update-motd\.d|init\.d|rc\.local|udev|logrotate\.d|polkit-1|apt/apt\.conf\.d|modprobe\.d)",
     HIGH, HIJACK, "Root runs or obeys what is in it."),
    (r"/root", HIGH, ACCOUNT, "This is root's own folder."),
    (r"/boot", HIGH, HIJACK, "The kernel and its first files start from here."),
    (r"/etc/(exports|fstab|ssh/|apt/)", MEDIUM, HIJACK, "It changes how a root service behaves."),
)
# (program, first fixed version, name). Only "old enough to look up": the
# distributions fix these without changing the version number.
OLD = (
    ("sudo", (1, 8, 2), (1, 9, 5, 2), "CVE-2021-3156 (Baron Samedit)"),
    ("sudo", (1, 9, 14), (1, 9, 17, 1), "CVE-2025-32463 (sudo --chroot)"),
    ("pkexec", (0, 0), (0, 120, 1), "CVE-2021-4034 (PwnKit)"),
    ("kernel", (2, 6, 22), (4, 8, 3), "CVE-2016-5195 (Dirty COW)"),
    ("kernel", (5, 8), (5, 16, 11), "CVE-2022-0847 (Dirty Pipe)"),
)


@dataclass
class Finding:
    level: str
    title: str
    why: str
    fix: str
    technique: str
    module: str = MODULE
    evidence: list = field(default_factory=list)


class Report:
    """Findings keyed by title, so ten lines about one thing are one finding."""

    def __init__(self):
        self.findings: dict = {}
        self.unchecked: list = []
        self.normal: list = []

    def add(self, level, title, why, fix, technique, *evidence):
        f = self.findings.get(title)
        if f is None:
            f = self.findings[title] = Finding(level, title, why, fix, technique)
        if ORDER[level] < ORDER[f.level]:
            f.level = level
        f.evidence += [e for e in evidence if e and e not in f.evidence]

    def sorted(self) -> list:
        return sorted(self.findings.values(), key=lambda f: ORDER[f.level])


def parse(text: str) -> dict:
    """{"rows": {TAG: [[field, ...]]}, "raw_sudo": [...], "odd": n}"""
    rows, odd, raw_sudo, in_sudo, over = defaultdict(list), 0, [], False, set()
    for line in text.splitlines():
        line = visible(line[:MAX_LINE].rstrip("\r"))
        m = re.match(r"([A-Z]{2,12})\|(.*)$", line)
        if m:
            in_sudo = False
            if len(rows[m[1]]) < MAX_ROWS:
                rows[m[1]].append(m[2])
            elif m[1] != "CUT":
                over.add(m[1])
            continue
        # `sudo -l` run by hand, with the password, and pasted in.
        if re.match(r"\s*(Matching Defaults entries for|User \S+ may run the following)", line):
            in_sudo = True
        if in_sudo and line.strip():
            raw_sudo.append(line)
        elif line.strip():
            odd += 1
            in_sudo = False
    rows["CUT"] += sorted(over)
    return {"rows": rows, "raw_sudo": raw_sudo, "odd": odd}


def _split(row: str, n: int) -> list:
    parts = row.split("|", n - 1)
    return parts + [""] * (n - len(parts))


def _program(path: str) -> str:
    """python3.12 -> python, vim.basic -> vim, /usr/bin/less -> less"""
    name = path.rstrip("/").rsplit("/", 1)[-1]
    if name in OPENS or name in ANYARG:
        return name
    name = re.sub(r"[-._](suid|bak|copy|root|old)$", "", name)
    return re.sub(r"(\.(basic|tiny|nox|gtk3?|openbsd|traditional|distrib))$|-?[\d.]+$", "", name)


def _version(text: str) -> tuple:
    m = re.search(r"\d+(?:\.\d+)+(?:p\d+)?|\d+$", text)
    return tuple(int(n) for n in re.findall(r"\d+", m[0])) if m else ()


# --- one function per subject ------------------------------------------------ #
def _sudo(rows, raw, rep, ctx):
    state = (rows["SUDOSTATE"] or [""])[0]
    lines = rows["SUDO"] + raw
    if state.startswith("needs") and not raw:
        rep.unchecked.append("sudo rules: sudo wanted a password. If you know it, run `sudo -l` "
                             "yourself and paste its output at the end of the file")
    writable = {}
    for r in rows["WRITE"]:
        where, kind, _owner, path = _split(r, 4)
        if where == "sudo":
            writable[path.split(" (")[-1].rstrip(")") if kind == "parent" else path] = kind
    text = " ".join(s.strip() for s in lines)
    rules, current = [], None
    for line in lines:
        m = re.match(r"\s*\((?P<who>[^)]*)\)\s*(?P<rest>.*)", line)
        if m:
            current = [m["who"], m["rest"]]
            rules.append(current)
        elif current and re.match(r"\s{8,}\S", line):       # sudo wraps long rules
            current[1] += " " + line.strip()
        else:
            current = None
    fix = "Remove the rule, or replace it with one command that takes no input from the user."
    for who, rest in rules:
        tags = set(re.findall(r"\b(NOPASSWD|PASSWD|SETENV|NOEXEC):", rest))
        rest = re.sub(r"\b[A-Z_]+:\s*", "", rest)
        users = [u.strip() for u in who.split(":")[0].split(",")]
        as_root = any(u in ("root", "ALL", "#0") for u in users) and "!root" not in users
        pw = "" if "NOPASSWD" in tags else " (this user's password is needed)"
        label = f"({who}) "
        if "!root" in users:
            v = ctx["sudo"]
            old = bool(v) and v < (1, 8, 28)
            rep.add(HIGH if old else LOOK, "sudo rule that tries to exclude root",
                    "sudo before 1.8.28 could be talked past `!root` (CVE-2019-14287)."
                    + ("" if old else " This version is newer, so the rule should hold."),
                    fix, SUDO, label + rest)
            continue
        for cmd in re.split(r"(?<!\\),\s*", rest):
            cmd = cmd.strip()
            if not cmd or cmd.startswith("!"):
                continue
            shown = label + cmd + pw
            if cmd == "ALL":
                rep.add(HIGH if as_root else MEDIUM,
                        f"sudo allows every command as {'root' if as_root else who}",
                        "Nothing more is needed than this user's sudo.", fix, SUDO, shown)
                continue
            if not as_root:
                rep.add(MEDIUM, "sudo to another account",
                        "Not root by itself, but that account may have what this one lacks.",
                        fix, SUDO, shown)
            path, _, args = cmd.partition(" ")
            prog, args = _program(path), args.strip()
            level = HIGH if as_root else MEDIUM
            if path in writable:
                rep.add(level, "sudo runs a file this user can replace",
                        "Whatever is in the file runs with the other account's rights.",
                        "Make the file and every folder above it writable by root only.",
                        SUDO, f"{shown}: {_KIND.get(writable[path], 'it can be written')}")
            free = args == "" or re.search(r"(?<!\\)[*?\[]", args)
            pager = prog in PAGERS and PAGERS[prog] in args
            if "NOEXEC" in tags and prog in OPENS:
                rep.add(LOOK, "sudo rule held back by NOEXEC", "The program can open another one, "
                        "and NOEXEC is there to stop it.", fix, SUDO, shown)
            elif prog in OPENS or pager:
                rep.add(level, "sudo on a program that can open a shell",
                        "The program can start another program from inside itself, so fixed "
                        "arguments do not limit it.", fix, SUDO, shown)
            elif prog in ANYARG and free:
                rep.add(level, "sudo on a program whose arguments the user chooses",
                        "With free arguments it can run another program, or read or write any file.",
                        fix, SUDO, shown)
            elif free and args:
                rep.add(MEDIUM, "sudo rule with a wildcard",
                        "`*` in a sudo rule also matches spaces and `../`, so it allows more than it shows.",
                        fix, SUDO, shown)
            elif prog not in ANYARG and path not in writable and as_root:
                rep.add(MEDIUM, "sudo on a program worth reading",
                        "Not a standard tool. Find out what it does with input, relative names and "
                        "the environment.", fix, SUDO, shown)
        if "SETENV" in tags:
            rep.add(level if as_root else MEDIUM, "sudo lets the user set the environment",
                    "Variables can tell a program which code to load.", "Remove SETENV.", PRELOAD,
                    label + "SETENV: " + rest)
    if rules:
        kept = " ".join(re.findall(r"env_keep\s*\+?=\s*(\"[^\"]*\"|(?:\\.|[^,\\])+)", text)).replace("\\", "")
        bad = [v for v in RISKY_ENV if re.search(rf"(?<!\w){v}(?!\w)", kept)]
        if bad:
            rep.add(HIGH, "sudo keeps a variable that decides what code is loaded",
                    "The variable survives into the program that runs as root.",
                    "Remove it from env_keep.", PRELOAD, "env_keep: " + ", ".join(bad))
        if "!env_reset" in text:
            rep.add(HIGH, "sudo passes the user's whole environment on",
                    "Variables that decide what code is loaded survive into the root program.",
                    "Remove !env_reset.", PRELOAD, "!env_reset")
    elif state.startswith("listed") or raw:
        rep.normal.append("sudo: no rule for this user")
    for line in rows["DOAS"]:
        m = re.match(r"\s*permit\b(?P<opt>.*?)(?:\s+as\s+(?P<as>\S+))?(?:\s+cmd\s+(?P<cmd>.*))?$", line)
        if m and (m["as"] or "root") == "root":
            who = m["opt"].split()[-1] if m["opt"].split() else ""
            mine = who == ctx["user"] or who.lstrip(":") in ctx["groups"]
            rep.add(HIGH if mine and (not m["cmd"] or _program(m["cmd"].split()[0]) in OPENS)
                    else MEDIUM if mine else LOOK,
                    "doas rule to root", "doas is a small sudo.", fix, SUDO, line.strip())


_KIND = {"file": "the file is writable", "parent": "a folder above it is writable",
         "missing": "it does not exist, and its folder is writable", "folder": "the folder is writable"}


def _suid(rows, rep, ctx):
    normal = 0
    copies = dict(_split(r, 2) for r in rows["SUIDCOPY"])
    words = defaultdict(list)
    for r in rows["SUIDTEXT"]:
        f, line = _split(r, 2)
        words[f].append(line)
    writable = {_split(r, 4)[3] for r in rows["WRITABLE"]}
    for r in rows["SUID"]:
        mode, owner, group, path = _split(r, 4)
        if not re.fullmatch(r"[0-7]{4,5}", mode) or not path.startswith("/"):
            continue
        name, setuid = path.rsplit("/", 1)[-1], int(mode, 8) & 0o4000
        mount = max((m for m in ctx["nosuid"] if path.startswith(m.rstrip("/") + "/")), key=len, default="")
        if mount and len(mount) >= len(ctx["mount_of"](path)):
            rep.add(LOOK, "SUID files on a disk mounted nosuid",
                    "The bit has no effect there.", "Remove the bit anyway.", SUID, path)
            continue
        shown = f"{path} ({'SUID' if setuid else 'SGID'} {owner if setuid else group})"
        if path in writable:
            rep.add(HIGH, "SUID program this user can write to",
                    "The kernel usually drops the bit on a write, but nothing should be able to try.",
                    "Make it writable by root only.", SUID, shown)
        if SYSTEM_DIRS.match(path) and name in NORMAL_SUID:
            normal += 1
            continue
        fix = f"chmod {'u' if setuid else 'g'}-s, unless a package needs it."
        if re.search(r"/.+/(usr/)?(s?bin|lib(exec)?)/", path) and name in NORMAL_SUID and not path.startswith("/usr/local/"):
            rep.add(LOOK, "standard SUID programs inside another system's folder",
                    "A container, chroot or backup. Old copies keep old bugs.", fix, SUID, shown)
            continue
        prog = _program(copies.get(path) or path)
        if setuid and (prog in OPENS or prog in ANYARG):
            note = f", a copy of {prog}" if path in copies and _program(path) != prog else ""
            rep.add(HIGH if owner == "root" else MEDIUM, "SUID on a general-purpose program",
                    "It can start another program, or read or write files, and does it as the file's owner.",
                    fix, SUID, shown + note)
        elif setuid:
            rep.add(MEDIUM, "SUID program that no standard install has",
                    "Someone added it. Find out what it calls, which files it opens and what input it trusts.",
                    fix, SUID, shown)
        else:
            rep.add(MEDIUM if group in ("root", "shadow", "disk", "docker", "sudo") else LOOK,
                    "SGID program that no standard install has",
                    "It gives its group's access to whoever runs it.", fix, SUID, shown)
        if setuid and words.get(path) and path not in copies:
            rep.add(HIGH if owner == "root" else MEDIUM,
                    "SUID program that seems to call a command without its full path",
                    "The caller's PATH then decides which program runs. Read from the text inside "
                    "the file, so confirm it.",
                    "Use full paths in the program.", PATHENV,
                    f"{path}: " + ", ".join(repr(w) for w in words[path][:4]))
    if normal:
        rep.normal.append(f"SUID/SGID: {normal} standard programs")
    if (rows["CAPSTATE"] or [""])[0] != "checked":
        rep.unchecked.append("file capabilities: " + (rows["CAPSTATE"] or ["no answer"])[0])
    for r in rows["CAP"]:
        # "/usr/bin/ping cap_net_raw=ep", or with " = " between on older systems.
        cut = r.find(" cap_") if " cap_" in r else r.rfind(" =")
        if cut < 1 or not r.startswith("/"):
            continue
        path, caps = r[:cut].removesuffix(" =").rstrip(), r[cut:].strip()
        strong = caps.startswith("=") or any(c in caps for c in STRONG_CAPS)     # "=ep" is all of them
        if not strong and re.search(r"/s?bin/|/lib", path) and path.rsplit("/", 1)[-1] in NORMAL_CAPS:
            continue
        rep.add(HIGH if strong else LOOK,
                "file with a root-like capability" if strong else "file with an unusual capability",
                "Capabilities are pieces of root's power given to one program, and SUID searches miss them."
                if strong else "Not root-like by itself.",
                "setcap -r, unless a package needs it.", CAPS, f"{path} {caps}")


def _cron_user(rows) -> dict:
    """path or word -> account, for the lines of the system crontabs"""
    out = {}
    for r in rows["CRON"]:
        f, line = _split(r, 2)
        spool = "/spool/" in f
        m = re.match(r"\s*(?:@\w+|(?:\S+\s+){4}\S+)\s+(.*)$", line)
        if not m or re.match(r"\s*[A-Za-z_]+\s*=", line):
            continue
        user, _, cmd = ("root" if spool and f.endswith("/root") else f.rsplit("/", 1)[-1], "", m[1]) \
            if spool else m[1].partition(" ")
        out.setdefault(f, []).append((user, cmd.strip()))
    return out


def _bare(cmd: str) -> list:
    """Commands in a cron line that are looked up through PATH."""
    out = []
    for part in re.split(r"[;&|]+|\s-exec\s", cmd):
        words = [w for w in part.split() if not re.match(r"[A-Za-z_]\w*=", w)]
        while words and words[0] in ("(", "{", "!"):
            words.pop(0)
        if words and re.fullmatch(r"[A-Za-z][\w.+-]*", words[0]) and words[0] not in BUILTINS:
            out.append(words[0])
    return out


def _writes(rows, rep, ctx):
    crons = _cron_user(rows)
    cron_lines = [(f, u, c) for f, jobs in crons.items() for u, c in jobs]
    unit_user = defaultdict(set)
    for r in rows["UNIT"]:
        _f, user, line = _split(r, 3)
        for p in re.findall(r"/[^\s;\"']+", line):
            unit_user[p].add(user)
    scripts = defaultdict(list)
    for r in rows["SCRIPT"]:
        f, line = _split(r, 2)
        scripts[f].append(line)
    root_python = any("python" in x for t in ("CRON", "UNIT") for x in rows[t]) or any(
        x.startswith("root") and "python" in x for x in rows["PROC"]) or any(
        s and "python" in s[0] for s in scripts.values())
    owner_only = "Make it, and every folder above it, writable by root only."
    said = set()

    def who_runs(path):
        users = {u for _f, u, c in cron_lines if path in c}
        return "root" if not users or "root" in users else sorted(users)[0]

    def wildcard(lines):
        return [x for x in lines if GLOB.search(x) and GLOB_TOOLS.search(x)]

    for r in rows["WRITE"]:
        where, kind, owner, path = _split(r, 4)
        if kind not in _KIND or not path.startswith("/"):
            continue
        folder, _, target = path.partition(" (")
        target = target.rstrip(")") or path
        said |= {folder, target}
        shown = f"{target}: {_KIND[kind]}" + (f" ({folder})" if kind == "parent" else "")
        if where == "cron":
            user = who_runs(target)
            level = HIGH if user == "root" else MEDIUM
            if kind == "folder":
                hits = wildcard([c for _f, _u, c in cron_lines if target in c])
                if hits:
                    _wild(rep, level, target, hits)
                elif re.search(r"/etc/cron|/spool/cron", target):
                    rep.add(HIGH, "folder that cron reads is writable", "A new file there is a new job.",
                            owner_only, CRON, shown)
                else:
                    rep.add(LOOK, "folder used by a scheduled job is writable",
                            "Check what the job does with files other people put there.", owner_only, CRON, shown)
            else:
                rep.add(level, f"scheduled job of {user} runs or reads a file this user can change",
                        "The job runs by itself, so nobody has to be tricked.", owner_only, CRON, shown)
        elif where == "cronpath":
            words = sorted({w for f, jobs in crons.items() for _u, c in jobs for w in _bare(c)
                            if any(folder in x for x in rows["CRON"] if x.startswith(f + "|PATH"))})
            rep.add(HIGH if words else LOOK, "cron looks for commands in a folder this user can write to",
                    "The first match in PATH wins." if words else
                    "No job uses a command without its full path today.",
                    "Take the folder out of cron's PATH and use full paths.", PATHENV,
                    folder + (": used for " + ", ".join(words[:6]) if words else ""))
        elif where.startswith("script "):
            script = where[7:]
            hits = wildcard(scripts.get(script, []))
            if kind == "folder" and hits:
                _wild(rep, HIGH if who_runs(script) == "root" else MEDIUM, target, [f"{script}:{h}" for h in hits])
            elif kind == "folder":
                rep.add(LOOK, "folder used by a scheduled job is writable",
                        "Check what the job does with files other people put there.", owner_only, CRON,
                        f"{script} uses {target}")
            else:
                rep.add(HIGH if who_runs(script) == "root" else MEDIUM,
                        "script started by root uses a file this user can change",
                        "The script itself is protected and something it calls or reads is not.",
                        owner_only, HIJACK, f"{script} uses {shown}")
        elif where in ("unit", "service"):
            users = unit_user.get(target, set())
            if where == "service" and kind == "folder":
                continue
            other = where == "service" and users and "root" not in users
            user = sorted(users)[0] if other else "root"
            if where == "unit":
                rep.add(HIGH, "service definition this user can change",
                        "The definition says which command root's service manager starts.",
                        owner_only, UNIT, shown)
            else:
                rep.add(MEDIUM if other else HIGH, f"service running as {user} uses a file this user can change",
                        "It takes effect the next time the service starts.", owner_only, UNIT, shown)
        elif where == "process":
            if kind != "folder":
                rep.add(HIGH, "running root process started from a file this user can change",
                        "It takes effect when the process is started again.", owner_only, HIJACK, shown)
        elif where in ("system", "preload"):
            for pattern, level, tech, why in SYSTEM_FILES:
                if re.match(pattern, target):
                    rep.add(level, "system file this user can change", "Each of these is trusted by root.",
                            owner_only, tech, f"{shown}. {why}")
                    break
            else:
                rep.add(LOOK, "less critical system file this user can change", "Unusual, rarely enough alone.",
                        owner_only, HIJACK, shown)
        elif where == "library":
            rep.add(HIGH, "library folder this user can write to",
                    "Programs load code from it, root's included.", owner_only, PRELOAD, shown)
        elif where == "pythonpath":
            rep.add(HIGH if root_python else MEDIUM, "Python's module folder is writable",
                    "Python code run by root imports from it."
                    + ("" if root_python else " No root Python job was seen."), owner_only, HIJACK, shown)
        elif where == "rootpath":
            rep.add(MEDIUM, "folder in root's usual PATH is writable",
                    "Needs root to type or run a command by its short name.", owner_only, PATHENV, shown)
        elif where == "home":
            rep.add(HIGH if target.startswith("/root") else MEDIUM, "login file of another account is writable",
                    "It decides who may log in as that account, or runs when it does.", owner_only,
                    ACCOUNT, shown)
    # Inline wildcards and unwritable scripts are fine; what is left over:
    rest = []
    for r in rows["WRITABLE"]:
        _mode, owner, _group, path = _split(r, 4)
        if path.startswith("/") and path not in said and not re.match(
                r"/(var/(crash|lock|mail|metrics|lib/php/sessions|spool/(cron|samba|mail))|dev|snap)\b", path):
            rest.append(f"{path} (owner {owner})")
    if rest:
        rep.add(LOOK, "other people's files this user can change",
                "Nothing seen uses them automatically. Find out what does.", owner_only,
                "T1222.002 - Linux File and Directory Permissions Modification", *rest)


def _wild(rep, level, folder, hits):
    rep.add(level, "scheduled job uses * in a folder this user can write to",
            "The shell turns * into file names, and the tool can read a file name as an option.",
            "Use ./* or a folder name instead of *, and keep the folder root's own.",
            CRON, *[f"{h.strip()} (in {folder})" for h in hits[:4]])


def _accounts(rows, rep, ctx):
    for r in rows["USER"]:
        name, uid, _gid, state, _home, shell = _split(r, 6)
        if uid == "0" and name != "root":
            rep.add(HIGH, "second account with root's number", "uid 0 is root whatever the name says.",
                    "Remove it, and find out who added it.", ACCOUNT, name)
        if state == "empty":
            rep.add(HIGH if uid == "0" else MEDIUM, "account without a password",
                    "Some programs let it in with nothing typed.", "Lock it with passwd -l.", VALID,
                    f"{name} (uid {uid}, {shell})")
        if state == "hash":
            rep.add(HIGH if uid == "0" else MEDIUM, "password hash in /etc/passwd",
                    "Everyone can read that file.", "Run pwconv.", HASHES, name)
    for g in sorted(ctx["groups"]):
        if g in GROUPS:
            level, tech, why = GROUPS[g]
            if g == "root" and ctx["uid"] == "0":
                continue
            rep.add(level, f"member of the group {g}", why, f"Take the user out of {g}.", tech,
                    "id: " + ctx["id"][:160])
    others = [f"{u}: {g}" for r in rows["GROUP"] for g, us in [_split(r, 2)] for u in us.split(",")
              if g in GROUPS and GROUPS[g][0] in (HIGH, MEDIUM) and u and u != ctx["user"]]
    if others:
        rep.add(LOOK, "other accounts worth more than this one",
                "Their groups come close to root.", "Review who needs them.",
                "T1069.001 - Local Groups", *others)


def _files(rows, rep, ctx):
    for r in rows["SOCKET"]:
        rep.add(HIGH, "container service socket this user can write to",
                "Whoever can talk to it controls a service that runs as root.",
                "Limit the socket to root.", ESCAPE, r)
    for r in rows["SESSION"]:
        owner, path = _split(r, 2)
        rep.add(HIGH if owner == "root" else MEDIUM, "terminal session of another user that can be joined",
                "Joining it means typing as that user.", "Fix the socket's permissions.",
                "T1563 - Remote Service Session Hijacking", f"{path} ({owner})")
    for r in rows["DISK"]:
        rep.add(HIGH, "raw disk or memory device is readable", "It goes around every file permission.",
                "Limit the device to root and the disk group.", "T1006 - Direct Volume Access", r)
    for r in rows["READ"]:
        rep.add(HIGH if "shadow" in r or r.startswith("/root") or "opasswd" in r else LOOK,
                "protected file this user can read",
                "Hashes can be attacked offline, and root's folder holds keys and history.",
                "Restore its permissions.", HASHES, r)
    if any(p in ("", ".") or not p.startswith("/") for p in rows["PATHDIR"]):
        rep.add(LOOK, "this user's PATH holds a relative folder", "It matters if root's PATH is the same.",
                "Use full folder names.", PATHENV, ":".join(rows["PATHDIR"])[:200])
    for r in rows["EXPORT"]:
        if "no_root_squash" in r:
            ro = re.search(r"\bro\b", r) and not re.search(r"\brw\b", r)
            rep.add(MEDIUM if ro else HIGH, "NFS share that trusts root on other machines",
                    "Root on a machine that mounts it is root on these files.",
                    "Remove no_root_squash.", "T1210 - Exploitation of Remote Services", r)
    for r in rows["FSTAB"]:
        if "[hidden, " in r:
            rep.add(MEDIUM, "password in /etc/fstab", "Everyone can read that file.",
                    "Move it to a credentials file only root can read.", FILES, r)
    for r in rows["KEY"]:
        owner, locked, path = _split(r, 3)
        mine = owner == ctx["user"]
        rep.add(LOOK if mine else HIGH if owner == "root" and path.startswith(("/root", "/home")) else MEDIUM,
                "private key of this user" if mine else "private key this user can read",
                "Find out where it is accepted." if mine else "A key is a login without a password.",
                "Limit it to its owner." if not mine else "Give it a passphrase.", KEYS,
                f"{path} (owner {owner}, {'has a passphrase' if locked == 'yes' else 'no passphrase'})")
    for r in rows["SECRETFILE"]:
        kind, path = _split(r, 2)
        if path in rows["READ"]:
            continue
        strong = kind != "backup"
        rep.add(HIGH if kind == "password hashes" else MEDIUM if strong else LOOK,
                f"readable file: {kind}" if strong else "readable backups and archives",
                "Check whether it opens anything here." if strong else
                "Old copies often keep passwords that were later removed.",
                "Limit it to its owner.", HASHES if "hash" in kind else FILES, path)
    seen = defaultdict(list)
    for r in rows["SECRET"]:
        m = re.match(r"(/[^|:]*)[|:](\d+):(.*)$", r)
        if m:
            seen[m[1]].append(f"{m[1]}:{m[2]}: {m[3].strip()[:140]}")
        else:
            seen["environment"].append(r.replace("|", ": "))
    for path, hits in seen.items():
        hist = "history" in path or path.endswith(".viminfo")
        rep.add(MEDIUM, "password typed on a command line, kept in a history file" if hist
                else "possible password in a readable file",
                "People reuse passwords, so try to learn which account it belongs to.",
                "Remove it, and change the password.", HISTORY if hist else FILES, *hits[:3],
                f"{path}: {len(hits) - 3} more line(s) like it" if len(hits) > 3 else "")
    for r in rows["PROC"]:
        if "[hidden, " in r:
            rep.add(MEDIUM, "password on a running command line", "Every user can see running commands.",
                    "Pass it in a file or a variable.", "T1057 - Process Discovery", " ".join(r.split())[:200])
    for r in rows["HOMEOPEN"]:
        if r.startswith(("/home/", "/root")):
            rep.add(LOOK, "home folder of another user is open", "Read what is in it.",
                    "chmod 750.", "T1083 - File and Directory Discovery", r)
    local = [r.replace("|", " ") for r in rows["LISTEN"]
             if re.search(r"\|(127\.|\[?::1\]?:|\[::ffff:127\.)", r)
             and not re.search(r"127\.0\.0\.5[34](%lo)?:53$", r)]
    if local:
        rep.add(LOOK, "service only this machine can reach",
                "A scan from outside cannot see it, and such services are often less careful.",
                "Check that it needs a login.", SERVICES, *local)
    if rows["LISTENSTATE"]:
        rep.unchecked.append("open ports: " + rows["LISTENSTATE"][0])
    if rows["CONTAINER"]:
        rep.add(LOOK, "this is inside a container", "Root here is not root on the host.",
                "None needed.", ESCAPE, *rows["CONTAINER"])


def _anacron(rows, rep):
    """
    CVE-2026-159651: from December 2025 to December 2026 Debian's own anacron
    package held a backdoor that runs a file from /tmp as root. Here the
    package version does settle it, unlike the versions below.
    """
    for row in rows["PACKAGE"]:
        name, _, version = row.partition(" ")
        m = re.fullmatch(r"2\.3-(\d+)(\.\d+)?(?:ubuntu\d+(\.\d+)?)?(?:\+b\d+)?", version.strip())
        if name != "anacron" or not m or not 46 <= int(m[1]) <= 53 or m[2] or m[3]:
            continue
        rep.add(HIGH, "anacron package with a backdoor in it",
                "This version was tampered with before it was published. It runs one particular file "
                "from /tmp as root. Read about how it got in and stayed hidden.",
                "Update anacron to 2.3-53.1 (Ubuntu 26.10: 2.3-50ubuntu1.1) or later.",
                "T1195.002 - Compromise Software Supply Chain", f"{row} (CVE-2026-159651)", *rows["ANACRON"][:5])


def _versions(rows, rep, ctx):
    for prog, first, fixed, name in OLD:
        v = ctx.get(prog)
        if not v or not first <= v < fixed:
            continue
        if "Dirty Pipe" in name and (v[:2] == (5, 15) and v >= (5, 15, 25) or v[:2] == (5, 10) and v >= (5, 10, 102)):
            continue
        rep.add(LOOK, "version old enough to look up",
                "The number alone proves nothing: distributions fix these without changing it. Compare "
                "the package version with the distribution's own notice.", "Install updates.", EXPLOIT,
                f"{prog} {'.'.join(map(str, v))}: {name}",
                *[p for p in rows["PACKAGE"] if prog != "kernel" and re.match(rf"{prog}|policykit", p) and p.split()[1:]])


def analyse(text: str) -> tuple:
    """(Report, context). Never raises on what the file holds."""
    data = parse(text)
    rows, rep = data["rows"], Report()
    ident = (rows["ID"] or [""])[0]
    mounts = [_split(m, 3) for m in rows["MOUNT"]]
    sudo_v = next((v for v in rows["VERSION"] if v.startswith("Sudo version")), "")
    pk = next((v for v in rows["VERSION"] if v.startswith("pkexec")), "")
    kernel = (rows["KERNEL"] or [""])[0].split()
    m = re.match(r"uid=(\d+)\(([^)]*)\)", ident)
    ctx = {
        "id": ident, "uid": m[1] if m else "", "user": m[2] if m else "",
        "groups": set(re.findall(r"\(([^)]*)\)", ident.partition("gid=")[2])),
        "host": (rows["HOST"] or ["?"])[0],
        "os": next((o.partition("=")[2].strip('"') for o in rows["OS"] if o.startswith("PRETTY")), ""),
        "nosuid": [m[0] for m in mounts if "nosuid" in m[2].split(",")],
        "sudo": _version(sudo_v), "pkexec": _version(pk),
        "kernel": _version(kernel[1]) if len(kernel) > 1 else (),
        "mount_of": lambda p: max((x[0] for x in mounts if p.startswith(x[0].rstrip("/") + "/")),
                                  key=len, default="/"),
    }
    if not rows["FOOTHOLD"] and not data["raw_sudo"]:
        return None, ctx
    done, begun = set(rows["DONE"]), set(rows["BEGIN"])
    for s in SECTIONS:
        if s not in done:
            rep.unchecked.append(f"{s}: " + ("the output stops inside it" if s in begun else "not in the file"))
    rep.unchecked += [f"{t}: only part of it" for t in rows["TIMEOUT"]]
    rep.unchecked += [f"{t}: too many lines, the rest was left out" for t in rows["CUT"]]
    if data["odd"]:
        rep.unchecked.append(f"{data['odd']} line(s) that foothold.sh did not write were ignored")
    if ctx["uid"] == "0":
        rep.unchecked.append("everything: this was collected as root, who can change every file. Run it as the normal user")
    _sudo(rows, data["raw_sudo"], rep, ctx)
    _suid(rows, rep, ctx)
    if ctx["uid"] != "0":
        _writes(rows, rep, ctx)
        _files(rows, rep, ctx)
    _accounts(rows, rep, ctx)
    _anacron(rows, rep)
    _versions(rows, rep, ctx)
    return rep, ctx


def show(rep: Report, ctx: dict) -> str:
    out = [console.heading(f"{ctx['user'] or '?'} on {ctx['host']}" + (f", {ctx['os']}" if ctx["os"] else ""))]
    found = rep.sorted()
    count = {lv: sum(f.level == lv for f in found) for lv in ORDER}
    out.append(f"{count[HIGH]} high, {count[MEDIUM]} medium, {count[LOOK]} to look at\n")
    paint = {HIGH: (console.BRIGHT_RED, console.BOLD), MEDIUM: (console.BRIGHT_WHITE, console.BOLD),
             LOOK: (console.GREY,)}
    for f in found:
        out.append(console.c(f"{f.level}: {f.title}", *paint[f.level]))
        out += [f"    {e[:300]}" for e in f.evidence[:MAX_EVIDENCE]]
        if len(f.evidence) > MAX_EVIDENCE:
            out.append(f"    and {len(f.evidence) - MAX_EVIDENCE} more")
        out.append(f"  Why:   {f.why}")
        if f.level != LOOK:
            out.append(f"  Fix:   {f.fix}")
        out.append(f"  Study: {f.technique}\n")
    if rep.normal:
        out.append("Normal: " + "; ".join(rep.normal))
    if rep.unchecked:
        out.append(console.c("NOT CHECKED, so not clean either:", console.BRIGHT_WHITE, console.BOLD))
        out += [f"  {u}" for u in rep.unchecked]
    out.append(f"\nHTB Academy: {MODULE}. Each line above is a lead, not proof.")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Explain what foothold.sh found on a Linux box. Offline and free.")
    ap.add_argument("file", help="what foothold.sh printed, saved to a file")
    ap.add_argument("--json", metavar="FILE", help="also save the findings as JSON")
    ap.add_argument("--version", action="version", version=f"ai-recon-agent {__version__}")
    args = ap.parse_args()
    try:
        with open(args.file, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError as e:
        print(f"Cannot read {args.file}: {e.strerror}", file=sys.stderr)
        return EXIT_ERROR
    enc = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
    rep, ctx = analyse(raw[:MAX_BYTES].decode(enc, "replace").lstrip("\ufeff"))
    if rep is None:
        print(f"{args.file} is not output from foothold.sh. Run it like this:\n"
              f"  ssh user@TARGET 'sh -s' < foothold.sh > {args.file}", file=sys.stderr)
        return EXIT_ERROR
    if len(raw) > MAX_BYTES:
        rep.unchecked.append(f"anything after the first {MAX_BYTES // 1_000_000} MB of the file")
    print(show(rep, ctx))
    if args.json:
        doc = {"tool": f"ai-recon-agent {__version__}", "user": ctx["user"], "host": ctx["host"],
               "os": ctx["os"], "findings": [asdict(f) for f in rep.sorted()], "not_checked": rep.unchecked}
        try:
            Path(args.json).write_text(json.dumps(doc, indent=2), encoding="utf-8")
        except OSError as e:
            print(f"Cannot write {args.json}: {e.strerror}", file=sys.stderr)
            return EXIT_ERROR
    return EXIT_INCOMPLETE if any("not in the file" in u or "stops inside" in u for u in rep.unchecked) else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
