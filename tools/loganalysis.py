"""
tools/loganalysis.py
====================
Read-only, path-locked tools for hunting through log files. This is the
blue-team counterpart to tools/recon.py.

Two safety properties every function here upholds:

  1. READ-ONLY. Files are only ever opened for reading. Nothing in this
     module writes to, moves, or deletes a log. In real incident response
     you never mutate the evidence - preserving it is the whole job - so the
     tool models that discipline.

  2. PATH-LOCKED. Every source is resolved (following symlinks) and checked
     to be inside the workspace you pointed the hunt at. A tool call can't
     wander up to /etc/shadow via "../../.." or a planted symlink. This is
     the defensive analogue of the recon side's target allowlist: an
     explicit boundary of "these are the logs I'm authorized to analyze."

No network. No shell. Pure file IO + parsing.
"""

import bz2
import contextlib
import gzip
import lzma
import os
import re
import time
import zlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

import regex

import logtime

MAX_OUTPUT = 20000       # cap returned text so reports/context stay sane
MAX_LINES = 500          # cap for read_lines
MAX_MATCHES = 200        # cap for search
MAX_LINE_SCAN = 4000     # chars of a line a model-supplied regex may see
SPRAY_USERS = 3        # other accounts one address failed on before it got into one
SPRAY_SOURCES = 8      # other addresses that failed on one account before it was entered
BRUTE_FORCE_THRESHOLD = 5  # failures before a success that constitute a brute force
_TEXT_EXTS = {".log", ".txt", ".out", ".json", ".csv", ".ndjson", ".jsonl", ""}
# logrotate: auth.log.1, then auth.log.2.gz. Up to v1.6.6 neither was listed, so
# a hunt over a copied /var/log missed everything but the last few days.
_ROTATED = re.compile(r"(?:\.\d{1,3}|[.-]\d{8})$")
_OPENERS = {b"\x1f\x8b": gzip.open, b"BZh": bz2.open, b"\xfd7zXZ\x00": lzma.open}
_NOT_TEXT = {
    b"LPKSHHRH": "a systemd journal; export it with: journalctl --file NAME -o short-iso",
    b"ElfFile\x00": "a Windows event log; export it to text or JSON first",
    b"PK\x03\x04": "a zip archive; unpack it first",
    b"\x28\xb5\x2f\xfd": "zstd-compressed; unpack it first (unzstd NAME)",
}
MAX_UNPACKED = 1_000_000_000     # characters read out of one compressed log


class OutOfWorkspaceError(RuntimeError):
    pass


class LogSourceError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# path safety
# --------------------------------------------------------------------------- #
def _resolve_root(workspace: str) -> Path:
    root = Path(workspace).expanduser().resolve()
    if not root.exists():
        raise LogSourceError(f"Workspace path does not exist: {workspace}")
    return root


def _safe_path(workspace: str, source: str) -> Path:
    """
    Resolve `source` against the workspace and confirm it stays inside it.
    Raises OutOfWorkspaceError on any attempt to escape.
    """
    root = _resolve_root(workspace)

    # A single-file workspace: the only valid source is that file itself.
    if root.is_file():
        if not source or Path(source).name == root.name or source == str(root):
            return root
        raise OutOfWorkspaceError(
            f"Workspace is a single file ({root.name}); '{source}' is outside it."
        )

    candidate = (root / source).resolve()
    # commonpath raises ValueError on different drives (Windows) - treat as escape.
    try:
        inside = os.path.commonpath([str(root), str(candidate)]) == str(root)
    except ValueError:
        inside = False
    if not inside:
        raise OutOfWorkspaceError(
            f"'{source}' resolves outside the log workspace - refusing to read it."
        )
    if not candidate.exists() or not candidate.is_file():
        raise LogSourceError(f"No such log file in workspace: {source}")
    return candidate


# The two summaries read every line of a file, and until v1.5.1 they read it
# into memory first (f.read()), so a multi-gigabyte log could exhaust RAM
# before the output cap ever applied. They now stream, and stop at these
# bounds with a notice saying so. The lab logs are ~17k lines; these leave
# two orders of magnitude of headroom.
MAX_SUMMARY_LINES = 1_000_000
MAX_SUMMARY_LINE_CHARS = 8192   # one line with no newline cannot be a whole file
MAX_KEPT = 500                  # per list of examples kept for the output


def _is_log_name(path: Path) -> bool:
    name = path.name.lower()
    for ext in (".gz", ".bz2", ".xz"):
        name = name.removesuffix(ext)
    name = _ROTATED.sub("", name)
    return Path(name).suffix in _TEXT_EXTS


class _Unpacked:
    """readline() over a compressed log, stopping at MAX_UNPACKED or damage."""

    def __init__(self, f):
        self.f, self.left, self.cut = f, MAX_UNPACKED, False

    def readline(self, limit: int = -1) -> str:
        if self.left <= 0:
            self.cut = True
            return ""
        try:
            line = self.f.readline(limit)
        except (OSError, EOFError, zlib.error, lzma.LZMAError):
            self.left, self.cut = 0, True     # what came before it is still good
            return ""
        self.left -= len(line)
        return line


@contextlib.contextmanager
def _open_log(path: Path):
    """
    Open a log as text whatever it is stored as: plain, compressed, or in the
    UTF-16 that Windows tools write. All of these used to be read as plain
    UTF-8 and produced "0 failed logins", which reads as an all-clear.
    """
    with open(path, "rb") as f:
        head = f.read(16)
    for magic, what in _NOT_TEXT.items():
        if head.startswith(magic):
            raise LogSourceError(f"{path.name} was NOT read: it is {what}")
    opener = next((o for m, o in _OPENERS.items() if head.startswith(m)), None)
    encoding = "utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    if opener:
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            yield _Unpacked(f)
    else:
        with open(path, encoding=encoding, errors="replace") as f:
            yield f


def _capped_lines(f, limit: int = MAX_SUMMARY_LINE_CHARS):
    """
    The lines of an open file, each cut at `limit` characters. A log that is
    one endless line (a sparse or binary file) would otherwise be read into
    memory whole.
    """
    while line := f.readline(limit):
        if not line.endswith("\n"):
            while rest := f.readline(limit):   # skip the rest of a long line
                if rest.endswith("\n"):
                    break
        yield line


class _LineStream:
    """
    Iterate a log file line by line under the summary bounds. `.truncated`
    says whether the bounds stopped it, and `.notice()` says so in words.
    """

    def __init__(self, path: Path):
        self.path = path
        self.read = 0
        self.truncated = False
        self.damaged = False

    def __iter__(self):
        with _open_log(self.path) as f:
            for line in _capped_lines(f):
                if self.read >= MAX_SUMMARY_LINES:
                    self.truncated = True
                    return
                self.read += 1
                yield line.rstrip("\r\n")
            self.truncated = self.damaged = getattr(f, "cut", False)

    def notice(self) -> str:
        if self.damaged:
            return (f"!! DAMAGED: this compressed log could only be read for {self.read:,} "
                    f"line(s), so what follows covers part of it at best. Get a fresh copy.")
        if not self.truncated:
            return ""
        return (f"!! TRUNCATED: only the first {self.read:,} lines of this file were "
                f"read (limit {MAX_SUMMARY_LINES:,}). Counts below cover those lines "
                f"only. Use search or timeline to look further in.")




# --------------------------------------------------------------------------- #
# tools
# --------------------------------------------------------------------------- #
def _is_inside(root: Path, candidate: Path) -> bool:
    """True if `candidate` (already resolved) sits at or under `root`."""
    try:
        return os.path.commonpath([str(root), str(candidate)]) == str(root)
    except ValueError:  # different drives on Windows
        return False


def _workspace_files(root: Path) -> list:
    """
    Every log file in the workspace, under the containment rule.

    Shared by list_sources and timeline so the two can never disagree about
    what is in scope. Until v0.3.2 the walk used rglob and is_file(), both of
    which follow symlinks, so a link inside the workspace pointing at
    /etc/passwd was listed and read.
    """
    if root.is_file():
        return [root]
    files = []
    # followlinks=False stops os.walk descending symlinked directories;
    # the per-entry resolve below catches symlinked files.
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(dirnames)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            try:
                resolved = p.resolve()
            except (OSError, RuntimeError):
                continue
            if not _is_inside(root, resolved):
                continue
            if _is_log_name(resolved) and resolved.is_file():
                files.append(resolved)
    return files


def list_sources(workspace: str) -> dict:
    """
    List the log files available in the workspace, with size and line count.

    Entries are subject to the same containment rule as read_lines. Until
    v0.3.2 this walked with rglob and called is_file(), both of which follow
    symlinks, so a link inside the workspace pointing at /etc/passwd was
    listed AND opened to count its lines - out-of-workspace read access, from
    the half of the pair that was supposed to be the safe one. Anything this
    function lists must be something read_lines would allow.
    """
    root = _resolve_root(workspace)
    files = _workspace_files(root)

    rows = []
    for p in files:
        try:
            with _open_log(p) as f:
                n = sum(1 for _ in _capped_lines(f))
            rel = p.name if root.is_file() else str(p.relative_to(root))
            rows.append(f"{rel}\t{p.stat().st_size} bytes\t{n} lines")
        except (OSError, LogSourceError) as e:
            rows.append(f"{p.name}\t<unreadable: {e}>")

    body = "\n".join(rows) if rows else "(no readable log files found)"
    return {
        "command": f"list_sources({workspace})",
        "returncode": 0,
        "stdout": body[:MAX_OUTPUT],
        "stderr": "",
        "timed_out": False,
    }


def read_lines(workspace: str, source: str = "", start: int = 1, count: int = 100) -> dict:
    """Read a slice of a log file (1-indexed), capped to keep output sane."""
    path = _safe_path(workspace, source)
    count = max(1, min(int(count), MAX_LINES))
    start = max(1, int(start))

    out = []
    with _open_log(path) as f:
        for i, line in enumerate(_capped_lines(f), start=1):
            if i < start:
                continue
            if i >= start + count:
                break
            out.append(f"{i}: {line.rstrip()}")

    return {
        "command": f"read_lines({source or path.name}, start={start}, count={count})",
        "returncode": 0,
        "stdout": "\n".join(out)[:MAX_OUTPUT],
        "stderr": "",
        "timed_out": False,
    }


class UnsafePatternError(RuntimeError):
    pass


# The hard bound. Python's `re` cannot be interrupted, so the model's pattern
# runs on the third-party `regex` engine, whose search takes a timeout. The
# shape screen below stays as a fast, clear refusal for the obvious cases,
# but it is no longer what keeps the hunt alive: `(a|aa)+$` gets past it, and
# against a long line of a's that fails to match it backtracks exponentially.
SEARCH_BUDGET_S = 5.0


# A quantified group whose body is itself quantified - (a+)+, (a*)*, ([a-z]+)*
# and friends - is the shape that makes backtracking exponential. So is an
# alternation of equivalent branches, (x|x)*.
_NESTED_QUANT = re.compile(r"\((?:\?[:=!][^)]*|[^)])*[+*}]\s*\)\s*[+*{]")
_ALT_REPEAT = re.compile(r"\(([^)|]+)\|\1\)\s*[+*{]")


def check_pattern(pattern: str) -> None:
    """
    Reject model-supplied regexes whose shape makes catastrophic backtracking
    possible.

    v0.3.1 truncated each line to MAX_LINE_SCAN and treated the problem as
    solved. That bounds the input, not the work: `(a+)+$` against 4000
    characters that fail to match still explores exponentially many paths and
    hangs the process. The v0.3.1 regression test missed it because it used a
    pattern that SUCCEEDS, and catastrophic backtracking only happens when a
    match fails.

    Since v1.5.1 the hard bound is SEARCH_BUDGET_S, enforced by the `regex`
    engine's timeout in search(). What follows was the reasoning before that;
    the screen stays because a clear refusal up front beats a timeout.

    Be clear about what this is: a screen on pattern shape, not a hard bound
    on execution. Python's `re` has no timeout, `signal.alarm` is Unix-only
    (and this project is run on Windows), and a watchdog thread cannot
    interrupt a match because it holds the GIL in C. A genuine bound needs a
    subprocess - which would break the "no subprocess on the hunt path"
    property in architecture.md - or the third-party `regex` module, which
    supports `timeout=`. Both are recorded there as the real fix; this screen
    plus truncation is the proportionate one for a local study tool where the
    pattern comes from a model rather than an attacker.
    """
    if _NESTED_QUANT.search(pattern) or _ALT_REPEAT.search(pattern):
        raise UnsafePatternError(
            "Pattern refused: it contains a nested quantifier (a quantified "
            "group inside another quantifier, e.g. '(a+)+'), which can make "
            "matching take exponential time. Rewrite it without the inner "
            "quantifier - '(a+)+' is equivalent to 'a+' - or use a more "
            "specific pattern."
        )


def search(workspace: str, source: str = "", pattern: str = "", max_matches: int = 100, start: int = 1) -> dict:
    """Regex search within a log file, from line `start`. Read-only grep, essentially."""
    try:
        start = max(1, int(start))
    except (TypeError, ValueError, OverflowError):
        start = 1
    path = _safe_path(workspace, source)
    if not pattern:
        return {
            "command": "search(...)",
            "returncode": 2,
            "stdout": "",
            "stderr": "search needs a `pattern` (a regular expression).",
            "timed_out": False,
        }
    try:
        check_pattern(pattern)
        rx = regex.compile(pattern)
    except UnsafePatternError as e:
        return {
            "command": f"search(pattern={pattern!r})",
            "returncode": 2,
            "stdout": "",
            "stderr": str(e),
            "timed_out": False,
        }
    except (re.error, regex.error) as e:
        return {
            "command": f"search(pattern={pattern!r})",
            "returncode": 2,
            "stdout": "",
            "stderr": f"Invalid regex: {e}",
            "timed_out": False,
        }

    cap = max(1, min(int(max_matches), MAX_MATCHES))
    hits, size, total, last = [], 0, 0, 0
    stopped_at = None
    deadline = time.monotonic() + SEARCH_BUDGET_S
    with _open_log(path) as f:
        for i, line in enumerate(_capped_lines(f), start=1):
            # Truncate BEFORE matching: it bounds the input, the timeout
            # bounds the work, and the budget covers the whole file rather
            # than each line, so a million slow-but-legal lines stop too.
            if i < start:
                continue
            probe = line[:MAX_LINE_SCAN]
            remaining = deadline - time.monotonic()
            try:
                if remaining <= 0:
                    raise TimeoutError
                found = rx.search(probe, timeout=remaining)
            except TimeoutError:
                stopped_at = i
                break
            if found:
                # Counted to the end of the file, so that the oldest hundred of
                # nine hundred matches can't pass for all of them (v1.14.1).
                total, last = total + 1, i
                hit = f"{i}: {probe.rstrip()[:500]}"
                if len(hits) < cap and len(hits) + 1 == total and size + len(hit) < MAX_OUTPUT - 300:
                    hits.append(hit)
                    size += len(hit) + 1

    body = "\n".join(hits) if hits else "(no matches)"
    if total > len(hits):
        body = (f"!! {total} matches, the first {len(hits)} shown. The last match is on line {last}. To see later ones, "
                f"search again with start={int(hits[-1].partition(':')[0]) + 1} or higher, or narrow the pattern.\n") + body
    stderr = ""
    if stopped_at is not None:
        stderr = (f"Search stopped at line {stopped_at}: the pattern used up its "
                  f"{SEARCH_BUDGET_S:g}s budget. Matches above are real but the rest "
                  f"of the file was not searched. Use a simpler, more specific "
                  f"pattern (anchor it, avoid repeated alternations like (a|aa)+).")
    return {
        "command": f"search({source or path.name}, pattern={pattern!r})",
        "returncode": 0 if stopped_at is None else 3,
        "stdout": body[:MAX_OUTPUT],
        "stderr": stderr,
        "timed_out": stopped_at is not None,
    }


# --- auth.log / syslog analysis ------------------------------------------- #
# The username in an sshd line is whatever the client typed, spaces and all.
# Until v1.6.5 these patterns searched the whole line and took the first
# " from ", so a login as "x from 1.2.3.4" blamed 1.2.3.4, a login as
# "Accepted password for root from 8.8.8.8" was reported as a successful root
# login, and one with a space in it was not counted at all. Now the message
# must come from the right program, match from its first character, and the
# address is read from the END, which the server writes.
_RE_TAG = re.compile(r"(?:^|\s)(?P<prog>[A-Za-z][\w./-]*)(?:\(pam_unix\))?(?:\[\d+\])?:\s+(?P<msg>.*)$")
_RE_REPEATED = re.compile(r"^message repeated (?P<n>\d{1,6}) times: \[ ?(?P<msg>.*)\]$")
_SSH_END = r" from (?P<ip>\S+) port \d+(?: ssh\d?)?(?::.*)?$"
_RE_FAILED = re.compile(
    r"^Failed (?:password|keyboard-interactive/pam) for (?P<invalid>invalid user )?"
    r"(?P<user>.*)" + _SSH_END)
# With keyboard-interactive logins (PAM's own prompt) this is the only line sshd
# writes for a real account that failed, if the client then gives up. Seen on
# OpenSSH 9.6 in a lab run, where a password spray went unnoticed without it.
_RE_PAM_ERROR = re.compile(r"^error: PAM: [\w ]{1,60} for (?P<invalid>illegal user )?(?P<user>.*) from (?P<ip>\S+)$")
_RE_PID = re.compile(r"\[(\d+)\]:")
_RE_SSH_PAM = re.compile(r"^(?:pam_unix\(sshd:auth\): )?(?P<n>\d+ more )?authentication failures?;.*? rhost=(?P<ip>\S+)"
                         r"(?:\s+user=(?P<user>\S+))?\s*$")
_RE_ACCEPTED = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+)" + _SSH_END)
_RE_SUDO = re.compile(r"^(?P<user>\S+)\s*:.*?COMMAND=(?P<cmd>.+)$")
_RE_NEWUSER = re.compile(r"^new user: name=(?P<user>[^,]+)")
_SSHD = {"sshd", "sshd-session"}
_AUTH_PROGS = _SSHD | {
    "sudo", "su", "useradd", "adduser", "login", "systemd-logind", "CRON", "cron", "crond",
    "crontab", "usermod", "userdel", "gpasswd", "groupadd", "groupmems", "passwd", "chpasswd",
    "chsh", "chage", "pkexec", "polkitd", "doas", "unix_chkpwd",
}

# Privilege changes (v1.9.0). The formats are from real sudo, sudo-rs, su,
# shadow and cron on Ubuntu 22.04 and 26.04; pkexec and doas are from their source.
_RE_SUDO_FIELD = re.compile(r"^(TTY|PWD|CWD|USER|GROUP|CHROOT|TSID|ENV|COMMAND)=")
_RE_SU = re.compile(r"^\(to (?P<to>.+)\) (?P<by>\S+) on \S+$")
_RE_SU_FAILED = re.compile(r"^FAILED SU \(to (?P<to>.+)\) (?P<by>\S+) on \S+$")
_RE_SU_OLD = re.compile(r"^(?P<ok>Successful|FAILED) su for (?P<to>\S+) by (?P<by>\S+)$")
_RE_SU_PAM = re.compile(r"^pam_unix\(su(?:-l)?:session\): session opened for user (?P<to>[^\s(]+)"
                        r"(?:\(uid=\d+\))? by (?P<by>[^\s(]*)\(uid=(?P<uid>\d+)\)$")
_RE_PAM_FAIL = re.compile(r"^pam_unix\((?P<svc>sudo|polkit-1|doas):auth\): authentication failure;"
                          r".*? ruser=(?P<by>\S*)")
_RE_NEWUID = re.compile(r"^new user: name=(?P<user>[^,]+), UID=0,")
_RE_TO_UID0 = re.compile(r"^change user '(?P<user>.+)' UID from '\d+' to '0'$")
_RE_GROUP_ADD = re.compile(r"^add '(?P<user>.+)' to group '(?P<group>[^']+)'$"
                           r"|^user (?P<user2>\S+) added by \S+ to group (?P<group2>\S+)$")
_RE_SHELL = re.compile(r"^change user '(?P<user>.+)' shell from '(?P<old>[^']*)' to '(?P<new>[^']*)'$"
                       r"|^changed user '(?P<user2>.+)' shell to '(?P<new2>[^']*)'$")
_RE_PASSWORD = re.compile(r"password changed for (?P<user>\S+)$")
_RE_DELETED = re.compile(r"^delete user '(?P<user>.+)'$")
_RE_CRONTAB = re.compile(r"^\((?P<by>[^)]+)\) (?P<what>REPLACE|DELETE) \((?P<user>[^)]+)\)$")
_RE_CRON_CMD = re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)$")
_RE_PKEXEC = re.compile(r"^(?P<by>[^:\s]+): (?P<what>Executing command|Error executing command as another "
                        r"user: [^\[]+?) \[USER=(?P<user>[^\]]+)\].*?\[COMMAND=(?P<cmd>.*)\]$")
_RE_DOAS = re.compile(r"^(?P<by>\S+) ran command (?P<cmd>.+) as (?P<user>\S+) from .+$"
                      r"|^command not permitted for (?P<by2>\S+): (?P<cmd2>.+)$|^failed auth for (?P<by3>\S+)$")
_RE_ODD_PLACE = re.compile(r"(^|[\s'\"=;|&(])(/tmp/|/var/tmp/|/dev/shm/)|/\.[^./\s][^\s/]*")
_HANDLES_FILES = {"cp", "mv", "rm", "ls", "cat", "less", "tail", "head", "mkdir", "chown", "find", "du", "stat", "tee", "rsync"}
_ROOT_GROUPS = {"root", "sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "libvirt", "disk",
                "shadow", "kmem", "staff"}
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "ash", "csh", "tcsh", "su", "busybox"}


# A command that names a shell, or runs code, opens one whatever program it is
# (v1.14.0). Written as a list per program at first; that caught 52 of the 270
# sudo tricks on GTFOBins, so the command is judged and not the name.
_SHELL_WORD = re.compile(r"(?:^|[\s'\"=/!:(,|`;@])(?:ba|da|z|k|a|c|tc|fi)?sh(?=$|[\s'\"`);,|<&\]}\\:])")
_RUNS_CODE = re.compile(
    r"\bos\.(?:exec|system|popen)|\bpty\b|subprocess|posix_spawn|pcntl_exec|child_process|\bsystem\s*[(\"']|\bshell_exec|"
    r"\bexec\s*[(\"'{]|/dev/tcp/|/inet/tcp|\bEXEC:|--checkpoint-action|--to-command|--unzip-command|core\.pager|"
    r"ProxyCommand|(?:^|\s)-e\s*'?!|:!|-ex?\s+'?!|^\S+\s+!|--privileged|(?:-v|--volume|src=|source=)[= ]?/[:,]|\bchroot\s+/")
# Here a shell's name is an ordinary word: installing zsh, or a login shell.
_NAMES_ONLY = re.compile(r"^\S*(?:apt(?:-get|-cache)?|dpkg|dnf|yum|pacman|zypper|apk|snap|man|which|whereis|type|chsh|useradd|adduser|"
                         r"usermod|update-alternatives|ls|stat|cat|chmod|chown|systemctl|service|grep|cp|mv|rm|tee|touch|test)(?:\s|$)")
_SHELL_GIVEN = re.compile(r"(?:=|::)\s*['\"]?(?:/usr)?(?:/bin/)(?:ba|da|z)?sh\b")
# Programs with a way to a shell from the inside, typed where no log sees it.
# The names are from GTFOBins (https://gtfobins.github.io).
_CAN_OPEN_SHELL = frozenset((
    "R aa-exec ansible-playbook ansible-test aoss apt-get aptitude arch-nspawn ash asterisk at autoconf "
    "autoheader autoreconf aws bash bashbug batcat bconsole bee borg bpftrace bundle busctl busybox byebug cabal "
    "capsh cargo cdist certbot check_by_ssh check_ssl_cert choom chroot chrt clisp cmake cobc codex composer "
    "cowsay cowthink cpan cpio cpulimit crash crontab csh csvtool ctr dash dc debugfs dhclient distcc dmesg "
    "dmsetup doas docker dotnet dpkg dstat dvips easy_install easyrsa eb ed elvish emacs enscript env ex exiftool "
    "expect facter fastfetch find firejail fish flock forge ftp fzf gawk gcc gcloud gdb gem genie ghc ghci gimp "
    "ginsh git gnuplot go grc gtester guile hg hping3 iftop ionice ip irb ispell java jjs joe journalctl "
    "jrunscript jshell jtag julia knife ksu kubectl latex latexmk ld.so less lftp loginctl logrotate logsave "
    "ltrace lua lualatex luatex lxd m4 mail make man mawk minicom more mosh-server msfconsole msgfilter multitime "
    "mysql nano ncdu ncftp needrestart neofetch nice nmap node nohup npm nroff nsenter octave opencode openvpn "
    "opkg pandoc pdb pdflatex pdftex perf perl perlbug pexec pg php pic pidstat pip pipx pkexec plymouth podman "
    "poetry posh pry psftp psql puppet pwsh python rake ranger rc restic rlwrap rpm rpmdb rpmquery rpmverify "
    "rsync rtorrent ruby run-mailcap run-parts runscript rustc rustup sash scanmem scp screen script scrot sed "
    "service setarch setlock sftp sg slsh smbclient socat softlimit split sqlite3 sqlmap ssh ssh-agent sshfs "
    "sshpass sshuttle start-stop-daemon stdbuf strace su sudo systemctl systemd-resolve systemd-run tar task "
    "taskset tasksh tclsh tcsh tdbtool telnet tex time timedatectl timeout tmate tmux top torify torsocks tshark "
    "unshare uv vagrant valgrind vi vigr vim vipw volatility watch wg-quick wget wireshark wish xargs xdg-user- "
    "dir xdotool yarn yash yt-dlp yum zathura zip zless zsh zypper "
).split())
_ROOT_DOES = (
    ("LOGS OR AUDITING TAMPERED WITH", re.compile(
        r"(?:\brm|truncate|shred|unlink|\btee|\bcp|\bmv|\bln|\bdd|sed -i|\bvi|chattr)\b.*(?:/var/log|/run/log|_history|wtmp|"
        r"btmp|lastlog)|systemctl\s+(?:stop|disable|mask|kill)\s.*(?:auditd|syslog|journald|fail2ban|ufw|firewalld|apparmor|"
        r"falco|wazuh|osquery|crowdsec|falcon)|\bfind\s.*(?:/var/log|_history).*(?:-delete|\brm\b|truncate|shred)|service\s+(?:auditd|rsyslog|fail2ban|ufw)\s+stop|auditctl\s+(?:-e\s*0|-D)|"
        r"journalctl\s.*--vacuum|setenforce\s+0|ufw\s+disable|iptables\s+-F|kill(?:all)?\b.*(?:auditd|syslog|journald)")),
    ("A WAY BACK IN", re.compile(
        r"authorized_keys|/etc/(?:sudoers|cron|passwd|ld\.so\.preload|rc\.local|profile|pam\.d|systemd/system|"
        r"update-motd\.d)|/var/spool/cron|chmod\s.*(?:\+s|\b[2467]\d{3}\b|=\S*s)|setcap\s")),
    ("ROOT TOUCHED PASSWORDS OR KEYS", re.compile(
        r"/etc/(?:shadow|gshadow|krb5\.keytab)|/id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|/etc/ssh/ssh_host_\w+_key\b(?!\.pub)|"
        r"\.kdbx\b|\.aws/credentials")),
    ("ROOT DOWNLOADED SOMETHING", re.compile(
        r"\b(?:curl|wget|ncat?|netcat|socat|ftpget|tftp)\b.*(?:https?://|ftp://|\d+\.\d+\.\d+\.\d+)")),
)
_READS_ONLY = re.compile(r"^\S*(?:cat|less|head|tail|grep|ls|stat|wc|md5sum|sha256sum|diff|file|cut|sort|awk)\b(?!.*[;|&>`$]|.*system)")


def _opens_a_shell(cmd: str) -> bool:
    prog, _, args = cmd.partition(" ")
    if _RUNS_CODE.search(cmd):
        return True
    if _NAMES_ONLY.match(cmd):
        return bool(_SHELL_GIVEN.search(args))
    return bool(_SHELL_WORD.search(args))


class _Privilege:
    """What a log says about people becoming root, or arranging to."""

    def __init__(self):
        self.alerts: dict = {}          # text -> times, the part worth reading first
        self.ran: dict = {}
        self.refused: dict = {}
        self.changes: dict = {}
        self.inside: dict = {}          # programs that can open a shell from the inside
        self.jobs: Counter = Counter()
        self.su_pam: dict = {}
        self.su_seen = self.sudo_rs = False
        self.sudo_ran = self.sudo_sessions = 0
        self.sudo_told: set = set()     # users sudo itself reported a wrong password for
        self.pam_fail: Counter = Counter()
        self.where = ""                 # "line 12, Dec 17 02:10:01" of the line being read
        self.first: dict = {}           # alert -> where it was first seen
        self.kinds: Counter = Counter()
        self.unkept = 0

    @staticmethod
    def _kind(text: str) -> str:
        return re.split(r": | added to | became ", text)[0][:40]

    def _note(self, where: dict, text: str, times: int = 1) -> None:
        if where is not self.alerts:
            if text in where or len(where) < MAX_KEPT:
                where[text] = where.get(text, 0) + times
            return
        # Kept per kind, so that writing thousands of one can't crowd out another.
        kind = self._kind(text)
        kind = kind if kind in self.kinds or len(self.kinds) < 60 else "other"
        if text in where or self.kinds[kind] < 200:
            self.kinds[kind] += text not in where
            where[text] = where.get(text, 0) + times
            self.first.setdefault(text, self.where)
        else:
            self.unkept += times

    def _sudo(self, msg: str, times: int) -> None:
        if msg.startswith("pam_unix(sudo:session): session opened"):
            self.sudo_sessions += times
        m = _RE_SUDO.match(msg)
        if not m:
            return
        user, cmd = _shown_user(m.group("user")), m.group("cmd").strip()[:200]
        if re.match(r"\S+ :  (TTY|PWD)=", msg):
            self.sudo_rs = True
        if msg.count("COMMAND=") > 1:
            cmd += "  [this line has more than one COMMAND=, so read it with read_lines]"
        first = msg.split(" : ", 1)[-1].split(" ; ", 1)[0].strip()
        target = re.search(r"; USER=(\S+) ;", msg)
        if not _RE_SUDO_FIELD.match(first):
            # Until v1.9.0 these were listed as commands that ran.
            self._note(self.refused, f"{user}, sudo {cmd}: {first[:80]}", times)
            if "incorrect password" in first:
                self.sudo_told.add(m.group("user"))
            if re.search(r"NOT (in sudoers|authorized)|command not allowed", first):
                self._note(self.alerts, f"sudo refused {user}: {first[:80]} ({cmd})", times)
            return
        if cmd in ("list", "validate"):
            self._note(self.ran, f"{user} ran sudo -{cmd[0]} (looked up their own rights)", times)
            return
        self.sudo_ran += times
        as_user = target.group(1) if target else "root"
        self._note(self.ran, f"{user} ran {cmd}" + ("" if as_user == "root" else f" as {as_user[:40]}"), times)
        words = cmd.split()
        if as_user == "root" and words and words[0].rsplit("/", 1)[-1] in _SHELLS and m.group("user") != "root":
            self._note(self.alerts, f"root shell through sudo: {user} ran {cmd}", times)
        elif as_user == "root" and _opens_a_shell(cmd):
            self._note(self.alerts, f"root shell through another program: {user} ran {cmd}", times)
        if as_user == "root":
            prog = words[0].rsplit("/", 1)[-1] if words else ""
            if re.sub(r"[\d.]+$", "", prog) in _CAN_OPEN_SHELL or prog in _CAN_OPEN_SHELL:
                self._note(self.inside, f"{user}: {prog}", times)
            only_reads = _READS_ONLY.match(cmd)
            for what, pattern in _ROOT_DOES:
                if only_reads and "PASSWORDS" not in what:
                    continue
                if pattern.search(cmd):
                    self._note(self.alerts, f"{what}: {user} ran {cmd}", times)
        moves_files = words and words[0].rsplit("/", 1)[-1] in _HANDLES_FILES and not _RE_ODD_PLACE.search(words[0])
        if as_user == "root" and not moves_files and _RE_ODD_PLACE.search(cmd):
            self._note(self.alerts, f"root ran something from a temporary or hidden place: {user} ran {cmd}", times)

    def read(self, prog: str, msg: str, times: int = 1) -> None:
        def who(m, name):
            return _shown_user(next((v for k, v in m.groupdict().items()
                                     if v is not None and k.rstrip("23") == name), "") or "?")
        if m := _RE_PAM_FAIL.match(msg):
            self.pam_fail[(m.group("svc"), m.group("by"))] += times
        if prog == "sudo":
            self._sudo(msg, times)
        elif prog in ("su", "su-l"):
            if m := _RE_SU.match(msg):
                self.su_seen = True
                if m.group("by") != "root":
                    self._note(self.alerts if m.group("to") == "root" else self.ran,
                               f"{who(m, 'by')} became {who(m, 'to')} with su", times)
            elif m := _RE_SU_FAILED.match(msg):
                self._note(self.refused, f"{who(m, 'by')}, su to {who(m, 'to')}: failed", times)
            elif m := _RE_SU_OLD.match(msg):
                self.su_seen = True
                if m.group("ok") == "FAILED":
                    self._note(self.refused, f"{who(m, 'by')}, su to {who(m, 'to')}: failed", times)
                elif m.group("by") != "root":
                    self._note(self.alerts if m.group("to") == "root" else self.ran,
                               f"{who(m, 'by')} became {who(m, 'to')} with su", times)
            elif (m := _RE_SU_PAM.match(msg)) and m.group("uid") != "0":
                self._note(self.su_pam, f"{m.group('by') or 'uid ' + m.group('uid')} became {m.group('to')} with su", times)
        elif prog in ("useradd", "adduser", "usermod", "gpasswd", "groupmems", "chsh", "passwd",
                      "chpasswd", "userdel"):
            if m := _RE_NEWUID.match(msg) or _RE_TO_UID0.match(msg):
                self._note(self.alerts, f"account with root's number (uid 0): {who(m, 'user')}, by {prog}", times)
            elif m := _RE_GROUP_ADD.match(msg):
                text = f"{who(m, 'user')} added to group {who(m, 'group')}"
                self._note(self.alerts if (m.group("group") or m.group("group2")) in _ROOT_GROUPS
                           else self.changes, text, times)
            elif m := _RE_SHELL.match(msg):
                self._note(self.changes, f"{who(m, 'user')} now has the shell {who(m, 'new')}"
                           + (f" (was {m.group('old')[:60]})" if m.group("old") else ""), times)
            elif m := _RE_PASSWORD.search(msg):
                self._note(self.alerts if m.group("user") == "root" else self.changes,
                           f"password changed for {who(m, 'user')}", times)
            elif m := _RE_DELETED.match(msg):
                self._note(self.changes, f"account removed: {who(m, 'user')}", times)
        elif prog == "crontab" and (m := _RE_CRONTAB.match(msg)):
            self._note(self.alerts if m.group("user") == "root" and m.group("what") == "REPLACE" else self.changes,
                       f"{who(m, 'by')} {'changed' if m.group('what') == 'REPLACE' else 'deleted'}"
                       f" the crontab of {who(m, 'user')}", times)
        elif prog in ("CRON", "cron", "crond", "CROND") and (m := _RE_CRON_CMD.match(msg)):
            text = f"{who(m, 'user')}: {m.group('cmd').strip()[:200]}"
            if text in self.jobs or len(self.jobs) < MAX_KEPT:
                self.jobs[text] += times
            if _RE_ODD_PLACE.search(m.group("cmd")):
                self._note(self.alerts, f"cron runs something from a temporary or hidden place: {text}", times)
        elif prog == "pkexec" and (m := _RE_PKEXEC.match(msg)):
            text = f"{who(m, 'by')}, pkexec {m.group('cmd')[:200]}"
            if m.group("what").startswith("Error"):
                self._note(self.refused, text + ": " + m.group("what").rsplit(": ", 1)[-1][:60], times)
            else:
                self._note(self.ran, text + f" as {who(m, 'user')}", times)
        elif prog == "doas" and (m := _RE_DOAS.match(msg)):
            if m.group("cmd"):
                self._note(self.ran, f"{who(m, 'by')} ran {m.group('cmd')[:200]} as {who(m, 'user')} with doas", times)
            else:
                self._note(self.refused, f"{who(m, 'by')}, doas {(m.group('cmd2') or 'wrong password')[:200]}", times)

    def _alerts(self) -> list:
        """Every kind of alert gets a few lines, so many of one can't push out the only one of another."""
        kinds: dict = {}
        for text, n in self.alerts.items():
            kinds.setdefault(self._kind(text), []).append((text, n))
        out = ["!! PRIVILEGE CHANGES TO READ FIRST:"] if kinds else []
        most = max(3, 48 // max(1, len(kinds)))
        for rows in list(kinds.values())[:24]:
            for text, n in rows[:most]:
                where = self.first.get(text)
                out.append(f"  {text}" + (f" ({n} times)" if n > 1 else "") + (f"  [{where}]" if where else ""))
            if len(rows) > most:
                out.append(f"    and {len(rows) - most} more like that")
        if len(kinds) > 24:
            out.append(f"  and {len(kinds) - 24} more kinds")
        if self.unkept:
            out.append(f"  {self.unkept} further event(s) were not kept: this log is unusually full of them")
        return out

    def lines(self) -> list:
        def block(title, items, most=40):
            # The rarest first: what an intruder does once is what routine buries.
            items = sorted(items, key=lambda i: i[1]) if len(items) > most else items
            shown = [f"  {t}" + (f" ({n} times)" if n > 1 else "") for t, n in items[:most]]
            more = [f"  and {len(items) - most} more kinds, which happened as often or more"] if len(items) > most else []
            return [title, *shown, *more] if items else []
        if not self.su_seen:
            for t, n in self.su_pam.items():
                self._note(self.alerts if t.endswith("became root with su") else self.ran, t, n)
        for (svc, by), n in self.pam_fail.items():
            if by not in self.sudo_told:
                self._note(self.refused, f"{_shown_user(by or '?')}, wrong password at {svc}", n)
        out = self._alerts()
        out += block("Privilege escalation (sudo) events:", list(self.ran.items()), 25)
        inside = sorted(self.inside.items(), key=lambda i: i[1])
        if inside:
            out.append("Ran as root and able to open a shell from the inside, which no log line would show (GTFOBins), "
                       "rarest first: " + ", ".join(f"{t} ({n})" for t, n in inside[:20])
                       + (f" and {len(inside) - 20} more" if len(inside) > 20 else ""))
        out += block("Tried and refused (sudo, su, pkexec, doas). None of these ran:", list(self.refused.items()))
        out += block("Account, password and crontab changes:", list(self.changes.items()))
        out += block("Commands started by cron:", self.jobs.most_common(), 25)
        if self.sudo_rs:
            out.append("Note: this sudo is sudo-rs (Ubuntu 26.04 and later), which does not log a refused "
                       "command. None listed is not proof that none was tried.")
        if self.sudo_sessions and self.sudo_ran > self.sudo_sessions:
            out.append(f"Note: {self.sudo_ran - self.sudo_sessions} sudo command line(s) have no session line to "
                       "go with them. Any local user can write such a line with `logger`, so check them.")
        return out


def _fit(lines: list) -> str:
    """The lines that fit, and a plain statement when some did not."""
    text = "\n".join(lines)
    if len(text) <= MAX_OUTPUT:
        return text
    return (text[:MAX_OUTPUT - 200].rpartition("\n")[0]
            + "\n!! CUT HERE: there was more than fits. Use search or timeline for the rest.")


def _message(line: str) -> tuple:
    """(program, message, times) for a syslog line; program is "" without a tag."""
    m = _RE_TAG.search(line)
    if not m or line.startswith(("Failed ", "Accepted ")):   # no syslog header
        return "", line.strip(), 1
    msg, times = m.group("msg").rstrip(), 1
    if r := _RE_REPEATED.match(msg):
        msg, times = r.group("msg").rstrip(), max(1, int(r.group("n")))
    return m.group("prog").rsplit("/", 1)[-1], msg, times


def _shown_user(name: str) -> str:
    """A username as the summary prints it: quoted when it isn't a plain one."""
    return name[:80] if re.fullmatch(r"[\w.@$-]+", name) else repr(name[:80])


# Syslog timestamps carry no year: "Aug 19 10:00:11 host sshd[123]: ..."
_RE_SYSLOG_TS = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
)
_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1
    )
}


def _parse_syslog_ts(line: str):
    """
    Parse a syslog timestamp into a comparable (month, day, h, m, s) tuple, or
    None if the line doesn't carry one. There is no year in the format, so the
    caller handles rollover; within a single log window this ordering is
    correct.
    """
    m = _RE_SYSLOG_TS.match(line)
    if not m:
        return None
    mon = _MONTHS.get(m.group("mon"))
    if mon is None:
        return None
    return (mon, int(m.group("day")), int(m.group("h")), int(m.group("m")), int(m.group("s")))


def auth_summary(workspace: str, source: str = "") -> dict:
    """
    Parse an OpenSSH/auth.log-style file and summarise the authentication
    story: failed attempts (by user and source IP), successful logins,
    invalid-user probes, new accounts, and every way of becoming root that the
    log records: sudo, su, pkexec, doas, group, password and cron changes, with
    what was refused kept apart from what ran. Crucially it
    flags any source IP that FAILED repeatedly and then SUCCEEDED - the
    signature of a brute force that worked.
    """
    path = _safe_path(workspace, source)
    stream = _LineStream(path)

    failed_by_ip: Counter = Counter()
    failed_by_user: Counter = Counter()
    pam_by_ip: Counter = Counter()               # the same failures as PAM tells them, for logs with nothing else
    pam_users: Counter = Counter()
    logins: Counter = Counter()                  # (method, user, ip) -> times
    login_first: dict = {}
    tried_by_ip: dict = {}                       # ip -> {user: failures so far}
    tries_on_user: dict = {}                     # user -> {ip: failures since the last login}
    told: dict = {}                              # sshd pid -> failures PAM's line already gave
    quotes: dict = {}                            # "line 12, ..." -> that line, for the ones worth quoting
    sprayed: dict = {}
    from_many: dict = {}
    invalid_users: set[str] = set()
    privilege = _Privilege()
    new_users: list[str] = []

    # Ordered per-source event log, so the brute-force correlation can require
    # failures to precede a success rather than merely co-occur with one.
    # Sort key is (year_epoch, timestamp, line_no): the year_epoch counter
    # increments when the month goes backwards, which handles a log that spans
    # a new year. Lines with no parseable timestamp fall back to line order,
    # which is correct for an append-ordered file.
    events_by_ip: dict[str, list[tuple]] = {}
    year_epoch = 0
    prev_month = None
    recognised = lineno = 0

    for lineno, line in enumerate(stream, start=1):
        ts = _parse_syslog_ts(line)
        if ts is not None:
            if prev_month is not None and ts[0] < prev_month:
                year_epoch += 1
            prev_month = ts[0]
        key = (year_epoch, ts if ts is not None else (0, 0, 0, 0, 0), lineno)

        prog, msg, times = _message(line)
        privilege.where = f"line {lineno}, {line[:19] if line[:1].isdigit() else line[:15]}"
        if prog in _AUTH_PROGS or msg.startswith(("Failed ", "Accepted ")):
            recognised += 1
        ssh = prog in _SSHD or not prog
        failed = _RE_FAILED.match(msg) if ssh else None
        if ssh and (pam := _RE_PAM_ERROR.match(msg)):
            pid = _RE_PID.search(line)
            if pid and not pam.group("invalid") and "failure" in msg.lower():
                if len(told) > 10_000:
                    told.clear()
                told[pid[1]] = told.get(pid[1], 0) + times
                failed = pam
        elif failed and "keyboard-interactive" in msg[:40] and (pid := _RE_PID.search(line)) and told.get(pid[1]):
            told[pid[1]] -= 1
            continue
        if m := failed:
            ip, user = m.group("ip"), _shown_user(m.group("user"))
            if m.group("invalid") and len(invalid_users) < MAX_KEPT:
                invalid_users.add(user)
            mine = tried_by_ip.setdefault(ip, {})
            if user in mine or len(mine) < 200:
                mine[user] = mine.get(user, 0) + times
            on = tries_on_user.setdefault(user, {})
            if ip in on or len(on) < 2_000:
                on[ip] = on.get(ip, 0) + times
            failed_by_ip[ip] += times
            failed_by_user[user] += times
            events_by_ip.setdefault(ip, []).append((key, "fail", times))
        elif ssh and (m := _RE_ACCEPTED.match(msg)):
            ip = m.group("ip")
            user = _shown_user(m.group("user"))
            login = (m.group("method"), user, ip)
            if login in logins or len(logins) < 20_000:
                logins[login] += times
                login_first.setdefault(login, privilege.where)
            if len(quotes) < 500 and (len(tried_by_ip.get(ip, {})) >= SPRAY_USERS or len(tries_on_user.get(user, {})) >= SPRAY_SOURCES):
                quotes.setdefault(privilege.where, line.strip())
            others = [u for u in tried_by_ip.get(ip, {}) if u != user]
            if len(others) >= SPRAY_USERS:
                sprayed.setdefault((ip, user), (len(others), privilege.where))
            on = {i: n for i, n in tries_on_user.pop(user, {}).items() if i != ip}
            if len(on) >= SPRAY_SOURCES and m.group("method") != "publickey":
                from_many.setdefault((user, ip), (sum(on.values()), len(on), privilege.where))
            events_by_ip.setdefault(ip, []).append((key, "success", times))
        elif prog in _SSHD and (m := _RE_SSH_PAM.match(msg)):
            n = times * (int(m.group("n").split()[0][:6]) if m.group("n") else 1)
            pam_by_ip[m.group("ip")] += n
            if m.group("user"):
                pam_users[_shown_user(m.group("user"))] += n
        elif prog:
            before = len(privilege.first)
            privilege.read(prog, msg, times)
            if len(privilege.first) > before and len(quotes) < 500:
                quotes[privilege.where] = line.strip()
        if prog in ("useradd", "adduser") and (m := _RE_NEWUSER.match(msg)):
            if len(new_users) < MAX_KEPT:
                new_users.append(m.group("user").strip())

    # A source is flagged only if it accumulated BRUTE_FORCE_THRESHOLD failures
    # strictly BEFORE its first success. An administrator who logs in and then
    # fatfingers their password five times has failures after the success and
    # is correctly not reported - that false positive was the v0.3.0 defect,
    # and it appeared at the top of the report marked '!!' where the prompt
    # told the model to treat it as evidence.
    brute_then_success = []
    for ip, evs in events_by_ip.items():
        evs.sort(key=lambda e: e[0])
        fails_before = 0
        for _key, kind, times in evs:
            if kind == "fail":
                fails_before += times
            else:  # success
                if fails_before >= BRUTE_FORCE_THRESHOLD:
                    brute_then_success.append((ip, fails_before))
                break
    brute_then_success.sort()

    lines = []
    if lineno and not recognised:
        lines.append(
            "!! NOT AN AUTH LOG: no sshd, sudo, su or useradd line was found in "
            f"{lineno} line(s), so the zeros below are not a clean result. Look at the "
            "file with read_lines.")
    # What an analyst has to see comes first. Until v1.14.0 it came last, after
    # every probed name and every login: on three weeks of an ordinary server's
    # log the output was full before the first alert was reached.
    if brute_then_success:
        lines.append(
            f"!! LIKELY SUCCESSFUL BRUTE FORCE (>={BRUTE_FORCE_THRESHOLD} failures "
            f"BEFORE the first success from that source):"
        )
        for ip, n in brute_then_success[:20]:
            lines.append(f"  {ip}: {n} failures preceded its first successful login")
    if sprayed:
        lines.append("!! LIKELY PASSWORD SPRAY THAT WORKED (one address tried several accounts, then got into one):")
        for (ip, user), (n, where) in list(sprayed.items())[:20]:
            lines.append(f"  {ip}: failed on {n} other account(s), then logged in as {user}  [{where}]")
    if from_many:
        lines.append("!! LOGIN AFTER FAILURES FROM MANY ADDRESSES (brute force spread out to stay under the limit, "
                     "or background noise before a real login; check the address):")
        for (user, ip), (n, sources, where) in list(from_many.items())[:20]:
            lines.append(f"  {user}: {n} failures from {sources} other addresses, then a password login from {ip}  [{where}]")
    told_of = [w for _, w in sprayed.values()] + [w for *_, w in from_many.values()] + list(privilege.first.values())
    exact = [quotes[w] for w in dict.fromkeys(told_of) if w in quotes][:16]
    if exact:
        exact = ["The lines behind the alerts, word for word, to quote as evidence:", *(f"  {x[:400]}" for x in exact)]
    alerts = privilege._alerts()
    lines += alerts + exact + privilege.lines()[len(alerts):]
    if new_users:
        lines.append(f"New accounts created: {', '.join(new_users[:40])}")

    if logins:
        lines.append("Successful logins:")
        per_user: Counter = Counter()
        for (_, user, _), n in logins.items():
            per_user[user] += n
        # An address a regular user came from only once or twice stands out.
        odd = [k for k, n in logins.items() if n <= max(2, per_user[k[1]] // 50) and per_user[k[1]] >= 10]
        for key in odd[:15]:
            lines.append(f"  {key[1]} via {key[0]} from {key[2]}  <-- rare: {logins[key]} of "
                         f"{per_user[key[1]]} logins  [{login_first[key]}]")
        rare = set(odd)
        rest = [(k, n) for k, n in logins.most_common() if k not in rare]
        for (method, user, ip), n in rest[:25]:
            lines.append(f"  {user} via {method} from {ip}" + (f" ({n} times)" if n > 1 else ""))
        if hidden := max(0, len(rest) - 25) + max(0, len(odd) - 15):
            lines.append(f"  and {hidden} more combinations of user and address")
    if pam_by_ip and not failed_by_ip:
        lines.append("sshd wrote no 'Failed password' lines here, so these failures are from PAM:")
        failed_by_ip, failed_by_user = pam_by_ip, pam_users
    lines.append(f"Total failed logins: {sum(failed_by_ip.values())}"
                 + (f" from {len(failed_by_ip)} address(es)" if failed_by_ip else ""))
    if failed_by_ip:
        lines.append("Top source IPs by failed attempts:")
        for ip, n in failed_by_ip.most_common(10):
            lines.append(f"  {ip}: {n}")
    if failed_by_user:
        lines.append("Most-targeted usernames:")
        for u, n in failed_by_user.most_common(10):
            lines.append(f"  {u}: {n}")
    if invalid_users:
        names = sorted(invalid_users)
        lines.append(f"Invalid (non-existent) users probed: {', '.join(names[:40])}"
                     + (f" and {'at least ' if len(names) >= MAX_KEPT else ''}{len(names) - 40} more"
                        if len(names) > 40 else ""))

    return {
        "command": f"auth_summary({source or path.name})",
        "returncode": 0,
        "stdout": _fit(([stream.notice()] if stream.truncated else []) + lines),
        "stderr": stream.notice(),
        "timed_out": False,
    }


# --- web access log analysis ---------------------------------------------- #
# Apache writes a quote inside a field as \\", so a field ends at the first
# quote that is not escaped. Until v1.6.5 one quote in a URL or user agent made
# the whole line unreadable here, which is an easy way to stay out of a report.
_FIELD = r'"((?:[^"\\]|\\.)*)"'
_RE_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    + _FIELD.replace("((", "(?P<req>(") + r' (?P<status>\d{3}) (?P<size>\S+)'
    + "(?: " + _FIELD + " " + _FIELD.replace("((", "(?P<ua>(") + ")?"
)
_RE_REQUEST = re.compile(r"^(?P<method>[A-Z]{2,20}) (?P<path>.*?)(?: HTTP/\d(?:\.\d)?)?$")


def _request(req: str) -> tuple:
    """(method, path). A request that isn't HTTP at all comes back as ("?", raw)."""
    m = _RE_REQUEST.match(req)
    return (m.group("method"), m.group("path")) if m else ("?", req)


def _decoded(path: str) -> str:
    """The path with its %-escapes undone, three times over, so an encoded probe still matches."""
    for _ in range(3):
        if "%" not in path and "+" not in path:
            break
        path = unquote_plus(path)
    return path


# What a request is trying, the worst first. A request counts once, as the worst it matches.
_PROG = (r"(?:id|whoami|uname|ls|cat|pwd|dir|bash|sh|wget|curl|nc|ncat|python3?|perl|php|powershell|ping|sleep|echo|type|"
         r"netstat|ifconfig|ipconfig|nslookup|expr|printf|eval)")
_WEB_SIGNS = (
    ("command execution", re.compile(
        rf"/dev/tcp/|\b(?:bash|sh|nc|ncat)\s+-[a-z]|[;|`\n]\s*{_PROG}\b|&\s*{_PROG}(?:[\s$|;&]|$)|\$\(|\$\{{?IFS|"
        r"[?&](?!(?:type|sort|by|order\w*|key|fields?|s|q|search|query|term|lang|name)=)[\w\[\]]{1,20}=\s*"
        r"(?:id|dir|ls|pwd|whoami|uname|sh|bash|netstat|ifconfig|ipconfig)(?:$|[&;|]|\s+[-/])|"
        r"[?&][\w\[\]]{1,20}=\s*(?:/usr)?(?:/bin/(?:\w+)|(?:cat|ls|wget|curl|nc|ncat|python3?|perl|php|bash|sh|powershell|"
        r"nslookup|type|ping|uname)\s+[-/.]|(?:wget|curl)\s+\w+[:.]|sleep\s+\d+(?:$|&)|cat\s+\w+\.\w+(?:$|&))|"
        rf"\(\)\s*\{{|\$\{{(?:jndi|lower|upper|env|sys|::)|"
        r"\b(?:system|passthru|shell_exec|popen|proc_open|phpinfo)\s*\(", re.I)),
    ("a script in a folder for uploads", re.compile(
        r"/(?:uploads?|images?|img|media|te?mp|cache|attachments?|avatars?|static|userfiles)/[^?]{0,300}"
        r"\.(?:php\d?|phtml|phar|pht|jspx?|aspx?|ashx|cgi)(?:\.\w{1,5})?(?:$|[?/;])", re.I)),
    ("reading files outside the site", re.compile(
        r"\.\.[/\\]|/etc/(?:passwd|shadow|hosts|issue)|/proc/self|(?:php|file|data|expect|phar|zip)://|win\.ini|"
        r"[?&][\w\[\]]{1,30}=[^&]{0,20}?/(?:etc|proc|root|boot|opt/\w+|usr/(?:local|share|lib|bin|pkg|home)|var|private|home/\w+|apache2?|logs)/|"
        r"[?&][\w\[\]]{1,30}=[a-z]:[\\/]|=Li4v|=L2V0Yy9|\x00", re.I)),
    ("SQL injection", re.compile(
        r"union(?:\s|/\*[^*]{0,50}\*/)+(?:all\s+)?select\s*(?:[\d(@'\"*,]|null|\w+\s*[,(])|[(;\'\"]\s*select\b.{1,200}\bfrom\s+\w|"
        r"\bselect\s[^&]{0,80}[*,(@][^&]{0,120}\sfrom\s+\w|"
        r"['\")\s](?:or|and|\|\||&&)\s*[('\"]*([\w%]*)['\")\s]*(?:=|like|>|<)\s*[('\"]*\1|"
        r"['\")]\s*(?:or|and)\s+['\"(]*\w+['\")]*\s*(?:=|like\b|>|<|/\*|--|#|$)|\bor\s+\d+\s*(?:=|/\*|--|#|<|>)|"
        r"\b(?:pg_sleep|sleep|benchmark|extractvalue|updatexml|load_file|utl_http|utl_inaddr)\s*[.(]|'\s*(?:\|\||;|--|\+)|"
        r"waitfor\s+delay|information_schema|into\s+outfile|xp_cmdshell|@@version|(?<![a-z])(?:--|#|/\*)\s*$|\border\s+by\s+\d+\s*(?:--|#)",
        re.I)),
    ("template or script injection", re.compile(
        r"\{\{.{1,60}\}\}|<%=|[$#*@%]\{[^}]{0,40}[*(.|][^}]{0,40}\}|<script|</?(?:iframe|object|embed|svg|math|body|img|meta|"
        r"link|style|base|form|input|video|audio|xss|html)\b|<[a-z][^>]{0,200}[\s/]on[a-z]{3,20}\s*=|javascript\s*:|"
        r"\bon(?:error|load|click|mouseover|focus)\s*=|data:text/html|\balert\s*[(`]", re.I)),
    ("a file sent to the server", re.compile(r"(?!)")),        # decided from the method, see _web_sign
    ("a probe for something known", re.compile(
        r"/\.(?:git|env|svn|aws|ssh|ht|ds_store)|/wp-login|/phpmyadmin|/admin\b|\.php\?|cmd=|/shell|phpunit|/actuator|"
        r"/cgi-bin/|/server-status|/xmlrpc\.php|%2e%2e", re.I)),
)
_SERIOUS = 5                 # signs before this one are attacks, not probes


def _web_sign(method: str, path: str, plain: str, status: str, ua: str):
    """Index in _WEB_SIGNS of the worst thing this request matches, or None."""
    for n, (_, pattern) in enumerate(_WEB_SIGNS):
        if pattern.search(path) or pattern.search(plain):
            return n
        if n == 0 and ("${" in ua or "() {" in ua) and pattern.search(ua):
            return n
        if n == _SERIOUS and method in ("POST", "PUT") and status[:1] == "2" and (
                method == "PUT" or re.search(r"upload|import|attach", plain.partition("?")[0], re.I)):
            return n
    return None


_SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|gobuster|dirbuster|masscan|hydra|fuzz)", re.IGNORECASE)

# Known tools by the user agent they send, for the sweep in web_log_summary.
# Each is reported with a count, its first and last time, and one log line
# verbatim. v1.2.0: on the 2026-10-27 run WhatWeb's four requests were in the
# access log, but its user agent matched nothing here and the hunt never
# searched for it, so purple, which works only from the hunt record, could
# not see that recon step at all.
KNOWN_TOOL_UAS = (
    ("nmap", re.compile(r"Nmap Scripting Engine", re.I)),
    ("whatweb", re.compile(r"WhatWeb", re.I)),
    ("ai-recon-agent", re.compile(r"ai-recon-agent", re.I)),
    ("gobuster", re.compile(r"gobuster", re.I)),
    ("ffuf", re.compile(r"Fuzz Faster U Fool|\bffuf\b", re.I)),
    ("feroxbuster", re.compile(r"feroxbuster", re.I)),
    ("dirb/dirbuster", re.compile(r"\bdirb|DirBuster", re.I)),
    ("wfuzz", re.compile(r"wfuzz", re.I)),
    ("nikto", re.compile(r"nikto", re.I)),
    ("sqlmap", re.compile(r"sqlmap", re.I)),
    ("wpscan", re.compile(r"WPScan", re.I)),
    ("hydra", re.compile(r"hydra", re.I)),
    ("nuclei", re.compile(r"nuclei", re.I)),
    ("curl", re.compile(r"^curl/", re.I)),
    ("wget", re.compile(r"^Wget/", re.I)),
    ("python", re.compile(r"python-requests|python-urllib|aiohttp", re.I)),
)
_SAMPLE_CHARS = 300
MAX_TOOL_DIRS = 8


def _folder(path: str) -> str:
    """The directory a request was made in: /backup/x.php -> /backup, /x -> /."""
    path = (path or "/").split("?", 1)[0]
    head = path.rsplit("/", 1)[0] if "/" in path else ""
    return head or "/"


def web_log_summary(workspace: str, source: str = "") -> dict:
    """
    Parse an Apache/nginx combined-format access log: top talkers, status-code
    spread, known tools by user agent (KNOWN_TOOL_UAS, v1.2.0), scanner
    user-agents, and suspicious requests (path traversal,
    SQLi, known-CMS probing) - flagging any that returned HTTP 200, since a
    200 on a probe means it may actually have worked.
    """
    path = _safe_path(workspace, source)
    stream = _LineStream(path)

    by_ip: Counter = Counter()
    by_status: Counter = Counter()
    scanners: set[str] = set()
    suspicious: dict = {}                # (sign, shape of the request) -> what is kept about it
    suspicious_total = unkept = 0
    not_found: Counter = Counter()
    doing: dict = {}                     # ip -> {sign: answered with a 2xx}
    tools_seen: dict = {}
    total = 0

    unparsed = 0
    for line in stream:
        if not line.strip():
            continue
        m = _RE_ACCESS.match(line)
        if not m:
            unparsed += 1
            continue
        total += 1
        ip = m.group("ip")
        by_ip[ip] += 1
        by_status[m.group("status")] += 1
        ua = m.group("ua") or ""
        method, path_req = _request(m.group("req"))
        for tool_name, pattern in KNOWN_TOOL_UAS:
            if pattern.search(ua):
                seen = tools_seen.setdefault(tool_name, {"n": 0, "first": None, "last": None,
                                                         "dirs": {}})
                seen["n"] += 1
                # One sample per directory the tool worked in, not one per
                # tool (v1.2.1). With one per tool, ffuf's sample on the live
                # run was an /admin/ request, so its 312 requests under
                # /backup/ never reached the hunt record and purple called
                # that step a blind spot.
                folder = _folder(path_req)
                entry = seen["dirs"].setdefault(folder, [0, line.strip()[:_SAMPLE_CHARS]])
                entry[0] += 1
                stamp = m.group("ts") if "ts" in m.groupdict() else None
                seen["first"] = seen["first"] or stamp
                seen["last"] = stamp or seen["last"]
                break
        if _SCANNER_UA.search(ua) and len(scanners) < 60:
            scanners.add(f"{ip} ({ua[:60]})")
        status = m.group("status")
        if status == "404":
            not_found[ip] += 1
        plain = _decoded(path_req)
        sign = _web_sign(method, path_req, plain, status, ua)
        if sign is None:
            continue
        suspicious_total += 1
        worked = status[:1] == "2"
        if ip in doing or len(doing) < 50_000:
            mine = doing.setdefault(ip, {})
            mine[sign] = mine.get(sign, False) or worked
        key = (sign, re.sub(r"\d+", "N", plain.lower())[:160])
        row = suspicious.get(key)
        if row is None:
            if len(suspicious) >= 20_000:
                unkept += 1
                continue
            row = suspicious[key] = {"n": 0, "ips": set(), "worked": 0, "shown": None}
        row["n"] += 1
        row["worked"] += worked
        if len(row["ips"]) < 1_000:
            row["ips"].add(ip)
        if row["shown"] is None or (worked and not row["shown"][1]):
            flag = f"  <-- HTTP {status}!" if worked else ""
            row["shown"] = (f"{ip} {method} {path_req[:160]} [{status}]{flag}  [line {total + unparsed}, "
                            f"{m.group('ts')[:20]}]", worked, line.strip()[:500])

    considered = total + unparsed
    lines = [f"Parsed {total} of {considered} non-empty lines."]

    # An unrecognised log format used to yield zero parsed lines and the
    # message "no obviously suspicious requests matched", which reads as an
    # all-clear when in fact nothing was examined at all. Say so plainly.
    if considered and total == 0:
        lines.append(
            "!! FORMAT NOT RECOGNISED: none of the lines matched the Apache/nginx "
            "combined format, so NOTHING in this file was analysed. This is not a "
            "clean result. Inspect the file with read_lines and use search with an "
            "explicit pattern instead."
        )
    elif unparsed:
        pct = (unparsed / considered) * 100 if considered else 0
        lines.append(
            f"Note: {unparsed} line(s) ({pct:.0f}%) did not match the combined "
            f"format and were NOT analysed."
        )
    if by_status:
        lines.append("Status codes: " + ", ".join(f"{k}={v}" for k, v in sorted(by_status.items())))
    # Who and what, before the counts. Until v1.14.0 the first 50 requests that
    # matched anything were printed in the order they came, so a break-in on day
    # 17 lost its place to three weeks of bots asking for /wp-login.php.
    def attacks(ip):
        return [n for n in doing[ip] if n < _SERIOUS]
    worst = sorted((ip for ip in doing if attacks(ip)),
                   key=lambda ip: (-sum(1 + 2 * doing[ip][n] for n in attacks(ip)), -not_found[ip], ip))
    if worst:
        lines.append("!! ADDRESSES TO FOLLOW FIRST (what each tried; use timeline with contains=<address>):")
        for ip in worst[:12]:
            tried = ", ".join(_WEB_SIGNS[n][0] + (" (answered 2xx)" if ok else "") for n, ok in sorted(doing[ip].items()))
            lines.append(f"  {ip}: {tried}; {by_ip[ip]} request(s), {not_found[ip]} not found")
        if len(worst) > 12:
            lines.append(f"  and {len(worst) - 12} more")
    if suspicious:
        lines.append(f"Suspicious requests ({suspicious_total}): the worst kind first, answered ones before refused")
        for n, (what, _) in enumerate(_WEB_SIGNS):
            rows = sorted((v for (sign, _), v in suspicious.items() if sign == n), key=lambda v: (not v["worked"], v["n"]))
            if not rows:
                continue
            lines.append(f" {what}:")
            most = 12 if n < _SERIOUS else 8
            def line(v):
                sources = len(v["ips"])
                many = f" from {sources}{' or more' if sources >= 1_000 else ''} addresses" if sources > 1 else ""
                return v["shown"][0] + (f"  (x{v['n']}{many})" if v["n"] > 1 else "")
            lines += [f"  {line(v)}" for v in rows[:most]]
            if len(rows) > most:
                lines.append(f"  and {len(rows) - most} more different ones. The most frequent: "
                             + line(max(rows[most:], key=lambda v: v["n"])))
        exact = [v["shown"][2] for (sign, _), v in sorted(suspicious.items(), key=lambda i: (not i[1]["worked"], i[0][0], i[1]["n"]))
                 if sign < _SERIOUS][:10]
        if exact:
            lines.append("The log lines of the worst, word for word, to quote as evidence:")
            lines += [f"  {x}" for x in exact]
        if unkept:
            lines.append(f"  {unkept} further request(s) were not kept: this log is unusually full of them")
    elif total:
        lines.append(
            "No suspicious requests matched the built-in patterns "
            f"across the {total} parsed line(s)."
        )

    if by_ip:
        lines.append("Top source IPs:")
        for ip, n in by_ip.most_common(10):
            lines.append(f"  {ip}: {n}")
    if tools_seen:
        lines.append("Known tools by user agent (count, first to last, one line verbatim):")
        for tool_name, seen in sorted(tools_seen.items(), key=lambda kv: -kv[1]["n"]):
            span = f", {seen['first']} to {seen['last']}" if seen["first"] else ""
            lines.append(f"  {tool_name}: {seen['n']} request(s){span}")
            busiest = sorted(seen["dirs"].items(), key=lambda kv: -kv[1][0])
            for folder, (count, sample) in busiest[:MAX_TOOL_DIRS]:
                lines.append(f"    {folder} ({count}): {sample}")
            if len(busiest) > MAX_TOOL_DIRS:
                lines.append(f"    ...and {len(busiest) - MAX_TOOL_DIRS} more director(ies)")
    if scanners:
        lines.append("Scanner user-agents seen:")
        for s in sorted(scanners):
            lines.append(f"  {s}")
    return {
        "command": f"web_log_summary({source or path.name})",
        "returncode": 0,
        "stdout": _fit(([stream.notice()] if stream.truncated else []) + lines),
        "stderr": stream.notice(),
        "timed_out": False,
    }


# --- timeline across sources ---------------------------------------------- #
MAX_TIMELINE_EVENTS = 200        # lines returned per call
MAX_TIMELINE_SOURCES = 20
MAX_LINES_PER_SOURCE = 200_000   # read, streamed; a log longer than this is cut
MAX_CONTAINS = 200


def timeline(workspace: str, sources=None, contains: str = "", start: str = "",
             end: str = "", limit: int = 100) -> dict:
    """
    Merge the timestamped lines of every log in the workspace (or the ones
    named) into one time-ordered view, in UTC.

    The other tools look at one log at a time, and the story of an incident
    runs across them: a port scan in auth.log, a directory brute force in the
    access log, a login after it. This puts them on one clock. `contains` is
    a plain substring (an IP, a username), never a regex, so it needs no
    screening; `start` and `end` bound the window.

    Files are streamed line by line rather than read whole, so a large log
    costs memory in proportion to what matches, not to its size.
    """
    try:
        lo, hi = logtime.parse_bound(start), logtime.parse_bound(end)
    except ValueError as e:
        return {"command": "timeline", "returncode": 1, "stdout": "",
                "stderr": f"{e}. Use ISO 8601, e.g. 2026-10-14T08:00:00Z.",
                "timed_out": False}
    root = _resolve_root(workspace)
    if sources:
        names = [str(x) for x in (sources if isinstance(sources, list) else [sources])]
        paths = [_safe_path(workspace, n) for n in names[:MAX_TIMELINE_SOURCES]]
    else:
        paths = _workspace_files(root)[:MAX_TIMELINE_SOURCES]
    needle = str(contains or "")[:MAX_CONTAINS]
    # An address is matched whole: 10.10.10.5 is not 10.10.10.50.
    whole = re.compile(rf"(?<![\w.]){re.escape(needle)}(?![\w]|\.\d)") \
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", needle) else None

    def wanted(line: str) -> bool:
        return bool(whole.search(line)) if whole else needle in line

    try:
        limit = max(1, min(int(limit), MAX_TIMELINE_EVENTS))
    except (TypeError, ValueError):
        limit = MAX_TIMELINE_EVENTS

    fallback_year = max((datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).year
                         for p in paths), default=datetime.now(timezone.utc).year)
    clock = logtime.Clock(fallback_year)
    kept, per_source, skipped = [], {}, []

    for order, path in enumerate(paths):
        rel = path.name if root.is_file() else str(path.relative_to(root))
        stats = {"timed": 0, "untimed": 0, "truncated": False}
        months, rows = [], []
        try:
            with _open_log(path) as f:
                for lineno, line in enumerate(_capped_lines(f), start=1):
                    if lineno > (MAX_SUMMARY_LINES if needle else MAX_LINES_PER_SOURCE):
                        stats["truncated"] = True
                        break
                    line = line.rstrip("\n")
                    parsed = logtime.parse_line(line[:MAX_LINE_SCAN])
                    clock.observe(parsed)
                    if parsed is None:
                        stats["untimed"] += 1
                        continue
                    stats["timed"] += 1
                    syslog = parsed[0] == "syslog"
                    months.append(parsed[1][0] if syslog else None)
                    if needle and not wanted(line):
                        continue
                    rows.append((len(months) - 1, order, rel, lineno, line, parsed))
        except LogSourceError as e:
            skipped.append(str(e))
            continue
        years = logtime.syslog_years(months, 0)    # offsets from the final year
        for idx, order_, rel_, lineno, line, parsed in rows:
            kept.append((years[idx], order_, rel_, lineno, line, parsed))
        per_source[rel] = stats

    events = []
    for year_back, order, rel, lineno, line, parsed in kept:
        when = logtime.to_utc(parsed, clock, clock.year + year_back)
        if when is None or (lo and when < lo) or (hi and when > hi):
            continue
        events.append((when, order, lineno, rel, line))
    events.sort(key=lambda e: (e[0], e[1], e[2]))
    shown = events[:limit]

    head = [f"Timeline: {len(paths)} source(s), "
            f"{sum(st['timed'] for st in per_source.values())} timed lines; "
            f"{len(events)} match"
            + (f" '{needle}'" if needle else "")
            + (" in the window" if (lo or hi) else "")
            + f", {len(shown)} shown.",
            f"Clock: {clock.note()}."]
    for rel, st in per_source.items():
        extra = f", {st['untimed']} without a timestamp" if st["untimed"] else ""
        cut = f", cut at {MAX_SUMMARY_LINES if needle else MAX_LINES_PER_SOURCE} lines" if st["truncated"] else ""
        head.append(f"  {rel}: {st['timed']} timed{extra}{cut}")
    head += [f"  !! {x}" for x in skipped]
    if len(events) > len(shown):
        head.append(f"More events than shown. The last one shown is at "
                    f"{shown[-1][0].strftime('%Y-%m-%dT%H:%M:%SZ')}; narrow with "
                    f"contains, or page on with start set to that time.")
    body = [f"{w.strftime('%Y-%m-%dT%H:%M:%SZ')}  {rel}:{n}  {line[:300]}"
            for w, _o, n, rel, line in shown]
    return {
        "command": "timeline(" + ", ".join(
            x for x in [needle and f"contains={needle!r}", start and f"start={start}",
                        end and f"end={end}"] if x) + ")",
        "returncode": 0,
        "stdout": "\n".join(head + [""] + body)[:MAX_OUTPUT],
        "stderr": "",
        "timed_out": False,
        "parsed": {
            "matched": len(events), "shown": len(shown), "clock": clock.note(),
            "sources": per_source,
            "events": [{"time": w.strftime("%Y-%m-%dT%H:%M:%SZ"), "source": rel, "line": n}
                       for w, _o, n, rel, _l in shown],
        },
    }

