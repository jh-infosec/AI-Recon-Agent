"""
safety.py
=========
Every NETWORK-TOUCHING tool wrapper in this project routes through
`assert_authorized()` before it's allowed to reach a host. That is the single
choke point keeping the agent from running against a target you haven't
explicitly attested to being authorized for.

Two lookups do not call the gate, because neither contacts a target.
`searchsploit_lookup` queries a local ExploitDB mirror and never leaves the
machine. `known_vulns_lookup` (vulns.py) asks one fixed address, the NVD,
about a product and version, and sends nothing about the target. They are
named here rather than left for a reader to discover.

Design goals:
  - Fail closed: if the target isn't in config/targets.yaml, nothing runs.
  - No shell interpolation: targets are validated against a strict format
    before being handed to subprocess as a list argument (never a string
    passed through a shell), so a weird value in the YAML can't turn into
    command injection.
  - Explicit > implicit: you type every address yourself, on purpose, each
    session, in the menu (targets.py) or in the file. There is no
    "auto-detect and add" convenience path, and the agent can't add one, because that convenience is exactly what would make it easy to
    point this at something you're not authorized to touch.

The gate answers "may this tool talk to this host". It does NOT answer "is
every other argument safe", and treating it as though it did is how the
v0.3.0 wordlist defect happened. Every model-controlled argument that reaches
a subprocess needs its own constraint, so this module also owns:

  - `validate_host_format`  - hostnames and IPs
  - `resolve_wordlist`      - paths, locked to allowed roots
  - `validate_extensions`   - ffuf extension lists
  - `validate_ports`        - nmap port specifications
"""

import ipaddress
import re
import socket
import sys
import urllib.parse
from pathlib import Path

import yaml

import paths

CONFIG_PATH = paths.TARGETS_FILE
ALLOWED_PLATFORMS = {"htb", "thm", "homelab"}

# Roots a wordlist may live under. A wordlist is read line by line and each
# line is transmitted to the target, so an unconstrained path turns any
# readable file into an exfiltration channel. Existence is not a constraint;
# location is.
ALLOWED_WORDLIST_ROOTS = paths.WORDLIST_ROOTS

# One extension may have two parts (.tar.gz): v1.0.1 refused the whole list
# over that one entry on a live run, and the model had to drop it and retry.
_EXT = r"\.?[A-Za-z0-9]{1,10}(?:\.[A-Za-z0-9]{1,10})?"
_EXTENSIONS_RE = re.compile(rf"^{_EXT}(,\s*{_EXT})*$")
_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")

# Loose hostname pattern (RFC 1123-ish) - used only for lab hostnames like
# "example.htb"; IPs are validated separately via ipaddress.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class NotAuthorizedError(RuntimeError):
    pass


def example_entry(host: str) -> str:
    """An allowlist entry to type in. Shown, never written: see the top of this file."""
    return (f"authorized_targets:\n  - host: {host}\n    platform: thm\n"
            f"    note: \"which box, started by me today\"")


def load_allowlist() -> dict:
    """The allowlist for showing to the user. Tools use assert_authorized."""
    return _load_allowlist()


def _load_allowlist():
    if not CONFIG_PATH.exists():
        raise NotAuthorizedError(
            f"There is no list of boxes you may scan yet ({CONFIG_PATH}). Run ./start and press "
            f"a, or `python agent.py --init` and edit the file.")

    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except (yaml.YAMLError, UnicodeDecodeError, OSError) as e:
        # A traceback until v1.10.0. Nothing is authorized either way.
        mark = getattr(e, "problem_mark", None)
        where = f"line {mark.line + 1}" if mark else "the file"
        why = ("There is a Tab in it. Use spaces." if "\\t" in str(e) else
               "The spaces at the start of each line have to line up."
               if mark else str(e).splitlines()[0])
        raise NotAuthorizedError(
            f"{CONFIG_PATH} can't be read, so nothing is allowed: {where}. {why} It should look "
            f"like this:\n\n{example_entry('10.10.11.123')}") from None
    if not isinstance(data, dict):
        raise NotAuthorizedError(
            f"{CONFIG_PATH} is not a mapping. It should hold an `authorized_targets:` list.")

    entries = data.get("authorized_targets") or []
    if not entries and data.get("targets"):
        # The key is authorized_targets. A file using `targets:` has no
        # authorized hosts at all, and the gate refuses everything; this only
        # makes the refusal say why. Nothing under `targets:` is ever read.
        raise NotAuthorizedError(
            f"{CONFIG_PATH} lists hosts under `targets:`, but the allowlist key is "
            f"`authorized_targets:`. Rename the key; until then nothing is authorized.")
    if not isinstance(entries, list):
        raise NotAuthorizedError(f"`authorized_targets` in {CONFIG_PATH} must be a list.")
    allowlist = {}
    for entry in entries:
        if not isinstance(entry, dict):
            print(f"[safety] WARNING: skipping {str(entry)[:80]!r} - write it as `- host: ...` with a "
                  f"`platform:` line under it", file=sys.stderr)
            continue
        host = str(entry.get("host", "")).strip()
        platform = str(entry.get("platform", "")).strip().lower()

        if not host:
            continue
        if platform not in ALLOWED_PLATFORMS:
            print(
                f"[safety] WARNING: skipping '{host}' - platform must be one "
                f"of {sorted(ALLOWED_PLATFORMS)}, got '{platform}'",
                file=sys.stderr,
            )
            continue

        allowlist[host] = {"platform": platform, "note": entry.get("note", "")}

    return allowlist


def url_host(host: str) -> str:
    """
    The host as it must appear inside a URL. An IPv6 address passes
    validate_host_format and the allowlist, but `http://fe80::1:80` is not a
    URL: RFC 3986 needs brackets, `http://[fe80::1]:80`. Every URL built from
    a target goes through here (v1.5.1).
    """
    host = (host or "").strip()
    try:
        if ipaddress.ip_address(host).version == 6:
            return f"[{host}]"
    except ValueError:
        pass
    return host


def validate_host_format(host: str) -> str:
    """Raise if `host` isn't a plausible IPv4/IPv6 address or hostname."""
    host = host.strip()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    if _HOSTNAME_RE.match(host):
        return host

    raise NotAuthorizedError(f"'{host}' doesn't look like a valid host/IP - refusing to use it")


def validate_vhost(name: str) -> str:
    """
    A hostname to send in the Host header, or "" for none.

    This names a site ON the authorized address and never a place to connect
    to: every tool that takes it still opens its connection to the allowlisted
    host. An address is refused, because the only reason to pass one would be
    a misunderstanding about that.
    """
    name = str(name or "").strip().rstrip(".").lower()
    if not name:
        return ""
    validate_host_format(name)
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise NotAuthorizedError(f"vhost '{name}' is an address; pass a hostname such as dev.box.htb")


def resolve_wordlist(path: str) -> Path:
    """
    Resolve a wordlist path and confirm it sits under an allowed root.

    A wordlist is read line by line and each line is sent to the target, so
    an arbitrary readable file passed here is an exfiltration primitive:
    point it at /etc/passwd and every line leaves the machine as a request.
    Checking that the file exists - which is all v0.3.0 did - is not a
    constraint, because the interesting files all exist.

    Symlinks are resolved before the check, so a link planted inside an
    allowed root cannot be used to escape it.
    """
    raw = (path or "").strip()
    if not raw:
        raise NotAuthorizedError("No wordlist path supplied.")

    candidate = Path(paths.relocate_wordlist(raw)).expanduser()
    try:
        candidate = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as e:
        raise NotAuthorizedError(
            f"Wordlist '{raw}' could not be resolved: {e}. `python agent.py --check` "
            f"says how to get the usual ones.") from e

    if not candidate.is_file():
        raise NotAuthorizedError(f"Wordlist '{raw}' is not a regular file.")

    for root in ALLOWED_WORDLIST_ROOTS:
        try:
            resolved_root = root.resolve()
        except (OSError, RuntimeError):
            continue
        if candidate == resolved_root or resolved_root in candidate.parents:
            return candidate

    allowed = ", ".join(str(r) for r in ALLOWED_WORDLIST_ROOTS)
    raise NotAuthorizedError(
        f"Wordlist '{raw}' resolves to {candidate}, which is outside the allowed "
        f"wordlist roots ({allowed}). A wordlist is transmitted to the target line "
        f"by line, so it must come from a wordlist directory - not from anywhere "
        f"readable on the machine."
    )


def validate_web_port(port) -> int:
    """
    Validate a single port that will be interpolated into a URL, returning it
    as an int.

    This exists because of a real allowlist bypass. The web wrappers build
    `f"{scheme}://{target}:{port}"`, and a string port of "80@evil.example"
    produces "http://10.10.11.42:80@evil.example". Under URL syntax
    everything before the '@' is userinfo, so the host a client actually
    contacts is evil.example - the authorized target is never touched and the
    gate is bypassed entirely while appearing to have been honoured.

    The tool schema declares `port` as an integer, but a schema is a request
    to the model, not an enforcement: whatever arrives has to be checked here.
    Returning an int rather than the original value is deliberate, so the
    caller cannot interpolate an attacker-shaped string by accident.
    """
    if isinstance(port, bool):  # bool is an int subclass; reject it explicitly
        raise NotAuthorizedError(f"'{port}' is not a valid port.")
    if isinstance(port, int):
        value = port
    else:
        text = str(port).strip()
        if not text.isdigit():  # rejects '', '-1', '80@x', '80 -x', '80;id'
            raise NotAuthorizedError(
                f"'{port}' is not a valid port. A port must be a plain number "
                f"between 1 and 65535; anything else can change the host in the "
                f"URL and bypass the target allowlist."
            )
        value = int(text)
    if not 0 < value <= 65535:
        raise NotAuthorizedError(f"Port {value} is out of range (1-65535).")
    return value


# A base DN is RFC 4514 distinguished-name syntax: comma-separated
# attribute=value pairs. Deliberately narrow, because this string becomes an
# argv element for ldapsearch.
_BASE_DN_RE = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9-]{0,20}=[A-Za-z0-9 ._-]{1,64})"
    r"(?:,\s?[A-Za-z][A-Za-z0-9-]{0,20}=[A-Za-z0-9 ._-]{1,64}){0,15}$"
)


def validate_ldap_base_dn(base_dn: str) -> str:
    """
    Validate an LDAP base DN before it becomes a subprocess argument.

    The model supplies this, usually copied from the rootDSE's
    defaultNamingContext, so it is target-influenced text. The same rule as
    `validate_search_term` applies first - a leading hyphen would be read as a
    flag - and then the shape is checked, because an LDAP filter or a
    wildcarded DN is not a base DN and should not reach the command line.
    """
    text = (base_dn or "").strip()
    if not text:
        raise NotAuthorizedError("A non-empty base DN is required.")
    if text.startswith("-"):
        raise NotAuthorizedError(
            f"Base DN '{base_dn}' starts with a hyphen and would be read as a "
            f"command-line flag. Pass the defaultNamingContext from the "
            f"rootDSE, e.g. 'DC=example,DC=local'."
        )
    if len(text) > 400:
        raise NotAuthorizedError("Base DN is implausibly long; refusing to use it.")
    if not _BASE_DN_RE.match(text):
        raise NotAuthorizedError(
            f"'{base_dn}' is not a plausible LDAP base DN. Expected "
            f"comma-separated attribute=value pairs such as "
            f"'DC=example,DC=local'."
        )
    return text


def validate_search_term(term: str) -> str:
    """
    Validate a free-form search term destined for a subprocess argument.

    Rejects anything starting with '-' so a model-supplied string cannot turn
    into a flag. `searchsploit --update` is the motivating case: it fetches
    over the network and writes to disk, which would falsify the claim that
    `searchsploit_lookup` never leaves the machine - the sole justification
    for it being exempt from the gate.
    """
    text = (term or "").strip()
    if not text:
        raise NotAuthorizedError("A non-empty search term is required.")
    if text.startswith("-"):
        raise NotAuthorizedError(
            f"Search term '{term}' starts with a hyphen and would be read as a "
            f"command-line flag rather than a search term. Pass a service and "
            f"version, e.g. 'vsftpd 2.3.4'."
        )
    return text


def validate_url_path(path: str) -> str:
    """
    Validate a model-supplied URL path, returning it normalised with a leading
    slash. Empty means the web root.

    The constraint that matters is that a path must stay a PATH. If a value
    like `//evil.example/x` or `http://evil.example/` reached URL
    construction, the request would leave the authorized host entirely - the
    same shape of bug as the v0.3.2 port injection, where an unvalidated
    argument turned `http://<target>:<port>` into a URL pointing somewhere
    else. The allowlist answers "may this tool talk to this host"; it cannot
    answer that if another argument gets to change which host that is.

    Traversal (`..`) is refused too. It has no legitimate use here - the model
    can ask for `/a/b` directly - and a path that resolves upward is a sign
    the model is confused about where it is rather than a technique worth
    supporting.
    """
    raw = (path or "").strip()
    if not raw:
        return "/"

    if "://" in raw or raw.startswith("//"):
        raise NotAuthorizedError(
            f"Path '{path}' looks like a URL or a network-relative reference. "
            f"Pass a path only, e.g. '/panel' - the host comes from the allowlist."
        )
    if any(ch in raw for ch in ("\n", "\r", "\t", " ", "\\")):
        raise NotAuthorizedError(f"Path '{path}' contains whitespace or a backslash.")
    if ".." in raw:
        raise NotAuthorizedError(
            f"Path '{path}' contains '..'. Ask for the target path directly."
        )
    if not raw.startswith("/"):
        raw = "/" + raw
    if len(raw) > 512:
        raise NotAuthorizedError("Path is unreasonably long (>512 chars).")
    return raw


# Words in an address that say opening it does something. Badly written sites
# delete and log out on a plain GET, and this project changes nothing on a target.
# These count anywhere in the address (deleteUser, doDelete, wipeall) ...
_UNDOES = re.compile(r"delet|destroy|(?<![a-z])wip(?:e|ing)|remov|truncat|purg|uninstall|unsubscrib|log[_-]?out|log[_-]?off|sign[_-]?out|"
                     r"sign[_-]?off|shut[_-]?down|reboot|terminat|unlink|deactivat|factory|drop[_-]?(?:table|db|database|all)")
# ... these at the start of a word (resetDb, but not preset) ...
_STARTS = ("eras", "reset", "revok", "restor", "rollback", "cleanup")
# ... and these only as the whole word (/run, but not /runners).
_WHOLE = frozenset(("del rm drop stop restart disable enable install cancel approve reject activate exec execute run cmd "
                    "clear flush kill ban unban upgrade migrate vote").split())
# After ?action= and the like, any verb is an order.
_ORDER = frozenset("action act do op operation cmd command task func function method event".split())
_VERBS = frozenset("add create update save send set move rename upload import publish edit insert submit transfer buy pay "
                   "register".split())


def _words(text: str) -> list:
    """deleteUser.php?id=1 as delete, user, php, id."""
    return re.findall(r"[a-z]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text).lower())


def undoes_something(path: str) -> bool:
    """True for an address that says it deletes, logs out or shuts down. No tool opens one of these."""
    text = path
    for _ in range(3):                       # %64elete, and %2564elete behind a proxy
        text = urllib.parse.unquote(text)
    if re.search(r"\.(?:js|css|map)$", text.partition("?")[0], re.I):
        return False                         # a script file only describes it
    return bool(_UNDOES.search(text.lower()))


def changes_something(path: str) -> bool:
    """The wider list, for the crawler: it opens links nobody chose, so when in doubt it lists them instead."""
    if undoes_something(path):
        return True
    text = urllib.parse.unquote(path)
    where, _, query = text.partition("?")
    if re.search(r"\.(?:js|css|map)$", where, re.I):
        return False
    if any(w in _WHOLE or w.startswith(_STARTS) for w in _words(text)):
        return True
    return any(k.lower() in _ORDER and set(_words(v)) & _VERBS
               for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True))


def validate_extensions(extensions: str) -> str:
    """Validate an ffuf extension list like '.php,.txt,.bak'. Empty is allowed."""
    ext = (extensions or "").strip()
    if not ext:
        return ""
    if not _EXTENSIONS_RE.match(ext):
        raise NotAuthorizedError(
            f"'{extensions}' is not a valid extension list. Expected something "
            f"like '.php,.txt,.bak'."
        )
    return ext


def validate_ports(ports: str) -> str:
    """
    Validate an nmap port specification: the literals 'all' and 'top1000', or
    a comma-separated list of ports and ranges like '22,80,443' or '1-1024'.
    """
    spec = (ports or "").strip()
    if spec in ("all", "top1000"):
        return spec
    if not _PORTS_RE.match(spec):
        raise NotAuthorizedError(
            f"'{ports}' is not a valid port specification. Expected 'all', "
            f"'top1000' or a list like '22,80,443' or '1-1024'."
        )
    for part in spec.split(","):
        for n in part.split("-"):
            if not 0 < int(n) <= 65535:
                raise NotAuthorizedError(f"Port '{n}' is out of range (1-65535).")
    return spec


def assert_authorized(host: str) -> dict:
    """
    Confirm `host` is present in config/targets.yaml. Returns the entry's
    metadata (platform, note) on success. Raises NotAuthorizedError otherwise.

    This is called at the top of every tool wrapper in tools/recon.py -
    there is no code path in this project that reaches subprocess without
    going through here first.
    """
    host = validate_host_format(host)
    allowlist = _load_allowlist()

    if host not in allowlist:
        raise NotAuthorizedError(
            f"'{host}' is not in config/targets.yaml, the list of boxes you may scan. If it is "
            f"yours to scan, run ./start and press a, or open {CONFIG_PATH} and add it:\n\n"
            f"{example_entry(host)}\n\nplatform is thm, htb or homelab. You type this yourself on "
            f"purpose, so nothing is ever scanned by accident."
        )

    return allowlist[host]


if __name__ == "__main__":
    # Quick manual check: python safety.py 10.10.11.123
    if len(sys.argv) != 2:
        print("usage: python safety.py <host>")
        sys.exit(1)
    try:
        meta = assert_authorized(sys.argv[1])
        print(f"[safety] OK: {sys.argv[1]} is authorized ({meta['platform']}) - {meta['note']}")
    except NotAuthorizedError as e:
        print(f"[safety] BLOCKED: {e}")
        sys.exit(1)


def is_this_machine(host: str) -> bool:
    """
    True when `host` is an address of the machine running the agent.

    Checked by binding a UDP socket to it, which succeeds only for a local
    address and sends nothing. Scanning yourself is not unauthorized, so this
    never blocks; it exists because the first homelab run allowlisted and
    scanned the Kali box's own IP instead of the target VM's, and spent ten
    minutes concluding a working network was broken.
    """
    try:
        ip = ipaddress.ip_address(host.strip())
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.bind((str(ip), 0))
        return True
    except OSError:
        return False

