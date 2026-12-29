"""
console.py
==========
Terminal output for both agents: colour, the exact command that ran, and the
findings worth noticing pulled out of the noise.

Three things this is for.

**The command is evidence.** A session prints tool names, but the full
invocation - every flag, the wordlist path, the matched status codes - is
what makes a run reproducible by hand, and reproducing it by hand is the
point of a study tool. `recon.py` already records `shlex.join(cmd)`, so what
would actually re-run the scan is available; it just was not being shown.

**Findings were buried.** An open port or a discovered path arrived inside a
wall of prose and raw output. The parsers already know the structure, so the
interesting lines can be lifted out and marked.

**Colour is off unless it will work.** Honoured, in order: NO_COLOR (any
value disables, per the informal standard), FORCE_COLOR, a dumb TERM, and
whether stdout is actually a terminal. Piping a session to a file or through
`tee` should not fill it with escape sequences - a report is often exactly
where this output ends up.
"""

import os
import sys
import threading
import time
from contextlib import contextmanager

import ad
import theme

# The server-default 403 rule lives in parsers.py since v1.0.2, so the
# surface, the session diff and the envelope apply the same one.
from parsers import is_server_default as _is_server_default

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def truecolour_enabled() -> bool:
    """
    Whether to use the ShadowSnip palette (v1.5.2). It needs 24-bit colour,
    which COLORTERM announces on Kali's terminal and most modern ones, and
    which Windows Terminal has without saying so (WT_SESSION). Anywhere else
    the old 16-colour palette is used, because a 24-bit escape on a terminal
    that cannot show it comes out as the wrong colour, not as no colour.
    AI_RECON_THEME=classic or =shadowsnip overrides the guess.
    """
    choice = os.environ.get("AI_RECON_THEME", "").strip().lower()
    if choice == "classic":
        return False
    if choice == "shadowsnip":
        return True
    return (os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit")
            or bool(os.environ.get("WT_SESSION")))


TRUECOLOUR = truecolour_enabled()

if TRUECOLOUR:
    # ShadowSnip. Names are kept from the 16-colour palette so every caller
    # keeps working; each now means a role rather than a literal colour.
    BLACK = theme.fg(theme.BG_DEEP)
    RED = BRIGHT_RED = theme.fg(theme.DANGER)
    GREEN = BRIGHT_GREEN = theme.fg(theme.GOOD)
    WHITE = BRIGHT_WHITE = theme.fg(theme.TEXT)
    GREY = theme.fg(theme.MUTED)
    ACCENT = theme.fg(theme.ACCENT)
    SOFT = theme.fg(theme.SOFT)
    ON_GREEN = theme.bg(theme.GOOD_TINT)
    ON_RED = theme.bg(theme.DANGER_TINT)
    ON_WHITE = theme.bg(theme.RAISED)
    ON_GREY = theme.bg(theme.SELECTED)
    ON_YELLOW = theme.bg(theme.WARN_TINT)
    AMBER = theme.fg(theme.WARN)
else:
    # Palette: red, white, grey, green, with black used only as text ON a
    # coloured badge. Black as a foreground colour is unusable here - the
    # terminal has a dark background - but black on a green or red block
    # reads well and gives the coverage marks real weight.
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    WHITE = "\033[37m"
    BRIGHT_WHITE = "\033[97m"
    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    GREY = "\033[90m"
    ACCENT = GREEN
    SOFT = BRIGHT_WHITE
    ON_GREEN = "\033[42m"
    ON_RED = "\033[41m"
    ON_WHITE = "\033[47m"
    # Bright black background: a coverage check inherited from an earlier
    # session is satisfied but was not earned today.
    ON_GREY = "\033[100m"
    # Amber marks EMPTY, BLOCKED, PARTIAL and UNCOVERED: "attempted, came
    # back empty or turned away", or "nothing here can look at it".
    ON_YELLOW = "\033[43m"
    AMBER = BLACK

# Kept as aliases so nothing that imported the old names breaks.
YELLOW = BRIGHT_WHITE
BLUE = SOFT
MAGENTA = WHITE
CYAN = theme.fg(theme.CYAN) if TRUECOLOUR else BRIGHT_WHITE


def colour_enabled(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


_ENABLED = colour_enabled()


def refresh():
    """Re-check colour support (used by tests, and after stream redirection)."""
    global _ENABLED
    _ENABLED = colour_enabled()
    return _ENABLED


def c(text: str, *codes: str) -> str:
    """Wrap text in colour codes, or return it untouched when colour is off."""
    if not _ENABLED or not codes:
        return text
    return "".join(codes) + text + RESET


# --------------------------------------------------------------------------- #
# line styles
# --------------------------------------------------------------------------- #
def agent(label: str, text: str) -> str:
    """A status line from the agent itself: [agent] / [hunt]."""
    return f"{c('[' + label + ']', SOFT, BOLD)} {text}"


def tool_call(name: str, args: str) -> str:
    """The tool the model chose, with its arguments."""
    return f"{c('[tool]', GREY, BOLD)} {c(name, BRIGHT_WHITE, BOLD)}{c(args, GREY)}"


def command(cmd: str) -> str:
    """
    The exact command that ran. Shown prefixed with $ so it can be copied
    straight into a shell and re-run.
    """
    # White and bold: distinct from grey notes and from green findings, and
    # the one line most likely to be copied straight into a shell.
    return f"      {c('$', ACCENT, BOLD)} {c(cmd, BRIGHT_WHITE, BOLD)}"


def finding(text: str) -> str:
    """Something worth noticing."""
    return f"      {c('[+]', BRIGHT_GREEN, BOLD)} {c(text, GREEN)}"


def warn(text: str) -> str:
    return f"      {c('[!]', BRIGHT_RED, BOLD)} {c(text, WHITE)}"


def bad(text: str) -> str:
    return f"      {c('[-]', BRIGHT_RED, BOLD)} {c(text, BRIGHT_RED)}"


def note(text: str) -> str:
    return f"      {c(text, GREY)}"


# Coverage states to badge text and colours. EMPTY/BLOCKED/PARTIAL are the
# v0.6.1 states for a step that ran but did not produce usable evidence: a
# different problem from "never ran", so a different badge.
# Each entry: label, badge text colour, badge background, check-name colour.
# Classic draws black on a solid block. ShadowSnip draws the colour on a dark
# tint of itself, like its Remove button and selected row.
if TRUECOLOUR:
    _PASS_FG, _PRIOR_FG, _MISS_FG, _AMBER_FG = GREEN, SOFT, RED, AMBER
else:
    _PASS_FG = _PRIOR_FG = _MISS_FG = _AMBER_FG = BLACK

_CHECK_BADGE = {
    "pass": (" PASS ", _PASS_FG, ON_GREEN, WHITE),
    "prior": (" PRIOR ", _PRIOR_FG, ON_GREY, WHITE),
    "miss": (" MISS ", _MISS_FG, ON_RED, BRIGHT_RED),
    "empty": (" EMPTY ", _AMBER_FG, ON_YELLOW, BRIGHT_WHITE),
    "blocked": (" BLOCKED ", _AMBER_FG, ON_YELLOW, BRIGHT_WHITE),
    "partial": (" PARTIAL ", _AMBER_FG, ON_YELLOW, BRIGHT_WHITE),
    # v1.5.0: an open port nothing in this agent can examine. Not the
    # model's fault, so not red, but not a pass either.
    "uncovered": (" UNCOVERED ", _AMBER_FG, ON_YELLOW, BRIGHT_WHITE),
}


def badge_fg(state: str) -> str:
    """The text colour of a coverage badge, for callers drawing their own."""
    return _CHECK_BADGE.get(state, _CHECK_BADGE["miss"])[1]


def check(satisfied: bool, name: str, detail: str, from_prior: bool = False,
          state: str | None = None) -> str:
    """
    Coverage marks as badges. With the ShadowSnip palette a badge is its
    colour on a dark tint of the same colour; in the classic palette it is
    black on a solid block, because black text is invisible on a dark
    terminal but reads on any colour.

    `state` carries the finer outcome (pass/prior/miss/empty/blocked/partial).
    It is optional so older two- and three-argument calls still work: without
    it the badge is derived from `satisfied` and `from_prior` as before.
    """
    if state is None:
        state = "prior" if (satisfied and from_prior) else ("pass" if satisfied else "miss")
    label, badge_fg, bg, name_colour = _CHECK_BADGE.get(state, _CHECK_BADGE["miss"])
    return (f"  {c(label, badge_fg, bg, BOLD)} "
            f"{c(name, name_colour)} {c('- ' + detail, GREY)}")


def heading(text: str) -> str:
    return c(text, BOLD)


# --------------------------------------------------------------------------- #
# highlight extraction
# --------------------------------------------------------------------------- #
MAX_HIGHLIGHTS = 12
MAX_PORT_LINES = 60

def _path_rank(status) -> int:
    """
    Order paths by how much they are worth looking at.

    200 is content. A redirect usually means a real directory. 401 means
    something is deliberately protected, which is interesting in its own
    right. A bare 403 that is not a server default comes last - it says a
    path exists but is closed.
    """
    try:
        status = int(status)
    except (TypeError, ValueError):
        return 9
    if status == 200:
        return 0
    if status in (301, 302, 307, 308):
        return 1
    if status == 401:
        return 2
    if status in (204, 405):
        return 3
    return 4


def _users(out: list, users: list) -> None:
    """Accounts with a description first: that is where a password gets written."""
    noted = [u for u in ad.notes_first(users) if u.get("description")]
    for u in noted[:5]:
        out.append(f"user: {u['name']} - {u['description'][:140]}")
    rest = [u["name"] for u in users if not u.get("description")]
    if rest:
        out.append(f"{len(rest)} other user(s): " + ", ".join(rest[:12])
                   + (" ..." if len(rest) > 12 else ""))


def highlights(tool_name: str, parsed: dict) -> list:
    """
    Pull the notable lines out of a parsed result.

    Deliberately conservative: this marks what was FOUND, never what it might
    mean. Interpretation is the model's job and the report's, and a `[+]` on a
    guess would be the console asserting something no tool established.

    Two things it does do, because a highlight list that buries the useful
    line is not doing its job: it drops responses that are a property of the
    server rather than the target, and it ranks what remains before capping,
    so truncation loses the least interesting entries rather than whatever
    happened to be last in the wordlist. Everything dropped here is still in
    the report.
    """
    if not parsed or parsed.get("parse_error"):
        return []
    out = []

    if tool_name == "run_nmap":
        if parsed.get("scope") == "all":
            out.append(f"all 65,535 TCP ports checked, {len(parsed.get('open_ports', []))} open")
        if parsed.get("scope_note"):
            out.append(f"!{parsed['scope_note']}")
        if parsed.get("smb_signing"):
            out.append(f"SMB signing: {parsed['smb_signing']}")
        if parsed.get("windows"):
            out.append(f"Windows: {parsed['windows']}")
        if (parsed.get("clock") or {}).get("offset_seconds"):
            out.append(f"!Target {parsed['clock']['result']}.")
        for host in parsed.get("hosts", []):
            for p in host.get("ports", []):
                if p.get("state") != "open":
                    continue
                bits = [x for x in (p.get("product"), p.get("version")) if x]
                if p.get("extrainfo"):
                    bits.append(f"[{p['extrainfo']}]")
                svc = (p.get("service") or "") + ("?" if p.get("guess") else "") or "?"
                if p.get("tunnel") == "ssl":
                    svc += "/ssl"
                detail = f" ({' '.join(bits)})" if bits else ""
                out.append(f"{p.get('port')}/{p.get('protocol') or 'tcp'} open - {svc}{detail}")
        if parsed.get("filtered_ports"):
            out.append("filtered (no answer): "
                       + ", ".join(str(p) for p in parsed["filtered_ports"]))
        source = {}
        for port, names in (parsed.get("cert_names") or {}).items():
            for name in names:
                source.setdefault(name, port)
        for name in parsed.get("hostnames", []):
            where = f" (TLS certificate on {source[name]})" if name in source else ""
            out.append(f"hostname: {name}{where}")

    elif tool_name in {"run_ffuf", "run_gobuster"}:
        rows = []
        suppressed = 0
        for r in parsed.get("results", []):
            name = r.get("input") if "input" in r else r.get("path")
            size = r.get("length") if "input" in r else r.get("size")
            status = r.get("status")
            if _is_server_default(name, status):
                suppressed += 1
                continue
            # Where a redirect goes is often the finding: /admin -> /admin/
            # is a directory, /admin -> /login.php is a wall. gobuster has
            # supplied it since v0.5.8 and ffuf all along; nothing showed it.
            target = f" -> {r['redirect']}" if r.get("redirect") else ""
            if isinstance(name, str) and not name.strip().strip("/"):
                # dirb's common.txt has a blank entry, which requests the site
                # root; it printed as a nameless line on the live run.
                name = "/ (site root)"
            rows.append((
                _path_rank(status),
                f"{name}  [status {status}"
                + (f", size {size}]" if size is not None else "]")
                + target,
            ))
        rows.sort(key=lambda x: x[0])
        out = [text for _, text in rows]
        if suppressed:
            out.append(f"({suppressed} server-default 403s hidden - see the report)")

    elif tool_name == "run_whatweb":
        for plugin, values in sorted((parsed.get("plugins") or {}).items()):
            if values:
                out.append(f"{plugin}: {', '.join(values)[:80]}")

    elif tool_name == "fetch_page":
        # Status first, always. A fetch of /.git/HEAD returning 200 IS the
        # finding - it is what separates "nmap mentioned a .git directory"
        # from "the repository is live and readable". On the first live run
        # this printed only the Server header, because the response was not
        # HTML so every extractor came back empty and the one fact that
        # mattered never reached the operator.
        status = parsed.get("status")
        if status is not None:
            out.append(f"HTTP {status} {parsed.get('url', '')}".rstrip())
        if parsed.get("title"):
            out.append(f"title: {parsed['title']}")
        for k, v in (parsed.get("headers") or {}).items():
            if k.lower() not in ("content-type", "set-cookie"):
                out.append(f"{k}: {v[:80]}")
        if parsed.get("wants_vhost"):
            out.append(f"!This address only redirects to {parsed['wants_vhost']}.")
        for f in parsed.get("forms", []):
            fields = ", ".join(x["name"] for x in f.get("fields", []))
            enc = f" ({f['enctype']})" if f.get("enctype") else ""
            out.append(
                f"form: {f.get('method', 'get').upper()} {f.get('action') or '(self)'}"
                f"{enc}" + (f" [{fields}]" if fields else "")
            )
        if parsed.get("endpoints"):
            out.append("paths in the code: " + ", ".join(parsed["endpoints"][:6]))
        for c_ in parsed.get("comments", [])[:5]:
            out.append(f"comment: {c_[:100]}")
        if parsed.get("generator"):
            out.append(f"generator: {parsed['generator']}")
        # Nothing structured came out, so show the start of the body itself.
        # Config files, .git internals, robots.txt and plain-text endpoints all
        # land here, and for those the content is the whole point.
        if parsed.get("preview") and not parsed.get("forms") and not parsed.get("title"):
            for line in parsed["preview"].splitlines()[:6]:
                if line.strip():
                    out.append(f"body: {line.strip()[:120]}")

    elif tool_name == "run_dns_enum":
        if parsed.get("axfr_succeeded"):
            out.append("zone transfer (AXFR) succeeded")
        elif parsed.get("axfr_refused"):
            out.append("zone transfer (AXFR) refused")
        # NOERROR is the unremarkable case; anything else explains an empty
        # answer (NXDOMAIN: no such name, REFUSED: not answering for us).
        for status in dict.fromkeys(parsed.get("statuses") or []):
            if status != "NOERROR":
                out.append(f"dns status: {status}")
        # A query that never reached the server found nothing because it never
        # asked. On the first live DC run the reverse lookup timed out and
        # nothing said so.
        for label in parsed.get("unreachable") or []:
            out.append(f"!query did not reach the server: {label}")
        for role, hosts in (parsed.get("domain_services") or {}).items():
            out.append(f"domain service {role}: {', '.join(hosts[:4])}")
        for name in parsed.get("hostnames", [])[:10]:
            out.append(f"hostname: {name}")

    elif tool_name == "run_smb_enum":
        # v0.7.0 had no branch here, so both AD tools printed a bare command
        # line and the operator could not tell a refusal from a crash.
        got = parsed.get("shares") or parsed.get("users") or parsed.get("groups")
        for sh in parsed.get("shares", [])[:10]:
            where = f" {sh.get('path')}" if sh.get("path") else ""
            out.append(f"share: {sh.get('name')} ({sh.get('type') or '?'}){where}")
        policy = parsed.get("password_policy") or {}
        if policy:
            lock = policy.get("lockout_after")
            out.append(f"password policy: minimum {policy.get('min_length', '?')} characters"
                       + (", never locks out" if lock == 0 else
                          f", locks after {lock} bad attempts" if lock else ""))
        _users(out, parsed.get("users") or [])
        if not got and (parsed.get("listing_restricted") or parsed.get("denied")):
            # Plain, because "Anonymous login successful" in the raw output
            # reads as the opposite.
            out.append("anonymous enumeration refused (null session accepted, nothing readable)")
        for label in parsed.get("unreachable") or []:
            out.append(f"!did not reach the server: {label}")

    elif tool_name == "run_ftp_enum":
        if parsed.get("banner"):
            out.append(f"banner: {parsed['banner'][:100]}")
        if parsed.get("anonymous_login"):
            out.append(f"anonymous login ACCEPTED, {parsed.get('listing_count', 0)} entries at /")
            for e in parsed.get("listing", [])[:10]:
                out.append(f"ftp: {e.get('name')}")
        elif parsed.get("login_reply"):
            out.append("anonymous login refused")
        if parsed.get("error"):
            out.append(f"!{parsed['error'][:120]}")

    elif tool_name == "run_rsync_list":
        for m in parsed.get("modules", [])[:10]:
            out.append(f"rsync module: {m.get('name')}"
                       + (f" ({m['comment']})" if m.get("comment") else ""))
        if parsed.get("answered") and not parsed.get("modules"):
            out.append("no modules listed")

    elif tool_name == "run_crawl":
        pages = parsed.get("pages") or []
        out.append(f"{len(pages)} page{'' if len(pages) == 1 else 's'} read by following links"
                   + (f" ({parsed['stopped']})" if parsed.get("stopped") else ""))
        for path, names in list((parsed.get("parameters") or {}).items())[:6]:
            out.append(f"parameters: {path} takes {', '.join(names)}")
        for f in (parsed.get("forms") or [])[:5]:
            out.append(f"form: {f['method'].upper()} {f['action'] or f['page']} ({', '.join(f['fields'])})")
        out += [f"file: {x}" for x in (parsed.get("files") or [])[:6]]
        if parsed.get("not_opened"):
            out.append("not opened, they may change something: " + ", ".join(parsed["not_opened"][:5]))
        out += [f"{p['status']} {p['path']}" + (f"  {p['title']}" if p.get("title") else "") for p in pages[:8]]
        if len(pages) > 8:
            out.append(f"({len(pages) - 8} more in the report)")

    elif tool_name == "known_vulns_lookup":
        if not parsed.get("answered"):
            out.append("!the NVD could not be asked, so nothing is known either way")
        else:
            used = parsed.get("used_in_attacks", 0)
            out.append(f"{parsed.get('count', 0)} known for {parsed.get('product')}"
                       + (f", {used} used in real attacks" if used else ""))
            for k in (parsed.get("known") or [])[:6]:
                out.append(f"{k['id']} {k['score']:.1f}" + (" USED IN ATTACKS" if k["used_in_attacks"] else "")
                           + f": {k['about'][:90]}")
            out.append(parsed.get("meaning", ""))

    elif tool_name == "searchsploit_lookup":
        for row in parsed.get("exploits", [])[:8]:
            out.append(f"exploit-db: {row.get('title')}")
        more = parsed.get("exploit_count", 0) - 8
        if more > 0:
            out.append(f"({more} more in the report)")
        if parsed.get("exploit_count") == 0:
            out.append("no matching titles")

    elif tool_name == "run_snmp_check":
        if parsed.get("answered"):
            out.append("SNMP answers the default community string 'public'")
            out += [f"{k}: {parsed[k][:120]}" for k in
                    ("description", "name", "contact", "location") if parsed.get(k)]
        else:
            out.append("!No answer from SNMP; closed, filtered or not using 'public'.")

    elif tool_name == "run_redis_check":
        said = {"open": "Redis answers WITHOUT a password",
                "password": "Redis wants a password",
                "protected": "Redis only accepts clients on its own machine"}
        if parsed.get("access") in said:
            out.append(said[parsed["access"]])

    elif tool_name == "run_door_check":
        what = f"{parsed.get('service')} on {parsed.get('port')}"
        said = {"open": f"{what} works WITHOUT a login: {parsed.get('means')}",
                "login": f"{what} wants a login", "refused": f"{what} turned this machine away",
                "info": f"{what} answered"}.get(parsed.get("access"))
        out.append(said + (f" ({parsed['version']})" if parsed.get("version") else "") if said
                   else f"!{what}: no readable answer")
        out += [f"  {n}" for n in parsed.get("notes") or []]
        if parsed.get("names"):
            out.append("images: " + ", ".join(parsed["names"][:12]))

    elif tool_name == "run_rpcinfo":
        if parsed.get("services"):
            out.append("rpc services: " + ", ".join(parsed["services"][:12]))

    elif tool_name == "run_nfs_enum":
        for e in parsed.get("exports", [])[:10]:
            who = ", ".join(e.get("clients") or []) or "?"
            out.append(f"export: {e.get('path')} -> {who}" + ("  (anyone)" if e.get("world") else ""))
        if parsed.get("header") and not parsed.get("exports"):
            out.append("no exports")
        if parsed.get("unreachable"):
            out.append("!mountd did not answer")

    elif tool_name == "run_smb_share_list" and parsed.get("elsewhere"):
        out.append(f"!share {parsed.get('share')} is a pointer to {parsed['elsewhere']}, "
                   f"which was not followed.")

    elif tool_name == "run_smb_share_list":
        for e in parsed.get("entries", [])[:10]:
            kind = "dir " if e.get("dir") else ""
            out.append(f"{parsed.get('share')}: {kind}{e.get('name')} ({e.get('size')} bytes)")
        if not parsed.get("entries"):
            why = ("access denied" if parsed.get("denied") else
                   "no usable answer" if parsed.get("unreachable") or parsed.get("parse_error")
                   or not parsed.get("answered", True) else "empty")
            out.append(f"share {parsed.get('share')}: {why}")

    elif tool_name == "run_ldap_enum":
        if parsed.get("dns_host_name"):
            out.append(f"domain controller: {parsed['dns_host_name']}")
        dn = (parsed.get("root_dse") or {}).get("defaultNamingContext") or []
        if dn:
            out.append(f"defaultNamingContext: {dn[0]}")
        elif parsed.get("naming_contexts"):
            out.append(f"naming context: {parsed['naming_contexts'][0]}")
        if parsed.get("functional_level"):
            out.append(f"domain level: {parsed['functional_level']}")
        if parsed.get("nothing_visible"):
            out.append("anonymous search accepted but shows no users or computers")
        elif parsed.get("users") or parsed.get("computers"):
            out.append(f"anonymous search returned {len(parsed.get('users') or [])} users and "
                       f"{len(parsed.get('computers') or [])} computers"
                       + (" (cut short, there are more)" if parsed.get("limited") else ""))
            _users(out, parsed.get("users") or [])
            for c_ in (parsed.get("computers") or [])[:4]:
                out.append(f"computer: {c_['name']}" + (f" ({c_['os']})" if c_.get("os") else ""))
        elif parsed.get("entries"):
            out.append(f"anonymous search returned {len(parsed['entries'])} entries")
        elif parsed.get("bind_required"):
            out.append("anonymous search refused (bind required)")
        elif not parsed.get("searched"):
            out.append("rootDSE only - no directory search sent")

    # A scan that found nothing prints nothing, so the operator sees a bare
    # tool call and cannot tell it apart from a crash. The model already gets
    # this note in its payload; showing it here keeps the two in step.
    #
    # A partial scan or a parse warning is different: it qualifies the results
    # that DID print, so it goes first, whatever else is shown, where the cap
    # below cannot cut it off. Before v0.5.11 it only printed when nothing else
    # did, so a cut-short scan with results looked complete.
    note_text = (parsed or {}).get("result")
    qualifies = bool((parsed or {}).get("partial") or (parsed or {}).get("parse_warning"))
    if note_text and (qualifies or not out):
        first = note_text.split(". ")[0]
        if qualifies:
            out.insert(0, f"!{first}.")
        else:
            out.append(f"!{first}.")

    # The port list is the point of a port scan. At 12 lines a domain
    # controller had 16 of its 26 ports cut off the screen.
    cap = MAX_PORT_LINES if tool_name == "run_nmap" else MAX_HIGHLIGHTS
    if len(out) > cap:
        extra = len(out) - cap
        out = out[:cap] + [f"...and {extra} more (full detail in the report)"]
    return out


# What each tool is doing, for the line shown while it runs.
TOOL_LABELS = {
    "run_nmap": "Scanning ports", "run_whatweb": "Fingerprinting the website",
    "run_gobuster": "Looking for hidden web folders", "run_ffuf": "Looking for hidden files or sites",
    "generate_wordlist": "Building a wordlist", "run_dns_enum": "Asking DNS",
    "run_smb_enum": "Asking about Windows shares and users", "run_smb_share_list": "Listing a share",
    "run_ldap_enum": "Asking the directory", "run_ftp_enum": "Trying anonymous FTP",
    "run_rpcinfo": "Asking about RPC services", "run_rsync_list": "Listing rsync folders",
    "run_redis_check": "Checking Redis", "run_door_check": "Asking who it lets in", "run_snmp_check": "Asking SNMP",
    "run_nfs_enum": "Listing NFS shares", "fetch_page": "Opening a page",
    "searchsploit_lookup": "Looking up known exploits",
    "run_crawl": "Following the site's links", "known_vulns_lookup": "Asking the vulnerability database",
}
WORKING_DELAY = 2.0


@contextmanager
def working(what: str, hint: str = "Ctrl+C stops and saves"):
    """
    "Scanning ports, 1m 20s" on one line while something slow runs, so a long
    scan doesn't look frozen. Only on a real terminal, and wiped afterwards, so
    a saved log or a pipe never sees it.
    """
    try:
        live = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
    except (AttributeError, ValueError):
        live = False
    if not live:
        yield
        return
    done, start, shown = threading.Event(), time.monotonic(), []

    def tick():
        wait = WORKING_DELAY
        while not done.wait(wait):
            wait = 1.0
            s = int(time.monotonic() - start)
            took = f"{s // 60}m {s % 60:02}s" if s >= 60 else f"{s}s"
            sys.stdout.write("\r\033[K" + note(f"{what}, {took}" + (f"  ({hint})" if hint else "")))
            sys.stdout.flush()
            shown.append(1)

    t = threading.Thread(target=tick, daemon=True)
    t.start()
    try:
        yield
    finally:
        done.set()
        t.join()
        if shown:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()
