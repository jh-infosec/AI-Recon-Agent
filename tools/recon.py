"""
tools/recon.py
===============
Thin, safety-gated wrappers around standard recon/enumeration binaries.

Every function here:
  1. Calls safety.assert_authorized(target) FIRST - raises and refuses to
     run if the target isn't in config/targets.yaml.
  2. Confirms the binary is actually installed (shutil.which) and gives a
     helpful error naming the apt/brew package if it isn't.
  3. Invokes subprocess with an argument LIST, never shell=True and never
     an interpolated string - so nothing in the target/port/wordlist can
     break out into shell metacharacters.
  4. Applies a timeout so a hung scan can't stall the whole agent loop.

Deliberately NOT included: anything that fires an exploit, generates a
payload, or writes to the target. This project is recon + AI-assisted
analysis only - see README.md for why that line is where it is.

New in v0.2.0: run_ffuf (dir + virtual-host fuzzing) and run_dns_enum
(zone-transfer attempt + record lookups). Both are still pure enumeration
and both still pass through the same assert_authorized() gate.
"""

import ftplib
import http.client
import ipaddress
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import ad
import doctor
import parsers  # noqa: E402
from paths import COMMON_WORDLIST, SUBDOMAIN_WORDLIST
from safety import (
    NotAuthorizedError,
    assert_authorized,
    resolve_wordlist,
    undoes_something,
    url_host,
    validate_extensions,
    validate_host_format,
    validate_ldap_base_dn,
    validate_ports,
    validate_search_term,
    validate_url_path,
    validate_vhost,
    validate_web_port,
)

MAX_OUTPUT_CHARS = 20000
# ffuf stops itself at this point and flushes its output file; the wrapper
# timeout sits above it so the clean exit wins.
FFUF_MAXTIME = 240

# Threads. Measured on a HEALTHY lab box over a VPN: 46 requests/sec with zero
# errors, finishing a 4614-word list in roughly 100 seconds.
#
# An earlier measurement suggested the opposite - 5-9 req/sec and errors
# climbing from 0 to 122 - and this default was cut to 10 on the strength of
# it. That box was expiring. A THM/HTB machine degrades before it dies, and
# the symptoms (slow responses, rising connection errors, eventually nothing
# at all) look exactly like a target defending itself against concurrency.
# They are not the same thing, and the difference is worth knowing: the fix
# for a dying box is to redeploy it, not to scan it more gently.
FUZZ_THREADS = "40"
GOBUSTER_THREADS = "20"
DEFAULT_TIMEOUT = 300  # seconds
DEFAULT_WORDLIST = COMMON_WORDLIST
# Common on Kali/Parrot via the seclists package - used for vhost/subdomain fuzzing.
DEFAULT_VHOST_WORDLIST = SUBDOMAIN_WORDLIST


class ToolNotInstalledError(RuntimeError):
    pass


def _require_binary(name: str, apt_pkg: str) -> str:
    path = shutil.which(name)
    if not path:
        raise ToolNotInstalledError(
            f"'{name}' isn't installed or not on PATH. To get it: "
            f"{doctor.install_hint(name, apt_pkg)}. `python agent.py --check` lists "
            f"everything that is missing."
        )
    return path


def _tool_env() -> dict:
    """
    The environment the scanners run in: no proxy settings, because a proxy is
    a third machine that is not on the allowlist, and no API key, because none
    of them needs it.
    """
    return {k: v for k, v in os.environ.items()
            if not k.lower().endswith("_proxy") and k != "ANTHROPIC_API_KEY"} | {
                "LDAPTLS_REQCERT": "never"}      # lab certificates, see fetch_page


def _run(cmd: list, timeout: int = DEFAULT_TIMEOUT, max_stdout: int = 20000) -> dict:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=_tool_env(),
            # A share or file name in another encoding must not cost the result.
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        # gobuster and ffuf erase their progress line even when piped.
        out, err = (t.replace("\x1b[2K", "") for t in (proc.stdout, proc.stderr))
        return {
            "command": shlex.join(cmd),
            "returncode": proc.returncode,
            "stdout": out[-max_stdout:],  # cap to keep reports/context sane
            "stderr": err[-4000:],
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as e:
        # What it printed before the limit still counts (bytes, even in text mode).
        out = e.stdout or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        return {
            "command": shlex.join(cmd),
            "returncode": None,
            "stdout": out.replace("\x1b[2K", "")[-max_stdout:],
            "stderr": f"Timed out after {timeout}s",
            "timed_out": True,
        }


# A socket timeout covers one read. A server that sends a byte every few
# seconds never trips it, so before v1.6.4 a hostile page or FTP banner could
# hold a session open for good. These bound the whole conversation.
PAGE_DEADLINE = 45
FTP_DEADLINE = 60


def _with_deadline(fn, seconds: float) -> None:
    """
    Run fn() and wait at most `seconds` for it, then raise TimeoutError. A
    Python thread cannot be killed, so an overdue one is left behind as a
    daemon: it holds a socket, and cannot keep the program from exiting.
    """
    failed = []

    def run():
        try:
            fn()
        except BaseException as e:  # noqa: BLE001
            failed.append(e)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        raise TimeoutError(f"timed out: the server was still sending after {seconds:g}s")
    if failed:
        raise failed[0]


def _refused_wordlist_result(command: str, error: Exception) -> dict:
    """
    A wordlist that is missing OR outside the allowed roots produces a result
    rather than an exception, so the model sees why it was refused and can
    pick a real wordlist instead of retrying the same bad path.
    """
    return {
        "command": command,
        "returncode": None,
        "stdout": "",
        "stderr": (
            f"{error} If the wordlist is simply not installed, try "
            f"`sudo apt install seclists`."
        ),
        "timed_out": False,
    }



def _read_json_file(path: Path) -> str:
    """Read a tool's JSON output file, tolerating absence."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# nmap's XML has to be parsed whole. _run keeps the LAST 20,000 characters,
# which cuts the opening tag off a long document, and Kenobi's seven services
# already came to 16,717. The full text is parsed; only what goes into the
# report is trimmed.
# A sweep where all 65,535 ports answer is about 7 million characters. At the old
# limit of 5 million it was cut, could not be read, and counted as failed.
NMAP_PARSE_CHARS = 30_000_000
SWEEP_TIMEOUT = 300
SWEEP_MIN_RATE = 1000
# Some firewalls and honeypots answer on every port. Version-scanning
# thousands of those would run out the clock and find nothing.
MAX_SWEEP_PORTS = 200


def _nmap(args: list, target: str, timeout: int) -> dict:
    binary = _require_binary("nmap", "nmap")
    r = _run([binary, *args, "-oX", "-", target], timeout=timeout,
             max_stdout=NMAP_PARSE_CHARS)
    r["parsed"] = parsers.parse_nmap_xml(r.get("stdout", ""))
    r["stdout"] = (r.get("stdout") or "")[-MAX_OUTPUT_CHARS:]
    return r


def run_nmap(target: str, ports: str = "all") -> dict:
    """
    Service/version scan.

    "all" (default since v1.6.0) checks every TCP port with a fast sweep and
    then runs -sV -sC on the open ones. "top1000" and a list like "22,80,443"
    go straight to the detailed scan.

    The default changed because of THM VulnNet Internal: Redis was open on
    6379, which is not among nmap's top 1000 ports, so the agent never saw it
    and reported the box as covered. The sweep that found it took 70 seconds.

    parsed["scope"] records what was really checked ("all", "top1000" or
    "list") and is what the coverage gate goes by. A sweep that fails falls
    back to the top 1000 and says so.
    """
    assert_authorized(target)
    ports = validate_ports(ports)
    if ports in ("1-65535", "0-65535"):
        ports = "all"
    detail = ["-sV", "-sC", "-Pn", "-n"]
    if ports == "all":
        result = _nmap_all(target, detail)
        parsers.fold_decoys(result["parsed"])
        return result
    which = ["--top-ports", "1000"] if ports == "top1000" else ["-p", ports]
    result = _nmap(detail + which, target, 600)
    if result["parsed"].get("hosts"):
        result["parsed"]["scope"] = "top1000" if ports == "top1000" else "list"
    return result


def _nmap_all(target: str, detail: list) -> dict:
    sweep = _nmap(["-Pn", "-n", "-p-", "--min-rate", str(SWEEP_MIN_RATE)],
                  target, SWEEP_TIMEOUT)
    found = sweep["parsed"].get("open_ports", [])
    usable = (not sweep["timed_out"] and sweep["returncode"] == 0
              # nmap exits 0 after scanning nothing at all ("failed to determine
              # route", 0 hosts scanned), which must not read as 65,535 closed
              # ports. With -Pn a host that was scanned is always listed.
              and bool(sweep["parsed"].get("hosts"))
              and not sweep["parsed"].get("parse_error")
              and not sweep["parsed"].get("parse_warning"))
    filtered = sorted({p["port"] for h in sweep["parsed"].get("hosts", [])
                       for p in h.get("ports", []) if p.get("state") == "filtered"})[:20]

    def why(r: dict) -> str:
        return " ".join((r.get("stderr") or "no usable output").split())[:120]

    def combined(second: dict, scope: str, note: str = "") -> dict:
        second["command"] = f"{sweep['command']} ; {second['command']}"
        second["parsed"]["scope"] = scope
        if note:
            second["parsed"]["scope_note"] = note
        if filtered:
            second["parsed"]["filtered_ports"] = filtered
        return second

    if not usable or len(found) > MAX_SWEEP_PORTS:
        note = (f"{len(found)} ports answered as open, which usually means a firewall "
                f"answering for all of them" if usable else
                f"the all-ports sweep did not finish ({why(sweep)})")
        if usable:
            # Version-scanning 1000 pretend services with scripts ran past ten
            # minutes in the sandbox and came back with nothing.
            second = _nmap(["-sV", "-Pn", "-n", "--top-ports", "100"], target, 300)
            if second["timed_out"] or not second["parsed"].get("hosts"):
                second["parsed"] = {**sweep["parsed"], "hosts": [
                    {**h, "ports": [p for p in h.get("ports", [])
                                    if p["port"] in parsers.USUAL_PORTS]}
                    for h in sweep["parsed"]["hosts"]]}
                second["parsed"]["open_ports"] = sorted(set(found) & parsers.USUAL_PORTS)
                return combined(second, "list", f"{note}, and the version scan failed "
                                f"({why(second)}), so only well-known ports are listed, "
                                f"with names guessed from the port number")
            return combined(second, "list", f"{note}, so only the 100 most common "
                                            f"ports were checked")
        second = _nmap(detail + ["--top-ports", "1000"], target, 600)
        if not second["parsed"].get("hosts"):
            return combined(second, "top1000",
                            f"nmap could not scan the target at all ({why(second)})")
        return combined(second, "top1000",
                        f"{note}, so only the 1000 most common ports were checked")
    if not found:
        sweep["parsed"]["scope"] = "all"
        return sweep

    # The filtered ports go along for a second look: on a lossy VPN a dropped
    # reply looks the same as a firewall.
    second = _nmap(detail + ["-p", _port_list({*found, *filtered})], target, 600)
    if second["timed_out"] or second["parsed"].get("parse_error"):
        # The sweep still knows which ports are open. Losing that because the
        # slower scan failed would report a box with no services.
        reason = why(second)
        second["parsed"] = sweep["parsed"]
        return combined(second, "all",
                        f"the version scan failed ({reason}); service names are nmap's "
                        f"guess from the port number, not something the service said")
    filtered = sorted(set(filtered) & _ports_in(second["parsed"], "filtered"))

    # The sweep got an answer from every port in `found`. On THM Attacktive
    # Directory the version scan then lost 10 of 27, DNS, SMB and the web
    # server among them, and up to v1.6.2 they were dropped without a word.
    missing = set(found) - set(second["parsed"].get("open_ports", []))
    if missing:
        third = _nmap(detail + ["-p", _port_list(missing)], target, 600)
        second["command"] += f" ; {third['command']}"
        _merge_ports(second["parsed"], third["parsed"])
        missing -= set(third["parsed"].get("open_ports", []))
    if missing:
        _merge_ports(second["parsed"], sweep["parsed"], only=missing)
        return combined(second, "all",
                        f"{len(missing)} open port(s) answered the sweep but not the version "
                        f"scan ({_port_list(missing)}); their service names are nmap's guess "
                        f"from the port number")
    return combined(second, "all")


def _port_list(ports) -> str:
    return ",".join(str(p) for p in sorted(ports))


def _ports_in(parsed: dict, state: str) -> set:
    return {p["port"] for h in parsed.get("hosts", []) for p in h.get("ports", [])
            if p.get("state") == state}


def _merge_ports(into: dict, extra: dict, only: set = None) -> None:
    """
    Add the open ports in `extra` to a parsed scan of the same host. An open
    answer replaces a closed or filtered one for the same port.
    """
    new = {p["port"]: p for h in extra.get("hosts", []) for p in h.get("ports", [])
           if p.get("state") == "open" and (only is None or p["port"] in only)}
    if not new:
        return
    if not into.get("hosts"):
        into["hosts"] = [{**extra["hosts"][0], "ports": []}]
    host = into["hosts"][0]
    kept = [p for p in host["ports"] if p["port"] not in new]
    host["ports"] = sorted(kept + list(new.values()), key=lambda p: p["port"])
    into["open_ports"] = sorted({*into.get("open_ports", []), *new})
    for name in extra.get("hostnames", []):
        if name not in into.setdefault("hostnames", []):
            into["hostnames"].append(name)
    if extra.get("cert_names"):
        into["cert_names"] = {**extra["cert_names"], **into.get("cert_names", {})}


def run_whatweb(target: str, port: int = 80, https: bool = False, vhost: str = "") -> dict:
    """Web fingerprinting - server, framework, CMS, JS libs."""
    assert_authorized(target)
    port = validate_web_port(port)
    vhost = validate_vhost(vhost)
    binary = _require_binary("whatweb", "whatweb")

    scheme = "https" if https else "http"
    url = f"{scheme}://{url_host(target)}:{port}"

    with tempfile.TemporaryDirectory() as td:
        logfile = Path(td) / "whatweb.json"
        # WhatWeb follows any redirect by default, so a target could send it
        # to a host that is not on the allowlist. Same host only (v1.6.5).
        cmd = [binary, "-a", "3", "--follow-redirect=same-site",
               f"--log-json={logfile}", *(["--header", f"Host:{vhost}"] if vhost else []), url]
        result = _run(cmd, timeout=120)
        result["parsed"] = parsers.parse_whatweb_json(_read_json_file(logfile))
    return result


def run_gobuster(
    target: str,
    port: int = 80,
    https: bool = False,
    wordlist: str = DEFAULT_WORDLIST,
    path: str = "/",
    vhost: str = "",
) -> dict:
    """
    Directory/file enumeration against a web service.

    `path` sets the base to fuzz under, so a discovered directory can be
    enumerated in turn: `/panel` fuzzes `/panel/FUZZ`. Until v0.5.0 both
    fuzzers always started at the web root, and on a live RootMe run the model
    found `/panel`, tried to enumerate inside it, and got the root scan back
    again - it noticed and said so, which is how this gap was found.
    """
    # Every argument is validated before any work happens. Path validation is
    # a containment control - it is what stops a path argument moving the
    # request to another host - and running it after a usability check like
    # "does the wordlist exist" means a missing wordlist short-circuits the
    # containment check entirely. Harmless here, since nothing runs either
    # way, but the wrong order to establish.
    assert_authorized(target)
    port = validate_web_port(port)
    base = validate_url_path(path).rstrip("/")
    vhost = validate_vhost(vhost)

    try:
        wl = resolve_wordlist(wordlist)
    except NotAuthorizedError as e:
        return _refused_wordlist_result("gobuster dir", e)

    binary = _require_binary("gobuster", "gobuster")
    scheme = "https" if https else "http"
    url = f"{scheme}://{url_host(target)}:{port}{base}"
    # No -q. Quiet mode suppresses gobuster's own diagnostics, and those are
    # exactly what is needed when it returns nothing: it exits early and says
    # why (wildcard responses, connection errors, a status-code filter that
    # matched everything) on stdout, and with -q that explanation is thrown
    # away. On a live box gobuster found zero paths where ffuf found thirty,
    # and -q meant there was nothing to diagnose it with. The parser only
    # matches lines beginning with a path, so the banner is ignored.
    cmd = [binary, "dir", "-u", url, "-w", str(wl), "-t", GOBUSTER_THREADS]
    if vhost:
        cmd += ["-H", f"Host: {vhost}"]
    if https:
        # Lab boxes use self-signed certificates and gobuster refuses them, so
        # until v1.6.7 it found nothing on any HTTPS site. See fetch_page for
        # why not checking is right here.
        cmd.append("-k")

    result = _run(cmd, timeout=300)
    parsed = parsers.parse_gobuster(result.get("stdout", ""))
    if result.get("timed_out") and parsed.get("results"):
        parsed["partial"] = True
        parsers.annotate_fuzz_result(parsed)
        result["timed_out"] = False
        result["stderr"] = "Scan hit the 300s limit; these are the paths it reached."
    elif "non existing urls" in (result.get("stderr") or "") + (result.get("stdout") or ""):
        parsed["parse_warning"] = (
            "The server answers addresses that do not exist as if they did, and gobuster "
            "refuses to scan a site like that. This is NOT an empty site: use run_ffuf, "
            "which removes the repeated page.")
        parsers.annotate_fuzz_result(parsed)
    result["parsed"] = parsers.rebase_fuzz_results(parsed, base)
    return result


def run_ffuf(
    target: str,
    port: int = 80,
    https: bool = False,
    mode: str = "dir",
    wordlist: str = "",
    extensions: str = "",
    domain: str = "",
    path: str = "/",
    vhost: str = "",
) -> dict:
    """
    ffuf fuzzer - faster than gobuster and, importantly, does two jobs:

      mode="dir"   (default): directory/file discovery, like gobuster but
                   quicker and with easy extension fuzzing via `extensions`
                   (e.g. ".php,.txt,.bak").

      mode="vhost": virtual-host / subdomain fuzzing via the Host header.
                   Needs `domain` (e.g. "example.htb"). This is how you find
                   the hidden apps that only respond to a specific hostname -
                   extremely common on HTB boxes. Uses ffuf's -ac
                   autocalibration to filter the default-response noise.

    Still pure enumeration; still gated by assert_authorized().
    """
    assert_authorized(target)
    port = validate_web_port(port)
    validate_url_path(path)   # refused even in vhost mode, where it is unused
    scheme = "https" if https else "http"

    # Validate arguments BEFORE requiring the binary, so a usage mistake
    # (e.g. vhost mode without a domain) gets a helpful hint even on a host
    # where ffuf isn't installed.
    if mode == "vhost":
        domain = domain.strip()
        if not domain:
            return {
                "command": "ffuf ... (vhost)",
                "returncode": None,
                "stdout": "",
                "stderr": (
                    "vhost mode needs a `domain` (e.g. 'example.htb') to fuzz the "
                    "Host header against. Get the base domain from an nmap/whatweb "
                    "result or the box's landing page first."
                ),
                "timed_out": False,
            }
        # Validate the domain the same way we validate a target host, so a
        # weird value can't sneak odd characters into the Host header.
        validate_host_format(domain)
        try:
            wl = resolve_wordlist(wordlist or DEFAULT_VHOST_WORDLIST)
        except NotAuthorizedError as e:
            return _refused_wordlist_result("ffuf (vhost)", e)

        binary = _require_binary("ffuf", "ffuf")
        url = f"{scheme}://{url_host(target)}:{port}/"
        host_header = f"Host: FUZZ.{domain}"
        with tempfile.TemporaryDirectory() as td:
            outfile = Path(td) / "ffuf.json"
            cmd = [
                binary,
                "-w", f"{wl}:FUZZ",
                "-u", url,
                "-H", host_header,
                "-ac",       # autocalibrate to drop the boilerplate wildcard response
                # ffuf's own default list, plus the two that mean "slow down".
                "-mc", "200-299,301,302,307,401,403,405,429,500,503",
                "-t", FUZZ_THREADS,
                "-noninteractive",
                "-of", "json", "-o", str(outfile),
            ]
            cmd += ["-maxtime", str(FFUF_MAXTIME)]
            result = _run(cmd, timeout=FFUF_MAXTIME + 30)
            result["parsed"] = parsers.judge_fuzz_result(
                parsers.parse_ffuf_json(_read_json_file(outfile)), result.get("stderr", ""))
            if result.get("timed_out") and result["parsed"].get("results"):
                result["parsed"]["partial"] = True
                parsers.annotate_fuzz_result(result["parsed"])
                result["timed_out"] = False
        return result

    # --- dir mode (default) ---
    extensions = validate_extensions(extensions)
    vhost = validate_vhost(vhost)
    base = validate_url_path(path).rstrip("/")

    try:
        wl = resolve_wordlist(wordlist or DEFAULT_WORDLIST)
    except NotAuthorizedError as e:
        return _refused_wordlist_result("ffuf (dir)", e)

    binary = _require_binary("ffuf", "ffuf")
    url = f"{scheme}://{url_host(target)}:{port}{base}/FUZZ"
    with tempfile.TemporaryDirectory() as td:
        outfile = Path(td) / "ffuf.json"
        cmd = [
            binary,
            "-w", f"{wl}:FUZZ",
            "-u", url,
            # 429 and 503 are collected to be counted, not reported.
            "-mc", "200,204,301,302,307,401,403,405,429,503",
            "-t", FUZZ_THREADS,
            "-noninteractive",
            "-of", "json", "-o", str(outfile),
        ]
        if extensions:
            cmd += ["-e", extensions]
        if vhost:
            cmd += ["-H", f"Host: {vhost}"]
            if https:
                cmd += ["-sni", vhost]
        # -maxtime lets ffuf stop cleanly and flush what it has, rather than
        # being killed by the wrapper's timeout mid-write. Set below the
        # wrapper timeout so the clean exit happens first.
        cmd += ["-maxtime", str(FFUF_MAXTIME)]
        result = _run(cmd, timeout=FFUF_MAXTIME + 30)
        # Read the output file even on timeout. ffuf writes results as it
        # goes, so a killed scan has still found things - v0.4.0 discarded
        # them with the temp directory, and on a live Mr Robot run that threw
        # away the entire content-enumeration step. A partial answer beats
        # none, as long as it says it is partial.
        result["parsed"] = parsers.rebase_fuzz_results(
            parsers.judge_fuzz_result(parsers.parse_ffuf_json(_read_json_file(outfile)),
                                      result.get("stderr", "")), base)
        if result.get("timed_out") and result["parsed"].get("results"):
            result["parsed"]["partial"] = True
            # The parser attached its note before `partial` existed, so it
            # has to be attached again now that it does. Without this the
            # console printed a cut-short scan as a complete one.
            parsers.annotate_fuzz_result(result["parsed"])
            result["timed_out"] = False
            result["stderr"] = (
                f"Scan hit the {FFUF_MAXTIME}s limit and was cut short; the "
                f"{result['parsed'].get('count', 0)} result(s) below are what it "
                f"found before stopping, not the complete set."
            )
    return result


def run_dns_enum(target: str, domain: str = "") -> dict:
    """
    DNS enumeration against a box that's running a DNS service (port 53).

    Runs, in order, using `dig` pointed at the target as resolver:
      1. A zone-transfer (AXFR) attempt for `domain` - a misconfigured
         server will hand over the entire zone, which is a big finding.
      2. Standard record lookups (NS, A, MX, TXT) for `domain`.
      3. A reverse (PTR) lookup of the target IP.

    All read-only queries. Gated by assert_authorized() because it talks to
    the target's DNS service directly.
    """
    assert_authorized(target)
    binary = _require_binary("dig", "bind9-dnsutils")

    domain = domain.strip()
    if domain:
        validate_host_format(domain)

    sections = []
    combined_stdout = []
    combined_stderr = []
    rc_final = 0
    # What each dig actually did. Until v1.5.1 the gate counted any call as
    # "DNS enumerated", including a PTR-only run with no domain and one whose
    # zone transfer timed out. dig exits 0 when the server answered (even to
    # refuse) and non-zero when nothing came back.
    queries = []

    def _do(label, args, timeout=30):
        nonlocal rc_final
        r = _run([binary, *args], timeout=timeout)
        queries.append({
            "label": label,
            "timed_out": bool(r.get("timed_out")),
            "answered": (not r.get("timed_out")) and r.get("returncode") == 0,
        })
        # No "$ " prefix here: console.command() adds one when it prints, and
        # the report renders these as commands too. Doubling it produced "$ $ dig".
        sections.append(r["command"])
        if r.get("stdout"):
            combined_stdout.append(f"### {label}\n{r['stdout'].strip()}")
        if r.get("stderr"):
            combined_stderr.append(f"[{label}] {r['stderr'].strip()}")
        if r.get("returncode"):
            rc_final = r["returncode"]

    if domain:
        _do("AXFR zone transfer", [f"@{target}", domain, "axfr"], timeout=45)
        for rtype in ("NS", "A", "MX", "TXT"):
            _do(f"{rtype} record", [f"@{target}", domain, rtype])
        # SRV records say which machines run an Active Directory domain. Asked
        # only of a server that is answering, so a dead one costs no more.
        if any(q["answered"] for q in queries):
            for name in ad.SRV_QUERIES:
                _do(f"SRV {name}", [f"@{target}", f"{name}.{domain}", "SRV"])
    # Reverse lookup always makes sense.
    _do("PTR (reverse)", [f"@{target}", "-x", target])

    if not domain:
        combined_stdout.insert(
            0,
            "No `domain` was provided, so only a reverse (PTR) lookup ran. "
            "If nmap shows a hostname (e.g. in a TLS cert or an HTTP redirect), "
            "pass it as `domain` to attempt a zone transfer and record lookups.",
        )

    body = "\n\n".join(combined_stdout)
    return {
        "command": " ; ".join(sections) if sections else "dig (dns enum)",
        "returncode": rc_final,
        "stdout": body[-20000:],
        "stderr": "\n".join(combined_stderr)[-4000:],
        "timed_out": any(q["timed_out"] for q in queries),
        "parsed": {**parsers.parse_dig(body), "domain": domain, "queries": queries},
    }


def searchsploit_lookup(query: str) -> dict:
    """
    Look up whether the local ExploitDB mirror has any *titles* matching a
    service/version string (e.g. "vsftpd 2.3.4"). Read-only - this lists
    what exists, it does not fetch, print, or run any exploit code. Treat
    a hit as a pointer to go read about the CVE/technique yourself, not as
    something this agent will execute for you.
    """
    try:
        term = validate_search_term(query)
    except NotAuthorizedError as e:
        return {
            "command": "searchsploit (refused)",
            "returncode": 2,
            "stdout": "",
            "stderr": str(e),
            "timed_out": False,
        }
    binary = _require_binary("searchsploit", "exploitdb")
    # '--' would be cleaner but searchsploit does not accept it; the leading
    # hyphen check in validate_search_term is what keeps this a search.
    cmd = [binary, term]
    r = _run(cmd, timeout=60)
    if not r["timed_out"]:
        r["parsed"] = parsers.parse_searchsploit(r.get("stdout") or "")
    return r


# --------------------------------------------------------------------------- #
# page fetch
# --------------------------------------------------------------------------- #
MAX_PAGE_BYTES = 400_000
BORING_HEADERS = {
    "date", "content-length", "connection", "keep-alive", "etag", "last-modified",
    "accept-ranges", "vary", "cache-control", "pragma", "expires", "transfer-encoding",
    "content-encoding", "content-language", "age", "strict-transport-security",
    "x-content-type-options", "x-frame-options", "x-xss-protection", "referrer-policy"}


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """
    Allow redirects only back to the authorized host.

    A target controls its own redirects. Following one blindly would let a box
    send the agent to any address it likes - including something on the local
    network that is emphatically not in the allowlist. The gate answers "may
    this tool talk to this host", and a redirect is a request to talk to a
    different one, so it has to be re-checked rather than followed.
    """

    def __init__(self, allowed_host: str, vhost: str = ""):
        self.allowed_host = allowed_host
        self.vhost = vhost

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # urllib would follow ftp:// too, and this is a tool that reads web pages.
        scheme = urllib.parse.urlparse(newurl).scheme.lower()
        if scheme not in ("http", "https"):
            raise urllib.error.HTTPError(
                newurl, code, f"refused redirect to a {scheme}:// address", headers, fp)
        parts = urllib.parse.urlparse(newurl)
        host = parts.hostname
        if host and self.vhost and _same_host(host, self.vhost):
            # The same site by name. Its name is swapped for the authorized
            # address, so nothing is looked up and nowhere else is contacted.
            try:
                port = f":{parts.port}" if parts.port else ""
            except ValueError:
                port = ""
            newurl = urllib.parse.urlunparse(
                parts._replace(netloc=url_host(self.allowed_host) + port))
            host = self.allowed_host
        if host and not _same_host(host, self.allowed_host):
            raise urllib.error.HTTPError(
                newurl, code,
                f"refused redirect to '{host}', which is not the authorized target",
                headers, fp,
            )
        again = urllib.parse.urlparse(newurl)
        if undoes_something(f"{again.path}?{again.query}"):
            raise urllib.error.HTTPError(
                newurl, code, "refused a redirect to an address that looks like it changes something", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _same_host(a: str, b: str) -> bool:
    """Host equality that survives urlparse lowercasing and IPv6 spellings."""
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return a.strip().lower().rstrip(".") == b.strip().lower().rstrip(".")


class _LabTLS(ssl.SSLContext):
    """
    TLS as a lab box needs it: no certificate check (see fetch_page), versions
    back to 1.0 for old machines, and the wanted site's name in the handshake,
    since the connection itself is made to an IP address.
    """
    site = ""

    def wrap_socket(self, *args, server_hostname=None, **kwargs):
        return super().wrap_socket(*args, server_hostname=self.site or server_hostname, **kwargs)


def _lab_tls(site: str) -> _LabTLS:
    ctx = _LabTLS(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.site = site
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        pass                     # this build of OpenSSL will not go that low
    return ctx


def read_page(target: str, port: int, https: bool, path: str, vhost: str = "",
              deadline: float | None = None) -> dict:
    """One GET, as fetch_page and crawl.py both need it: status, headers, url and body, or error."""
    assert_authorized(target)
    port, vhost, path = validate_web_port(port), validate_vhost(vhost), validate_url_path(path)
    if undoes_something(path):
        return {"error": f"Not opened: {path[:200]} looks like it deletes or changes something, and this tool "
                         f"changes nothing on a target. Tell the student it is there.", "timed_out": False}
    url = f"{'https' if https else 'http'}://{url_host(target)}:{port}{path}"

    # Certificate verification is deliberately off. Lab boxes serve self-signed
    # certificates as a matter of course - a live run failed on
    # CERTIFICATE_VERIFY_FAILED against an Amazon DCV endpoint and learned
    # nothing about the target from it. Verification protects a client that
    # sends something worth intercepting; this one sends a GET and no
    # credentials, so refusing to look costs information and protects nothing.
    # The identity that matters here is the ALLOWLIST, which is enforced
    # separately and is not weakened by this.
    ctx = _lab_tls(vhost)

    opener = urllib.request.build_opener(
        _SameHostRedirect(target, vhost), urllib.request.HTTPSHandler(context=ctx),
        urllib.request.ProxyHandler({}),   # straight to the target, see _tool_env
    )
    opener.addheaders = [("User-Agent", "ai-recon-agent (study tool)")]
    # The connection goes to `target`; the header says which of its sites.
    request = urllib.request.Request(url, headers={"Host": vhost} if vhost else {})

    got: dict = {}
    parts: list = []

    def _read(resp):
        # Piece by piece, so a page that never ends still leaves what it sent.
        step = getattr(resp, "read1", None) or resp.read
        size = 0
        while size <= MAX_PAGE_BYTES:
            chunk = step(MAX_PAGE_BYTES + 1 - size)
            if not chunk:
                break
            parts.append(chunk)
            size += len(chunk)

    def _get():
        try:
            with opener.open(request, timeout=30) as resp:
                got.update(status=resp.status, headers=dict(resp.headers), url=resp.geturl())
                _read(resp)
        except urllib.error.HTTPError as e:
            # A 404 or 403 is a result, not a failure - the status is the finding.
            got.update(status=e.code, headers=dict(e.headers or {}), url=url)
            try:
                _read(e)
            except Exception:  # noqa: BLE001
                pass

    cut = False
    try:
        try:
            _with_deadline(_get, PAGE_DEADLINE if deadline is None else deadline)
        except (TimeoutError, OSError):
            if not got:
                raise
            cut = True
        raw = b"".join(list(parts))
        return {"status": got["status"], "headers": got["headers"], "url": got["url"],
                "body": raw[:MAX_PAGE_BYTES].decode("utf-8", errors="replace"),
                "truncated": cut or len(raw) > MAX_PAGE_BYTES}
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError) as e:
        return {"error": f"Could not fetch {url}: {e}", "timed_out": isinstance(e, TimeoutError)}


def fetch_page(target: str, port: int = 80, https: bool = False, path: str = "/",
               vhost: str = "") -> dict:
    """
    Fetch one page and report what is in it: status, useful headers, page
    title, HTML comments, form actions and field names, links and scripts.

    This is the tool that closes the gap between inferring and confirming.
    A directory listing says `/panel` exists; reading it says `/panel` posts
    multipart form data to `upload.php` with a field named `fileToUpload`.
    Reading page source is among the first things a human does and there was
    no way to do it.

    Read-only: GET only, no cookies, no credentials, no POST. Redirects are
    followed only back to the authorized host.

    Everything returned here is ATTACKER-CONTROLLED TEXT. A page can contain
    anything, including text written to look like instructions to whatever
    reads it. The parsed result is handed to the model wrapped in a warning
    that says so; see agent.py. That warning is a mitigation and not a
    guarantee, which is one more reason this project has no tool that acts on
    a target.
    """
    assert_authorized(target)
    port = validate_web_port(port)
    vhost = validate_vhost(vhost)
    path = validate_url_path(path)

    scheme = "https" if https else "http"
    url = f"{scheme}://{url_host(target)}:{port}{path}"

    shown = f"GET {url}" + (f" (Host: {vhost})" if vhost else "")
    got = read_page(target, port, https, path, vhost)
    if got.get("error"):
        return {"command": shown, "returncode": None, "stdout": "", "stderr": got["error"],
                "timed_out": got["timed_out"]}
    body, truncated = got["body"], got["truncated"]
    status, headers, final_url = got["status"], got["headers"], got["url"]

    parsed = parsers.parse_html(body)
    # A short body preview, so a non-HTML response (a config file, robots.txt,
    # a .git object) still shows the operator what came back.
    preview = body.strip()
    # A page that is not HTML has nothing above to describe it, so its text IS
    # the result: a long robots.txt or a config backup used to stop at 600.
    room = 600 if any(parsed.get(k) for k in ("title", "forms", "links")) else 4000
    parsed["preview"] = preview[:room] + ("..." if len(preview) > room else "")
    if vhost:
        parsed["vhost"] = vhost
    parsed["status"] = status
    parsed["url"] = final_url
    parsed["truncated"] = truncated
    # Everything except the headers every server sends. This was a short list of
    # known names until v1.7.0, and a list of known names cannot contain the
    # odd one (X-Backend-Server, X-Debug-Token) that gives a box away.
    parsed["headers"] = {
        k[:60]: v[:200] for k, v in list(headers.items())[:60]
        if k.lower() not in BORING_HEADERS}
    wanted = urllib.parse.urlparse(
        next((v for k, v in headers.items() if k.lower() == "location"), "")).hostname or ""
    if status in range(300, 400) and parsers.is_vhost_candidate(wanted) \
            and wanted != vhost and not _same_host(wanted, target):
        parsed["wants_vhost"] = wanted
        parsed["result"] = (
            f"This address only redirects to the site named {wanted}. Call the web tools "
            f"again with vhost='{wanted}': the connection still goes to {target}, and the "
            f"site is served.")
    parsed["hostnames_seen"] = parsers.hostnames_in(
        body[:MAX_PAGE_BYTES] + " " + " ".join(map(str, headers.values())))

    return {
        "command": shown,
        "returncode": status,
        "stdout": body[:MAX_OUTPUT_CHARS],
        "stderr": "",
        "timed_out": False,
        "parsed": parsed,
    }


# --------------------------------------------------------------------------- #
# Active Directory enumeration: anonymous, read-only, no credentials
#
# These wrappers take NO username or password parameter, and that absence is
# deliberate in the same way the absence of an exploit tool is. A credential
# field would turn a recon wrapper into a spraying primitive the first time a
# model decided to try "administrator" with a guessed password, and nothing in
# a prompt reliably prevents that. What cannot be passed cannot be abused.
#
# Everything here reads. Nothing writes to the target, downloads from a share,
# supplies a credential, or requests a Kerberos ticket. User enumeration via
# Kerberos pre-authentication and AS-REP roasting are deliberately absent too:
# they are the attack on this class of box, and the attack is the operator's
# to run by hand. The agent maps the surface and names the technique.
# --------------------------------------------------------------------------- #
SMB_TIMEOUT = 60
# Large enough for a lab domain. At 25 the one account with a note in its
# description was usually not among those returned.
LDAP_SIZE_LIMIT = "1000"
DIRECTORY_CHARS = 1_000_000


def run_smb_enum(target: str) -> dict:
    """
    Anonymous SMB and RPC enumeration: share list, then null-session domain
    queries. Read-only, no credentials.

    A refusal here is a result, not a failure. A domain controller that denies
    a null session is correctly configured, and saying so is worth more than
    an empty list that reads as "nothing there".
    """
    assert_authorized(target)
    smb = _require_binary("smbclient", "smbclient")
    sections, stdout_parts, stderr_parts = [], [], []
    rc_final = 0

    def _do(label, cmd, timeout=SMB_TIMEOUT):
        nonlocal rc_final
        r = _run(cmd, timeout=timeout, max_stdout=DIRECTORY_CHARS)
        sections.append(r["command"])
        # Labelled so the parser can judge each command on its own output. The
        # zone-transfer defect came from reading several commands as one.
        body = (r.get("stdout") or "").strip()
        err = (r.get("stderr") or "").strip()
        stdout_parts.append(f"### {label}\n{body}\n{err}".rstrip())
        if err:
            stderr_parts.append(f"[{label}] {err}")
        if r.get("returncode"):
            rc_final = r["returncode"]

    # -N is "no password". There is no option here to supply one.
    _do("share list", [smb, "-L", f"//{target}", "-N"])

    rpc = shutil.which("rpcclient")
    if rpc:
        for label, command in (
            ("domain info", "querydominfo"),
            ("domain users", "enumdomusers"),
            ("domain groups", "enumdomgroups"),
            ("share enum", "netshareenumall"),
            # The same null session, three more things it may read: account
            # descriptions, the password and lockout policy, the domain's SID.
            ("user notes", "querydispinfo"),
            ("password policy", "querydominfo 1; querydominfo 12"),
            ("domain sid", "lsaquery"),
        ):
            _do(label, [rpc, "-U", "", "-N", target, "-c", command])
    else:
        stdout_parts.append(
            "### rpcclient missing\nrpcclient is not installed, so the "
            "null-session domain queries did not run. Install the samba-common-bin "
            "package. This is a missing tool, not a result about the target."
        )

    body = "\n\n".join(stdout_parts)
    return {
        "command": " ; ".join(sections) if sections else "smbclient (smb enum)",
        "returncode": rc_final,
        "stdout": body[-MAX_OUTPUT_CHARS:],
        "stderr": "\n".join(stderr_parts)[-4000:],
        "timed_out": False,
        "parsed": parsers.parse_smb_enum(body),
    }


def run_ldap_enum(target: str, base_dn: str = "") -> dict:
    """
    Anonymous LDAP enumeration: the rootDSE first, then a bounded search for
    users and computers if a base DN is known. Read-only, no credentials.

    Modern AD answers the rootDSE anonymously and refuses anonymous searches,
    so the usual outcome is the first succeeding and the second being turned
    away. The rootDSE alone names the domain controller and the naming
    contexts without any credential, which is worth having.
    """
    assert_authorized(target)
    binary = _require_binary("ldapsearch", "ldap-utils")
    base_dn = (base_dn or "").strip()
    if base_dn:
        validate_ldap_base_dn(base_dn)

    sections, stdout_parts, stderr_parts = [], [], []
    rc_final = 0

    def _do(label, cmd, timeout=SMB_TIMEOUT):
        nonlocal rc_final
        r = _run(cmd, timeout=timeout, max_stdout=DIRECTORY_CHARS)
        sections.append(r["command"])
        body = (r.get("stdout") or "").strip()
        err = (r.get("stderr") or "").strip()
        stdout_parts.append(f"### {label}\n{body}\n{err}".rstrip())
        if err:
            stderr_parts.append(f"[{label}] {err}")
        if r.get("returncode"):
            rc_final = r["returncode"]
        return r

    url = f"ldap://{url_host(target)}"
    # ldapsearch folds lines at 78 characters unless told not to, which cut
    # every longer description in half.
    binary_args = [binary, "-x", "-LLL", "-o", "ldif-wrap=no"]
    # -x is a SIMPLE bind with no credentials, which with no -D and no -w is an
    # anonymous bind. There is no option here to supply a DN or a password.
    def _root():
        return _do("rootDSE", [*binary_args, "-H", url, "-s", "base", "-b", "",
                               "namingContexts", "defaultNamingContext", "dnsHostName",
                               "domainFunctionality"])
    if "Can't contact" in (_root().get("stderr") or ""):
        # Some hosts offer only LDAP over TLS.
        url, rc_final = f"ldaps://{url_host(target)}", 0
        _root()
    if base_dn:
        _do("users", [*binary_args, "-H", url, "-b", base_dn,
                      "-z", LDAP_SIZE_LIMIT, "(&(objectClass=user)(!(objectClass=computer)))",
                      "sAMAccountName", "description"])
        _do("computers", [*binary_args, "-H", url, "-b", base_dn,
                          "-z", LDAP_SIZE_LIMIT, "(objectClass=computer)",
                          "name", "dNSHostName", "operatingSystem"])
        # objectClass=user is Active Directory's. OpenLDAP has no such class,
        # so a directory open to everyone answered both searches with nothing
        # and was reported as refusing them. Ask for anything at all, names
        # only, before believing that.
        so_far = parsers.parse_ldap_enum("\n\n".join(stdout_parts))
        if not so_far.get("entries") and not so_far.get("bind_required"):
            _do("objects", [*binary_args, "-H", url, "-b", base_dn,
                            "-z", LDAP_SIZE_LIMIT, "(objectClass=*)", "1.1"])
    else:
        stdout_parts.append(
            "### no base DN\nOnly the rootDSE was read, because no base_dn was "
            "given. The rootDSE above reports defaultNamingContext; pass that "
            "as base_dn to attempt the user and computer searches."
        )

    body = "\n\n".join(stdout_parts)
    return {
        "command": " ; ".join(sections) if sections else "ldapsearch (ldap enum)",
        "returncode": rc_final,
        "stdout": body[-MAX_OUTPUT_CHARS:],
        "stderr": "\n".join(stderr_parts)[-4000:],
        "timed_out": False,
        "parsed": parsers.parse_ldap_enum(body),
    }


# --------------------------------------------------------------------------- #
# footprinting: FTP, NFS, RPC, SMB share contents (v1.5.0)
#
# The HTB Footprinting module's first pass on each of these services, and no
# further. Each one reads; none writes, downloads, mounts or sends a command
# that changes server state. In particular the FTP wrapper sends USER, PASS,
# PASV, LIST and QUIT and nothing else: no RETR, no STOR, and never SITE, which
# is where the ProFTPD mod_copy bug lives. Finding that is the operator's job.
# --------------------------------------------------------------------------- #
FTP_TIMEOUT = 20
# The anonymous account defined by RFC 1635. It is a published public login,
# the FTP equivalent of the SMB null session, not a guessed credential: there
# is no parameter to supply any other name or password.
FTP_ANON_USER = "anonymous"
FTP_ANON_PASS = "anonymous@example.com"
NFS_TIMEOUT = 30


def run_ftp_enum(target: str, port: int = 21, _ftp_class=ftplib.FTP) -> dict:
    """
    Read the FTP banner, try the anonymous login, and if it is accepted list
    the top-level directory. A refused anonymous login is a result: the
    server is configured correctly on that point.
    """
    assert_authorized(target)
    port = validate_web_port(port)
    lines = [f"### connect {target}:{port}"]
    parsed = {"banner": "", "anonymous_login": False, "login_reply": "",
              "listing": [], "error": ""}
    ftp = _ftp_class()
    raw = []

    class _Enough(Exception):
        pass

    def _keep(line):
        if len(raw) >= 200:
            raise _Enough
        raw.append(line)

    def _session():
        banner = ftp.connect(target, port, timeout=FTP_TIMEOUT)
        parsed["banner"] = str(banner)[:300]
        lines.append(parsed["banner"])
        try:
            reply = ftp.login(FTP_ANON_USER, FTP_ANON_PASS)
        except ftplib.error_perm as e:
            parsed["login_reply"] = str(e)[:300]
            lines.append(f"### anonymous login\nrefused: {parsed['login_reply']}")
            return
        parsed["anonymous_login"] = True
        parsed["login_reply"] = str(reply)[:300]
        lines.append(f"### anonymous login\n{parsed['login_reply']}")
        ftp.set_pasv(True)
        ftp.retrlines("LIST", _keep)

    clean = False
    try:
        _with_deadline(_session, FTP_DEADLINE)
        clean = True
    except _Enough:
        lines.append("(listing cut at 200 lines)")
    except (OSError, EOFError, ftplib.Error) as e:
        # error_perm lands here too when the login worked and LIST did not.
        parsed["error"] = f"{type(e).__name__}: {e}"[:300]
        lines.append(f"### error\n{parsed['error']}")
    finally:
        try:
            # QUIT waits for an answer, so it is only for a server that has
            # been behaving.
            _with_deadline(ftp.quit if clean else ftp.close, 5)
        except Exception:  # noqa: BLE001
            try:
                ftp.close()
            except Exception:  # noqa: BLE001
                pass
    if raw:
        parsed["listing"] = parsers.parse_ftp_listing(raw)
        lines.append("### LIST /\n" + "\n".join(raw))
    parsed["listing_count"] = len(parsed["listing"])
    body = "\n".join(lines)
    return {
        "command": f"FTP {target}:{port} banner, anonymous login, LIST",
        "returncode": 1 if parsed["error"] else 0,
        "stdout": body[-MAX_OUTPUT_CHARS:],
        "stderr": parsed["error"],
        "timed_out": "timed out" in parsed["error"].lower(),
        "parsed": parsed,
    }


def run_nfs_enum(target: str) -> dict:
    """List NFS exports with showmount -e. Mounts nothing."""
    assert_authorized(target)
    binary = _require_binary("showmount", "nfs-common")
    r = _run([binary, "-e", target], timeout=NFS_TIMEOUT)
    text = f"{r.get('stdout') or ''}\n{r.get('stderr') or ''}"
    r["parsed"] = parsers.parse_showmount(text)
    return r


def run_rpcinfo(target: str) -> dict:
    """List the RPC programs the portmapper advertises (rpcinfo -p)."""
    assert_authorized(target)
    binary = _require_binary("rpcinfo", "rpcbind")
    r = _run([binary, "-p", target], timeout=NFS_TIMEOUT)
    r["parsed"] = parsers.parse_rpcinfo(r.get("stdout") or "")
    return r


def run_rsync_list(target: str, port: int = 873) -> dict:
    """
    List the modules an rsync daemon advertises. No module is entered, so no
    file names are read, nothing is transferred, and the daemon never asks
    for a password.
    """
    assert_authorized(target)
    port = validate_web_port(port)
    binary = _require_binary("rsync", "rsync")
    r = _run([binary, "--list-only", "--contimeout=10", "--timeout=20",
              f"rsync://{url_host(target)}:{port}/"], timeout=NFS_TIMEOUT)
    r["parsed"] = {**parsers.parse_rsync_modules(r.get("stdout") or ""),
                   "answered": r.get("returncode") == 0}
    return r


REDIS_TIMEOUT = 10


def run_redis_check(target: str, port: int = 6379) -> dict:
    """
    Ask a Redis server whether it needs a password, by sending PING.

    PING is the only thing sent. No password is ever tried, and nothing is
    read from or written to the database: an open Redis can be made to write
    files on its host, which is exactly why this stops at the greeting.
    """
    assert_authorized(target)
    port = validate_web_port(port)
    reply, error = "", ""
    try:
        with socket.create_connection((target, port), timeout=REDIS_TIMEOUT) as s:
            s.settimeout(REDIS_TIMEOUT)
            s.sendall(b"PING\r\n")
            reply = s.recv(512).decode("utf-8", "replace").strip()
    except OSError as e:
        error = f"{type(e).__name__}: {e}"[:300]
    return {
        "command": f"redis-cli -h {target} -p {port} ping",
        "returncode": 1 if error else 0,
        "stdout": reply,
        "stderr": error,
        "timed_out": "timed out" in error.lower(),
        "parsed": parsers.parse_redis_ping(reply),
    }


SNMP_OIDS = {"1.3.6.1.2.1.1.1.0": "description", "1.3.6.1.2.1.1.4.0": "contact",
             "1.3.6.1.2.1.1.5.0": "name", "1.3.6.1.2.1.1.6.0": "location"}


def run_snmp_check(target: str) -> dict:
    """
    Ask SNMP (UDP 161) for the four lines it describes itself with.

    The community string is "public", the documented default, and it is not a
    parameter: like the FTP tool's anonymous login this asks whether the door
    is open and cannot be turned into guessing. Only the system group is read.
    What else an open SNMP gives away (processes, users, software) is for the
    student to go and look at.

    UDP gives no refusal, so silence means closed, filtered or another
    community string, and the result says that instead of "not running".
    """
    assert_authorized(target)
    binary = _require_binary("snmpget", "snmp")
    r = {}
    for version in ("2c", "1"):
        r = _run([binary, f"-v{version}", "-c", "public", "-t", "2", "-r", "1", "-Oqn",
                  f"udp:{target}" if ":" not in target else f"udp6:[{target}]",
                  *SNMP_OIDS], timeout=20)
        r["parsed"] = parsers.parse_snmp_system(r.get("stdout", ""), SNMP_OIDS)
        if r["parsed"]["answered"]:
            break
    return r


CONTAINED = Path(__file__).resolve().parent.parent / "contained.py"
_DFS_ELSEWHERE = re.compile(r"Connection to (\S+) failed \(Error NT_STATUS_\w+\)")


def run_smb_share_list(target: str, share: str) -> dict:
    """
    List the top level of one share over a null session. Names and sizes
    only: `-c ls` is the only command sent, so nothing is downloaded.
    """
    assert_authorized(target)
    share = (share or "").strip()
    if not parsers.is_listable_share(share):
        return {
            "command": f"smbclient //{target}/<share> -N -c ls",
            "returncode": None,
            "stdout": "",
            "stderr": (f"Refused share name {share[:80]!r}: it must be a plain share "
                       f"name from run_smb_enum, and not a default share "
                       f"({', '.join(sorted(parsers.SMB_DEFAULT_SHARES))})."),
            "timed_out": False,
            "parsed": None,
        }
    smb = _require_binary("smbclient", "smbclient")
    # A share can be a pointer to another machine (DFS), and smbclient follows
    # it there. contained.py gives it a network with only the target in it.
    cmd = [smb, f"//{target}/{share}", "-N", "-c", "ls"]
    r = _run([sys.executable, str(CONTAINED), target, "445", "--", *cmd,
              "-I", "127.0.0.1", "-p", "{port}"],
             timeout=SMB_TIMEOUT)
    r["command"] = shlex.join(cmd)
    text = f"{r.get('stdout') or ''}\n{r.get('stderr') or ''}"
    r["parsed"] = {**parsers.parse_smb_ls(text), "share": share,
                   "answered": r.get("returncode") == 0}
    elsewhere = _DFS_ELSEWHERE.search(text)
    if elsewhere and elsewhere.group(1) not in (target, "127.0.0.1"):
        where = elsewhere.group(1)[:200]
        r["parsed"].update(elsewhere=where, denied=True, unreachable=False, result=(
            f"This share is a pointer to another machine, {where} (Windows calls this DFS). "
            f"It was not followed, because that machine is not the target. If it is yours to "
            f"test, add it to the allowlist and scan it as a target of its own."))
    return r
