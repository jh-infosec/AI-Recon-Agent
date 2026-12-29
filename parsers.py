"""
parsers.py
==========
Turns raw tool output into structured objects.

Why this exists, from `architecture.md` under "Accepted Designs": the model
was being handed 4000 characters of truncated ASCII art. An `nmap -sV -sC`
against a busy host exceeds that comfortably, so the model reasoned about a
partial picture while the operator saw a complete one in the report - the
loss was invisible where it mattered.

Three things change once output is structured:

  - Truncation stops losing information. A parsed nmap result is a list of
    ports; twenty of them cost a fraction of what the equivalent text does.
  - Token cost falls, because box-drawing and column padding are no longer
    paid for on every turn.
  - The attack surface becomes countable, which is what makes the v0.4.0
    coverage gate possible at all. You cannot check "every open web port was
    fingerprinted" against a string.

Every parser here is total: it returns a dict on success and a dict with
`parse_error` set on failure, and never raises. A parser that throws would
turn a recoverable formatting surprise into a dead session, and these run
against output from tools whose formats change between versions.
"""

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone

import ad


def parse_nmap_xml(xml_text: str) -> dict:
    """
    Parse `nmap -oX -` output into:

        {"hosts": [{"address", "hostnames": [...],
                    "ports": [{"port", "protocol", "state", "service",
                               "product", "version", "scripts": {...}}]}],
         "open_ports": [int, ...],
         "hostnames": [str, ...]}

    `open_ports` and `hostnames` are flattened conveniences for the coverage
    gate, which does not care which host a port belonged to - these runs
    target a single host.
    """
    out = {"hosts": [], "open_ports": [], "hostnames": []}
    if not (xml_text or "").strip():
        return {**out, "parse_error": "empty nmap output"}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return {**out, "parse_error": f"nmap XML did not parse: {e}"}
    if root.tag != "nmaprun":
        # Well-formed XML that is not an nmap run would otherwise fall
        # through to "no hosts, no open ports", which reads as a real result.
        return {**out, "parse_warning": (
            f"expected nmap XML (<nmaprun>) but got <{root.tag}> - this is "
            f"not nmap output, or nmap's format has changed. It does NOT mean "
            f"there are no open ports; check the raw output in the report."
        )}

    for host in root.findall("host"):
        addr_el = host.find("address")
        entry = {
            "address": addr_el.get("addr") if addr_el is not None else None,
            "hostnames": [],
            "ports": [],
        }
        for hn in host.findall("./hostnames/hostname"):
            name = hn.get("name")
            if name:
                entry["hostnames"].append(name)
                if name not in out["hostnames"]:
                    out["hostnames"].append(name)

        for port in host.findall("./ports/port"):
            state_el = port.find("state")
            state = state_el.get("state") if state_el is not None else None
            svc = port.find("service")
            scripts = {
                s.get("id"): (s.get("output") or "").strip()
                for s in port.findall("script")
                if s.get("id")
            }
            try:
                portid = int(port.get("portid", "0"))
            except ValueError:
                continue
            prec = {
                "port": portid,
                "protocol": port.get("protocol"),
                "state": state,
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                # extrainfo is where nmap puts "Ubuntu Linux; protocol 2.0" for
                # OpenSSH, or the interpreter behind a web server: often the
                # only OS hint in the scan.
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "tunnel": svc.get("tunnel") if svc is not None else None,
                "scripts": scripts,
            }
            cpe = next((c.text for c in svc.findall("cpe") if (c.text or "").startswith("cpe:/a:")), "") \
                if svc is not None else ""
            if cpe:
                prec["cpe"] = cpe[:120]
            # nmap prints "mysql?" when nothing identified the service and the
            # name is only what usually runs on that port. The XML says so in
            # `method`, which was being ignored, so a guess read as a fact.
            if svc is not None and svc.get("method") == "table" and svc.get("name"):
                prec["guess"] = True
            entry["ports"].append(prec)
            if state == "open" and portid not in out["open_ports"]:
                out["open_ports"].append(portid)

            # TLS certificates routinely name hosts the scan never saw, and a
            # hostname is what unlocks vhost fuzzing. nmap's default scripts
            # already read the certificate on every TLS port (on a domain
            # controller that includes RDP, which openssl cannot speak), so
            # this needs no extra tool and no extra traffic.
            for s_el in port.findall("script"):
                if s_el.get("id") != "ssl-cert":
                    continue
                names = cert_names(s_el)
                if names:
                    out.setdefault("cert_names", {})[portid] = names
                for name in names:
                    if name not in out["hostnames"]:
                        out["hostnames"].append(name)

        # Results about the machine and not one port. SMB signing and the clock
        # live here, and up to v1.7.0 all of it was dropped.
        scripts = {s.get("id"): (s.get("output") or "").strip()[:2000]
                   for s in host.findall("./hostscript/script") if s.get("id")}
        if scripts:
            entry["host_scripts"] = scripts
        about = ad.read_nmap_host(entry, _epoch(root.get("start")),
                                  _epoch(root.find("./runstats/finished")))
        for name in about.pop("ntlm_names", []):
            if name not in out["hostnames"]:
                out["hostnames"].append(name)
        out.update(about)
        out["hosts"].append(entry)

    out["open_ports"].sort()
    return out


def _epoch(value):
    """nmap's own start or finish time, or None."""
    if value is not None and not isinstance(value, str):
        value = value.get("time")
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


_CERT_SUBJECT_LINE = re.compile(r"^Subject:\s*(?P<rest>.*)$", re.MULTILINE)
_CERT_SAN_LINE = re.compile(r"^Subject Alternative Name:\s*(?P<rest>.*)$", re.MULTILINE)
_CERT_CN = re.compile(r"commonName=(?P<cn>[^/,\s]+)")


def _cert_name(raw: str) -> str:
    """
    One certificate name, normalised, or "" if it is not a host to fuzz.

    A wildcard keeps its parent: *.staging.box.htb says virtual hosts live
    under staging.box.htb, which is exactly the domain to fuzz. A name needs a
    dot to count: a workgroup Windows host puts its bare NetBIOS name in the
    RDP certificate, and a single label is not a vhost anyone can fuzz under,
    so it would be a check no session could usefully satisfy.
    """
    name = (raw or "").strip().rstrip(".").lower()
    if name.startswith("*."):
        name = name[2:]
    if "." not in name or not is_vhost_candidate(name):
        return ""
    return name


def cert_names(script_el) -> list:
    """
    Hostnames from an nmap ssl-cert script element: the subject CN and the
    DNS entries of the SAN, nothing else.

    Read from nmap's structured tables, which the captures in
    tests/fixtures/real/tls/ show it always writes. The v0.4.0 version ran a
    regex over the whole output text, which also took the ISSUER's common
    name: harmless on a self-signed lab cert, wrong on any CA-signed one,
    where the issuer is the CA and not this server. IP and email SAN entries
    are not hostnames and are skipped. Falls back to the Subject and SAN lines
    of the output text when the tables are absent.
    """
    raw = []
    for table in script_el.findall("table"):
        if table.get("key") == "subject":
            for elem in table.findall("elem"):
                if elem.get("key") == "commonName" and elem.text:
                    raw.append(elem.text)
        elif table.get("key") == "extensions":
            for ext in table.findall("table"):
                fields = {e.get("key"): (e.text or "") for e in ext.findall("elem")}
                if fields.get("name") == "X509v3 Subject Alternative Name":
                    raw += [x.strip()[4:] for x in fields.get("value", "").split(",")
                            if x.strip().startswith("DNS:")]
    if not raw:
        text = script_el.get("output") or ""
        m = _CERT_SUBJECT_LINE.search(text)
        if m:
            raw += [c.group("cn") for c in _CERT_CN.finditer(m.group("rest"))]
        m = _CERT_SAN_LINE.search(text)
        if m:
            raw += [x.strip()[4:] for x in m.group("rest").split(",")
                    if x.strip().startswith("DNS:")]
    out = []
    for r in raw:
        name = _cert_name(r)
        if name and name not in out:
            out.append(name)
    return out


MAX_SCRIPT_CHARS = 240
# Budget for the structured payload handed to the model. Larger than the
# v0.3.2 raw-text cap of 4000 because structured output is information-dense:
# the same characters buy far more here than they did in padded ASCII tables.
MODEL_PAYLOAD_BUDGET = 12000


def _nmap_view(parsed: dict, script_chars: int | None) -> dict:
    """One rendering of a parsed nmap result at a given level of detail."""
    out = {
        "open_ports": parsed.get("open_ports", []),
        "hostnames": parsed.get("hostnames", []),
        "services": [],
    }
    # Kept at every detail level: script output is the first thing trimmed to
    # fit the budget, and where a name came from is the useful part.
    if parsed.get("cert_names"):
        out["cert_names"] = {str(k): v for k, v in parsed["cert_names"].items()}
    if ad.is_domain_controller(out["open_ports"]):
        out["role"] = "this looks like an Active Directory domain controller"
    for key in ("scope", "scope_note", "filtered_ports", "smb_signing", "clock", "windows"):
        if parsed.get(key):
            out[key] = parsed[key]
    for host in parsed.get("hosts", []):
        for p in host.get("ports", []):
            if p.get("state") != "open":
                continue
            entry = {
                "port": p.get("port"),
                "service": p.get("service"),
                "product": p.get("product"),
                "version": p.get("version"),
            }
            if p.get("extrainfo"):
                entry["extrainfo"] = p["extrainfo"]
            if p.get("tunnel"):
                entry["tunnel"] = p["tunnel"]
            if p.get("guess"):
                entry["service_is_a_guess_from_the_port_number"] = True
            scripts = p.get("scripts") or {}
            if scripts and script_chars:
                entry["scripts"] = {
                    k: (v[:script_chars] + "..." if len(v) > script_chars else v)
                    for k, v in scripts.items()
                }
            out["services"].append(entry)
    return out


def compact_for_model(tool_name: str, parsed: dict, budget: int = MODEL_PAYLOAD_BUDGET) -> dict:
    """
    Shrink a parsed result to what the model needs, keeping every ITEM and
    degrading only per-item detail until it fits the budget.

    This exists because structuring the output was not, by itself, enough.
    A host with 25 open services produces a parsed nmap object of ~6500
    characters once NSE script output is included, so a naive cut would still
    silently drop the last few ports - the exact defect the release set out
    to fix, just at a different size.

    So the degradation is ordered by what costs least to lose: full script
    output, then abbreviated script output, then no script output at all.
    A port is never dropped. If even the barest rendering exceeds the budget
    the full list still goes through, on the grounds that a complete port
    list is the one thing the model cannot reason without - and `scanned`
    plus `open_ports` is what the coverage gate checks against.

    The full untrimmed result always reaches the report, so nothing is lost
    to the operator - only to the prompt.
    """
    if not parsed or parsed.get("parse_error"):
        return parsed

    if tool_name == "run_nmap":
        for script_chars in (MAX_SCRIPT_CHARS, 80, None):
            view = _nmap_view(parsed, script_chars)
            if len(json.dumps(view, default=str)) <= budget:
                break
        else:
            view = _nmap_view(parsed, None)

        # Say so explicitly when a scan found nothing. An empty list arriving
        # as an absence is indistinguishable from a broken scan, and a live
        # session responded to three of them by re-running the same scan three
        # times. Naming the result gives the model something to reason about
        # instead of a hole to fill with retries.
        if parsed.get("parse_warning"):
            # Checked first: an unreadable run also has no open ports, and
            # calling it a successful empty scan is the opposite of the truth.
            view["parse_warning"] = parsed["parse_warning"]
            view["result"] = parsed["parse_warning"]
        elif not view["open_ports"]:
            view["result"] = (
                "SCAN COMPLETED SUCCESSFULLY AND FOUND NO OPEN PORTS. This is a "
                "real result, not an error, and re-running the same scan will "
                "return it again. Either the host has nothing listening on those "
                "ports, or it is unreachable from here - a VPN that is down looks "
                "exactly like a host with no services. Do not retry the same scan; "
                "try a different port range once, or report the finding."
            )
        return view

    if tool_name in {"run_ffuf", "run_gobuster"}:
        results = parsed.get("results", [])
        view = None
        for cap in (500, 200, 50):
            candidate = {
                "count": parsed.get("count", len(results)),
                "results": results[:cap],
                "truncated": len(results) > cap,
            }
            if len(json.dumps(candidate, default=str)) <= budget:
                view = candidate
                break
        if view is None:
            view = {"count": parsed.get("count", len(results)),
                    "results": results[:50], "truncated": True}

        # Every note comes from annotate_fuzz_result, the same function that
        # feeds the console. This block used to carry its own copies of the
        # partial and empty notes, and its empty branch ran last, so it
        # overwrote whatever the parser had attached: v0.5.9's format-change
        # warning reached the console and the model was told "found NO paths"
        # instead. Precedence lives in one place now: warning, then partial,
        # then empty (mode-aware).
        annotated = annotate_fuzz_result(dict(parsed))
        if annotated.get("result"):
            view["result"] = annotated["result"]
        if parsed.get("partial"):
            view["partial"] = True
        for key in ("parse_warning", "mode", "calibration_filters", "same_answer"):
            if parsed.get(key):
                view[key] = parsed[key]
        return view

    if tool_name == "run_dns_enum":
        view = {
            "axfr_succeeded": parsed.get("axfr_succeeded"),
            "axfr_refused": parsed.get("axfr_refused", False),
            "statuses": parsed.get("statuses", []),
            "unreachable": parsed.get("unreachable", []),
            "hostnames": parsed.get("hostnames", [])[:100],
            "records": parsed.get("records", [])[:100],
        }
        if parsed.get("domain_services"):
            view["domain_services"] = parsed["domain_services"]
            view["domain_services_note"] = ("From SRV records: who runs the domain. A host here "
                                            "that is not the target is not on the allowlist.")
        if parsed.get("axfr_refused"):
            # Said plainly, because the model previously had to infer the
            # outcome from a record list that mixed every query together.
            view["result"] = (
                "The zone transfer was REFUSED. Any records listed here came "
                "from ordinary record lookups, not from a transfer, and are "
                "what any client can ask for. Do not report a zone transfer as "
                "a finding."
            )
        # This view is a whitelist, so a key not named here never reaches the
        # model. That is how the format-change warning would have been lost.
        if parsed.get("parse_warning"):
            view["parse_warning"] = parsed["parse_warning"]
            view["result"] = parsed["parse_warning"]
        return view

    if tool_name == "run_smb_enum":
        return _smb_view(parsed)
    if tool_name == "run_ldap_enum":
        return _ldap_view(parsed)

    return parsed


def _smb_view(parsed: dict) -> dict:
    """
    What the model sees of an anonymous SMB run.

    v0.7.0 passed the parser's dict through untouched, and the live model read
    `anonymous_login: true` as a weakness: "the anonymous SMB door is cracked
    ... modern hardened DCs typically reject this outright". smbclient prints
    "Anonymous login successful" when the null SESSION SETUP succeeds; what
    that session may read is a separate control, and on that box it read
    nothing. The field is renamed here and the outcome stated in words, the
    same fix v0.6.2 made for the zone transfer.
    """
    view = {
        "session_setup_accepted": bool(parsed.get("anonymous_login")),
        "shares": parsed.get("shares", [])[:100],
        **ad.with_notes_first(parsed.get("users", [])),
        "groups": parsed.get("groups", [])[:100],
        "denied": parsed.get("denied", []),
        "unreachable": parsed.get("unreachable", []),
        "listing_restricted": bool(parsed.get("listing_restricted")),
        "server": parsed.get("server") or {},
    }
    if parsed.get("password_policy"):
        view["password_policy"] = parsed["password_policy"]
    got_data = view["shares"] or view["user_count"] or view["groups"]
    if not got_data and (view["listing_restricted"] or view["denied"]):
        view["result"] = (
            "Anonymous enumeration was REFUSED. The server accepted a null "
            "session setup and then returned nothing: the share table was empty "
            "and the domain queries were denied. An accepted session setup with "
            "nothing readable behind it is the expected behaviour of a "
            "restricted Windows host, not a partial weakness. Do not report "
            "the anonymous login itself as a finding."
        )
    elif got_data:
        view["result"] = (
            "Anonymous enumeration RETURNED DATA. Every share, user and group "
            "listed here was readable without credentials."
        )
    return view


def _ldap_view(parsed: dict) -> dict:
    """What the model sees of an anonymous LDAP run, with the outcome in words."""
    root = parsed.get("root_dse") or {}
    view = {
        "default_naming_context": (root.get("defaultNamingContext") or [""])[0],
        "dns_host_name": parsed.get("dns_host_name", ""),
        "naming_contexts": parsed.get("naming_contexts", [])[:20],
        "searched": bool(parsed.get("searched")),
        "bind_required": parsed.get("bind_required", []),
        "entries": [] if parsed.get("users") or parsed.get("computers")
        else parsed.get("entries", [])[:50],
        "hostnames": parsed.get("hostnames", [])[:20],
    }
    if parsed.get("functional_level"):
        view["domain_functional_level"] = parsed["functional_level"]
    if parsed.get("users"):
        view.update(ad.with_notes_first(parsed["users"]))
    if parsed.get("computers"):
        view["computers"] = parsed["computers"][:60]
    if parsed.get("limited"):
        view["cut_short"] = ("the server or the request limit ended the search early, so there "
                             "are more objects than these")
    # Target-supplied text about to be quoted inside an instruction, so it is
    # only quoted if it is shaped like a DN; anything else is dropped.
    try:
        from safety import validate_ldap_base_dn
        view["default_naming_context"] = (
            validate_ldap_base_dn(view["default_naming_context"])
            if view["default_naming_context"] else "")
    except Exception:  # noqa: BLE001
        view["default_naming_context"] = ""
    if not view["searched"]:
        # The live model said "an anonymous search under the default naming
        # context returned zero entries" after a call that never searched.
        dn = view["default_naming_context"]
        view["result"] = (
            "Only the rootDSE was read. NO directory search was sent, so this "
            "says nothing about whether anonymous search is allowed. To test "
            "it, call run_ldap_enum again with base_dn set to "
            + (f"'{dn}'." if dn else "the defaultNamingContext.")
        )
    elif view["bind_required"] and not view["entries"]:
        view["result"] = (
            "The directory searches were REFUSED: the server requires a bind. "
            "Zero entries is the refusal, not an empty directory."
        )
    elif parsed.get("nothing_visible"):
        view["entries"] = view["entries"][:5]
        view["result"] = (
            "The search was accepted and showed NO users or computers. Active Directory "
            "hides what a stranger may not read and still reports success, so this is a "
            "restricted directory, not an empty one. Do not report it as open.")
    elif view["entries"] or parsed.get("users") or parsed.get("computers"):
        view["result"] = (
            "The directory ANSWERED an anonymous search. Every entry listed "
            "here was readable without credentials."
        )
    return view


def parse_ffuf_json(json_text: str) -> dict:
    """
    Parse `ffuf -of json` output into:

        {"results": [{"input", "status", "length", "words", "lines", "url",
                      "host", "redirect"?, "content_type"?}],
         "count": int,
         "mode": "dir" | "vhost",
         "calibration_filters": {...}?}

    ffuf's JSON nests the fuzzed value under `input` keyed by the wordlist
    keyword (FUZZ), so it is flattened to a plain string here.

    The mode is read from ffuf's own config block rather than passed in: in
    vhost mode FUZZ sits in a header and not in the URL. It matters because
    an empty vhost fuzz is ordinary, while an empty directory fuzz is not, and
    the two need different notes.
    """
    out = {"results": [], "count": 0, "mode": "dir"}
    text = (json_text or "").strip()
    if not text:
        return {**out, "parse_error": "empty ffuf output"}
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as e:
        return {**out, "parse_error": f"ffuf JSON did not parse: {e}"}
    if not isinstance(data, dict):
        return {**out, "parse_error": "ffuf JSON was not an object"}

    cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
    headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
    if "FUZZ" not in str(cfg.get("url", "")) and any("FUZZ" in str(v) for v in headers.values()):
        out["mode"] = "vhost"
    # With -ac, ffuf learns what the default response looks like and filters
    # it. Reporting the learned filter explains an empty vhost result: every
    # candidate came back as that default page.
    filters = ((cfg.get("matchers") or {}).get("Filters") or {}) if isinstance(cfg.get("matchers"), dict) else {}
    learned = {k: v.get("value") for k, v in filters.items() if isinstance(v, dict) and v.get("value")}
    if learned:
        out["calibration_filters"] = learned

    unreadable = 0
    if "results" not in data:
        # ffuf 2.1.0 writes "results": [] on a run that matched nothing, so a
        # document without the key at all is a different format, not an
        # empty scan.
        out["parse_warning"] = (
            "ffuf's JSON has no 'results' key - its output format has probably "
            "changed. This is NOT an empty scan: whatever ffuf found is missing "
            "from these results. Check the raw output in the report."
        )
        return annotate_fuzz_result(out)

    for r in data.get("results") or []:
        if not isinstance(r, dict) or r.get("status") is None or r.get("input") is None:
            unreadable += 1
            continue
        raw_input = r.get("input")
        if isinstance(raw_input, dict):
            value = raw_input.get("FUZZ") or next(
                (v for k, v in raw_input.items() if k != "FFUFHASH"), None)
        else:
            value = raw_input
        entry = {
            "input": value,
            "status": r.get("status"),
            "length": r.get("length"),
            "words": r.get("words"),
            "lines": r.get("lines"),
            "url": r.get("url"),
            "host": r.get("host"),
        }
        # Same key as gobuster uses. Where a 301 goes is often the finding:
        # /admin -> /admin/ is a directory, /admin -> /login is a wall.
        if r.get("redirectlocation"):
            entry["redirect"] = r["redirectlocation"]
        if r.get("content-type"):
            entry["content_type"] = r["content-type"]
        out["results"].append(entry)

    out["count"] = len(out["results"])
    if unreadable:
        out["unreadable_lines"] = unreadable
        out["parse_warning"] = (
            f"{unreadable} ffuf result(s) were missing a status or input and "
            f"could not be read - ffuf's output format has probably changed. "
            f"Those results are MISSING from this list, so do not treat it as "
            f"a complete scan. Check the raw output in the report."
        )
    return annotate_fuzz_result(out)


# gobuster 3.8.2 prints the bare word, not a path:
#     admin   (Status: 301) [Size: 236] [--> http://host/admin/]
# The leading slash this pattern used to require is not there, so every line
# failed to match and a scan that found forty paths was reported as finding
# none. That went unnoticed for eight releases because the test fixture was
# written from the same wrong assumption as the parser.
#
# Both forms are accepted now, and the redirect target is captured, because it
# says where a 301 actually goes. (A comment here used to claim ffuf does not
# supply one. It does, as `redirectlocation`; parse_ffuf_json keeps it too.)
_GOBUSTER_LINE = re.compile(
    r"^(?P<path>/?[^\s(]+)\s+\(Status:\s*(?P<status>\d{3})\)"
    r"(?:\s*\[Size:\s*(?P<size>\d+)\])?"
    r"(?:\s*\[-->\s*(?P<redirect>[^\]]+)\])?"
)


EMPTY_SCAN_NOTE = (
    "This scan found NO paths at all. On a web server that is serving pages "
    "that is unusual, and it is more often a problem with the scan or the "
    "target than an empty site. The most common cause on a lab platform is "
    "that THE MACHINE HAS EXPIRED OR IS DYING - they degrade before they stop, "
    "so requests slow and then fail while the box still looks reachable. Use "
    "fetch_page on / to check whether the site responds at all; if it does "
    "not, the target needs redeploying and nothing else here is meaningful. "
    "If the site IS up, read it and follow what it tells you: fetch_page on / "
    "and /robots.txt, then request the paths its content, comments or "
    "technology stack imply - on a WordPress site, /wp-login.php and similar, "
    "asked for directly rather than brute-forced. Do not simply re-run the "
    "same scan."
)

EMPTY_VHOST_NOTE = (
    "No virtual hosts found. For a vhost fuzz that is a normal result, not a "
    "fault: most machines serve a single site, and autocalibration filtered "
    "out every candidate that came back as the server's default page (see "
    "calibration_filters). It is not a sign the target is down. Do not re-run "
    "the same wordlist; continue with the site that is already known."
)


PARTIAL_SCAN_NOTE = (
    "PARTIAL: the scan hit its time limit and these are the paths it reached, "
    "not the complete set - MISSING DOES NOT MEAN ABSENT. Wordlists are "
    "alphabetical, so anything late in the alphabet was probably never tried; "
    "a scan cut off at 'f' says nothing about wp-login.php. A healthy lab box "
    "completes this wordlist in about 100 seconds, so hitting the limit "
    "suggests the target has slowed down - on THM/HTB that usually means the "
    "machine is expiring. Check it is still up before drawing conclusions, and "
    "prefer fetching specific paths you have reason to suspect over re-running "
    "the sweep."
)


# A site that answers "found" to every address, or stops answering halfway,
# makes a wordlist scan say things that are not true. See judge_fuzz_result.
SAME_ANSWER_MIN = 30          # fewer hits than this could all be real
SAME_ANSWER_SHARE = 0.4       # of the words that got an answer
LOST_SHARE = 0.05


def judge_fuzz_result(parsed: dict, stderr: str = "") -> dict:
    """
    Check a directory or vhost fuzz against how the server behaved.

    Sandbox round three (v1.6.6): against a site that returns the same 200
    page for any address, ffuf listed all 305 words as real paths and the gate
    passed it. Against one that dropped a quarter of the connections, or
    refused after 50 requests, a partly tried wordlist was called complete.

    - Refusals (429, 503) are taken out of the results and make it partial.
    - More than 5% failed requests makes it partial.
    - If a large share of the words "exist" and 80% of those are the same
      page, that page is removed and what differs is kept. If they are not
      the same page, nothing can be told apart and none of it is kept.
    """
    if not isinstance(parsed, dict) or parsed.get("parse_error") or parsed.get("parse_warning"):
        return parsed
    done = re.findall(r"Progress: \[(\d{1,9})/(\d{1,9})\]", stderr or "")
    lost = re.findall(r"Errors: (\d{1,9})", stderr or "")
    sent, lost = int(done[-1][0]) if done else 0, int(lost[-1]) if lost else 0
    vhost = parsed.get("mode") == "vhost"
    reasons = []

    results = parsed.get("results") or []
    kept = [r for r in results if r.get("status") not in (429, 503)]
    limited = len(results) - len(kept)
    if limited > max(3, LOST_SHARE * sent):
        reasons.append(f"the server refused {limited} of {sent or 'the'} requests "
                       f"(429 or 503, too many requests)")
    if sent and lost > LOST_SHARE * sent:
        reasons.append(f"{lost} of {sent} requests failed")

    answered = max(sent - limited - lost, 0)
    if not vhost and len(kept) >= SAME_ANSWER_MIN and len(kept) >= SAME_ANSWER_SHARE * answered:
        best = None
        for keys in (("status", "length"), ("status", "words", "lines")):
            seen = Counter(tuple(r.get(k) for k in keys) for r in kept)
            page, n = seen.most_common(1)[0]
            if best is None or n > best[2]:
                best = (keys, page, n)
        keys, page, n = best
        if n >= 0.8 * len(kept):
            # status and length identify it unless the page echoes the address
            kept = [r for r in kept if tuple(r.get(k) for k in keys) != page]
            what = ", ".join(f"{k} {v}" for k, v in zip(keys, page, strict=True))
            parsed["same_answer"] = (
                f"The server gives the same page ({what}) for addresses that do not exist: "
                f"{n} of {answered} words got it. Those were removed as not real. "
                f"{len(kept)} result(s) differ from it and are listed. A real page that "
                f"looks exactly like that one would be missed.")
        else:
            parsed["parse_warning"] = (
                f"The server says 'found' to almost anything ({len(kept)} of {answered} words) "
                f"with different content each time, so real paths cannot be told from made-up "
                f"ones and none are listed. Read the site and request the paths it mentions.")
            kept = []
    if limited or len(kept) != len(results):
        parsed["results"], parsed["count"] = kept, len(kept)
    if reasons:
        parsed["partial"] = True
        parsed["partial_reason"] = (
            f"PARTIAL: {' and '.join(reasons)}, so part of the wordlist was never really "
            f"tried. MISSING DOES NOT MEAN ABSENT. The target may be overloaded, limiting "
            f"requests or expiring; check it still answers before drawing conclusions.")
    return annotate_fuzz_result(parsed)


# Ports that share one identical banner in bulk are a decoy (portspoof, some
# honeypots). Windows really does open many identical RPC endpoints. Ports that
# say nothing are only a decoy in far greater numbers: a domain controller has
# more than 25 real ones, and a slow scan can leave all of them unnamed.
DECOY_MIN = 25
SILENT_DECOY_MIN = 100
USUAL_PORTS = {21, 22, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 636,
                993, 995, 1433, 2049, 3306, 3389, 5432, 5985, 6379, 8000, 8080, 8443}


def fold_decoys(parsed: dict) -> dict:
    """
    Take ports that all give the same answer out of a scan, and say so. Each
    one would otherwise be a line on the console, tokens on every later turn
    and a gate check of its own. Well-known ports are kept either way.
    """
    ports = [p for h in parsed.get("hosts") or [] for p in h.get("ports") or []
             if p.get("state") == "open"]

    def face(p):
        if p.get("guess") or not p.get("product"):
            return ("?", "", "")
        return (p.get("service"), p.get("product"), p.get("version"))
    many = {f for f, n in Counter(face(p) for p in ports).items()
            if n >= (SILENT_DECOY_MIN if f[0] == "?" else DECOY_MIN) and f[0] not in ("msrpc", "ncacn_http")}
    drop = {p["port"] for p in ports if face(p) in many and p["port"] not in USUAL_PORTS}
    if not drop:
        return parsed
    for h in parsed["hosts"]:
        h["ports"] = [p for p in h.get("ports") or [] if p["port"] not in drop]
    parsed["open_ports"] = [p for p in parsed.get("open_ports") or [] if p not in drop]
    parsed["decoy_count"] = len(drop)
    note = (f"{len(drop)} open ports ({min(drop)} to {max(drop)}) all gave the same answer or "
            f"none, which looks like a decoy; they are left out, so check there by hand if "
            f"nothing else leads anywhere")
    parsed["scope_note"] = "; ".join(x for x in (parsed.get("scope_note"), note) if x)
    return parsed


def annotate_fuzz_result(parsed: dict) -> dict:
    """
    Attach the empty/partial note at PARSE time rather than during compaction.

    It used to be added only in `compact_for_model`, which meant the model saw
    it and the operator did not: `console.highlights` is handed the raw parsed
    dict, so an empty scan printed nothing at all and looked like a crash. Any
    note that explains a result belongs with the result.
    """
    if not isinstance(parsed, dict) or parsed.get("parse_error"):
        return parsed
    if parsed.get("parse_warning"):
        # A parse failure is a different problem from an empty target, and
        # saying "the site may be empty" when the truth is "I could not read
        # the output" would send the reader in exactly the wrong direction.
        parsed["result"] = parsed["parse_warning"]
    elif parsed.get("partial"):
        parsed["result"] = parsed.get("partial_reason") or PARTIAL_SCAN_NOTE
    elif parsed.get("same_answer"):
        parsed["result"] = parsed["same_answer"]
    elif not parsed.get("results"):
        # An empty vhost fuzz is the common case, not a warning sign, and the
        # directory note (paths, dying machines, WordPress logins) is wrong
        # for it in every sentence.
        parsed["result"] = (EMPTY_VHOST_NOTE if parsed.get("mode") == "vhost"
                            else EMPTY_SCAN_NOTE)
    return parsed


# A line that is clearly a gobuster result, whatever its exact shape. Used only
# to detect that the format has moved: if lines look like results but the real
# pattern cannot read them, the parser is out of date and must say so rather
# than report an empty scan.
_GOBUSTER_RESULTISH = re.compile(r"\(Status:\s*\d{3}\)")


def parse_gobuster(text: str) -> dict:
    """
    Parse gobuster's line output. It has no JSON mode worth using, but the
    format is simple and stable: `/admin (Status: 301) [Size: 240]`.
    """
    out = {"results": [], "count": 0}
    unreadable = 0
    # gobuster 3.6, which Ubuntu ships, erases its progress line with "\x1b[2K"
    # and prints the result on the same line even when it isn't writing to a
    # terminal. The code ended up inside every path, so nothing matched later.
    text = _ANSI.sub("", text or "")
    for line in text.splitlines():
        stripped = line.strip()
        m = _GOBUSTER_LINE.match(stripped)
        if not m:
            # Distinguish "not a result line" from "a result line I cannot
            # read". The second means gobuster's format has changed under us,
            # which is exactly how this parser silently returned nothing for
            # eight releases. Counting it makes the next change visible on the
            # first run instead of never.
            if _GOBUSTER_RESULTISH.search(stripped):
                unreadable += 1
            continue
        path = m.group("path")
        entry = {
            "path": path if path.startswith("/") else "/" + path,
            "status": int(m.group("status")),
            "size": int(m.group("size")) if m.group("size") else None,
        }
        if m.group("redirect"):
            entry["redirect"] = m.group("redirect").strip()
        out["results"].append(entry)
    # Broader safety net: a format change that drops the "(Status:" marker
    # entirely would slip past the check above and still look like an empty
    # scan. A tool that printed plenty of output and yielded zero results is
    # suspicious whatever the format, so count the lines that are neither
    # blank nor recognisable banner furniture.
    if not out["results"] and not unreadable:
        substantive = [
            ln for ln in (text or "").splitlines()
            if ln.strip()
            and set(ln.strip()) != {"="}          # separator rule, not content
            and not ln.lstrip().startswith(("[+]", "Progress:", "[ERROR]"))
            and "gobuster" not in ln.lower()
            and not ln.strip().startswith(("Starting", "Finished", "by "))
        ]
        if len(substantive) >= 3:
            unreadable = len(substantive)

    out["count"] = len(out["results"])
    if unreadable:
        out["unreadable_lines"] = unreadable
        out["parse_warning"] = (
            f"{unreadable} line(s) of gobuster output look like results but "
            f"could not be read by this parser - its output format has probably "
            f"changed. The paths in those lines are MISSING from these results, "
            f"so do not treat this as a complete scan. Check the raw output in "
            f"the report, and request specific paths with fetch_page instead of "
            f"trusting this list."
        )
    return annotate_fuzz_result(out)


def parse_whatweb_json(json_text: str) -> dict:
    """
    Parse `whatweb --log-json` output into a flat plugin summary. whatweb
    emits one JSON object per target, sometimes as a list, sometimes as
    newline-delimited objects depending on version - both are handled.
    """
    out = {"targets": [], "plugins": {}}
    text = (json_text or "").strip()
    if not text:
        return {**out, "parse_error": "empty whatweb output"}

    objs = []
    try:
        data = json.loads(text)
        objs = data if isinstance(data, list) else [data]
    except (ValueError, RecursionError):
        for line in text.splitlines():
            line = line.strip().rstrip(",")
            if not line or line in "[]":
                continue
            try:
                objs.append(json.loads(line))
            except (ValueError, RecursionError):
                continue
        if not objs:
            return {**out, "parse_error": "whatweb JSON did not parse"}

    for obj in objs:
        if not isinstance(obj, dict):
            continue
        out["targets"].append(
            {
                "target": obj.get("target"),
                "status": obj.get("http_status"),
            }
        )
        for name, entries in (obj.get("plugins") or {}).items():
            values = []
            if isinstance(entries, dict):
                for key in ("string", "version", "module", "account"):
                    v = entries.get(key)
                    if isinstance(v, list):
                        values.extend(str(x) for x in v)
                    elif v:
                        values.append(str(v))
            existing = out["plugins"].setdefault(name, [])
            for v in values:
                if v not in existing:
                    existing.append(v)

    # whatweb 0.6.4 always reports at least IP and HTTPServer for a target it
    # reached, so objects that parse but carry no `plugins` mapping mean the
    # log format has moved, not that the site has no fingerprint.
    readable = [o for o in objs if isinstance(o, dict)]
    if readable and not any(isinstance(o.get("plugins"), dict) for o in readable):
        out["parse_warning"] = (
            f"whatweb returned {len(readable)} target object(s) but none had a "
            f"'plugins' section this parser could read - whatweb's log format "
            f"has probably changed. The fingerprint is MISSING, not empty; "
            f"check the raw output in the report."
        )
    return out


_DIG_ANSWER = re.compile(
    r"^(?P<name>\S+)\.\s+\d+\s+IN\s+(?P<type>[A-Z]+)\s+(?P<data>.+)$", re.MULTILINE
)
# run_dns_enum runs six separate queries and joins their output with these
# labels. Without splitting on them, every record from every query looks like
# it came from the same place - which is how a refused zone transfer was
# reported as a successful one.
_DIG_SECTION = re.compile(r"^### (.+)$", re.MULTILINE)
# dig 9.20 prints this and exits 0 when a transfer is refused or fails.
_AXFR_FAILED = re.compile(r"^; Transfer failed\.|^; Transfer unsuccessful", re.MULTILINE)
_DIG_UNREACHABLE = re.compile(
    r"no servers could be reached|communications error to", re.IGNORECASE)
# ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 13872"
_DIG_STATUS = re.compile(r"->>HEADER<<-.*?\bstatus:\s*([A-Z]+)")
# ";; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1"
_DIG_ANSWER_COUNT = re.compile(r"^;; flags:.*?\bANSWER:\s*(\d+)", re.MULTILINE)
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# One or more labels. Single-label names (localhost, ip-10-10-1-1) are kept so
# the coverage gate can report them as infrastructure and skip them visibly.
_DNS_NAME = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_\-]*[A-Za-z0-9])?)*$")

# Which token of a record's data is a hostname. A and AAAA data are addresses
# and TXT data is free text, so they are absent on purpose. SOA data is
# "mname rname serial ...", and the rname is a mailbox written with a dot for
# the @ (root.box.htb means root@box.htb), so only the first token counts.
_HOSTNAME_IN_DATA = {"NS": 0, "CNAME": 0, "PTR": 0, "DNAME": 0, "SOA": 0, "MX": -1, "SRV": -1}


# Paths whose 403 is the web server's own default deny rule rather than
# anything about this target. Apache ships `<Files ".ht*">` deny-all, so every
# wordlist entry beginning .ht produces a 403 on every Apache host in the
# world. Moved here from console.py in v1.0.2: the console hid them, but the
# surface, the change-since-last-session list and the findings envelope did
# not, and a live run put about a hundred of them into the envelope as
# validated `web_path_found` findings.
SERVER_DEFAULT_DENY = (".ht",)
LOW_INTEREST_PATHS = ("server-status", "server-info")


def is_server_default(name, status) -> bool:
    """True for a 403 that every server of this type returns regardless of target."""
    # Saved snapshots keep the status as text ("403"), live results as an int.
    if str(status).strip() != "403":
        return False
    # The last segment decides: /admin/.htaccess is as much the server's own
    # rule as /.htaccess, now that subdirectory results carry their directory.
    leaf = str(name or "").strip().strip("/").rsplit("/", 1)[-1].lower()
    if leaf.startswith(SERVER_DEFAULT_DENY):
        return True
    return any(leaf.startswith(p) for p in LOW_INTEREST_PATHS)


def rebase_fuzz_results(parsed: dict, base: str) -> dict:
    """
    Put a subdirectory scan's results under the directory it scanned.

    gobuster and ffuf report what they found relative to the URL they were
    given, so a scan of /backup reports `index.html`, not `/backup/index.html`.
    Since v0.5.0 added the `path` argument, every consumer read those as
    site-root paths: the attack surface, the change-since-last-session list
    and the findings envelope all recorded `/index.html`, and on a live run
    the model, shown `index.html` under a scan of /backup, went looking for
    `/admin/index.html` instead. Rewritten once here, at the source, so every
    consumer sees the full path. A root scan (empty base) is left alone.
    """
    base = (base or "").rstrip("/")
    if not base or not isinstance(parsed, dict):
        return parsed
    parsed["base"] = base
    for r in parsed.get("results") or []:
        if not isinstance(r, dict):
            continue
        key = "input" if "input" in r else "path"
        name = r.get(key)
        if not isinstance(name, str):
            continue
        tail = name.strip().lstrip("/")
        r[key] = f"{base}/{tail}"
    return parsed


_HOST_IN_TEXT = re.compile(r"(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,6}[a-z]{2,24})(?![\w-])",
                           re.IGNORECASE)
_ENDPOINT = re.compile(r"""["'`](/[A-Za-z0-9_][A-Za-z0-9_./{}:-]{1,120})(?:\?[^"'`\s]{0,80})?["'`]""")
LAB_SUFFIXES = (".htb", ".thm", ".local", ".lab", ".internal", ".lan", ".corp", ".vl")


def hostnames_in(text: str, limit: int = 20) -> list:
    """
    Hostnames written in a page or its headers, lab-style endings only. A real
    page also names a dozen CDNs, and none of those is a site on this box.
    """
    found = []
    for m in _HOST_IN_TEXT.finditer(re.sub(r"(?i)%(?=2f|3a|40|22|27|3d)..", " ", text or "")):
        name = m.group(1).lower()
        if name.endswith(LAB_SUFFIXES) and is_vhost_candidate(name) and name not in found:
            found.append(name)
            if len(found) >= limit:
                break
    return found


def endpoints_in(text: str, limit: int = 40) -> list:
    """Paths quoted in a script or page: the API calls a site makes."""
    return list(dict.fromkeys(m.group(1) for m in _ENDPOINT.finditer(text or "")))[:limit]


def parse_snmp_system(text: str, oids: dict) -> dict:
    out = {"answered": False, "community": "public"}
    current = None
    for line in (text or "").splitlines():
        oid, _, value = line.strip().lstrip(".").partition(" ")
        if oid in oids:
            current = oids[oid]
            if value.lower().startswith("no such"):
                current = None
                out["answered"] = True
                continue
            out[current], out["answered"] = value.strip().strip('"')[:300], True
        elif current:            # a description may run over several lines
            out[current] = f"{out[current]} {line.strip()}"[:300]
    if not out["answered"]:
        out["result"] = ("No answer to the community string 'public' on UDP 161. That is "
                         "closed, filtered or a different community string; UDP cannot tell "
                         "these apart, so do not report SNMP as not running.")
    return out


def is_vhost_candidate(name: str) -> bool:
    """
    True if `name` could be a virtual host: a DNS name that is not an IP
    address written as a hostname and not a reverse-lookup name.

    An IP address is never a vhost, and a name under in-addr.arpa or ip6.arpa
    exists only to map an address back to a name. Before v0.5.11 both reached
    the coverage gate as hostnames, where each produced a vhost check that no
    amount of fuzzing could satisfy.
    """
    name = (name or "").strip().rstrip(".").lower()
    if not name or _IPV4.match(name) or ":" in name:
        return False
    # DNS limits, which also bound what a tampered state file or an odd tool
    # response can put in front of the model: 253 characters overall and 63
    # per label. Without these a 500-character string of letters was a valid
    # "hostname" and became a vhost-fuzzing target.
    if len(name) > 253:
        return False
    if any(len(label) > 63 for label in name.split(".")):
        return False
    if name.endswith((".in-addr.arpa", ".ip6.arpa")):
        return False
    if any(label.startswith("_") for label in name.split(".")):
        return False             # _ldap._tcp.corp.local is a service record
    return bool(_DNS_NAME.match(name))


def split_dig_sections(text: str) -> list:
    """
    Split run_dns_enum's combined output into (label, body) pairs.

    Returns a single ("", text) pair when there are no `### ` markers, which
    is what a lone dig invocation looks like.
    """
    text = text or ""
    marks = list(_DIG_SECTION.finditer(text))
    if not marks:
        return [("", text)]
    out = []
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        out.append((m.group(1).strip(), text[m.end():end]))
    return out


def _axfr_body(text: str) -> str:
    """
    Just the zone-transfer query's own output.

    This is the whole fix for the defect below: the AXFR verdict must come from
    the AXFR query and nothing else. Returns "" when a labelled run contains no
    AXFR section, so "no transfer was attempted" can never read as success.
    """
    sections = split_dig_sections(text)
    if len(sections) == 1 and not sections[0][0]:
        return sections[0][1]          # a single unlabelled dig run
    for label, body in sections:
        if "axfr" in label.lower() or "zone transfer" in label.lower():
            return body
    return ""


def parse_dig(text: str) -> dict:
    """
    Pull answer records out of dig output, and flag whether a zone transfer
    appears to have succeeded - an AXFR that returns SOA plus records is a
    high-value finding the surface model should know about.

        {"records": [{"name", "type", "data"}],
         "hostnames": [str],          # only names that could be vhosts
         "statuses": [str],           # NOERROR / NXDOMAIN / REFUSED / NOTIMP ...
         "axfr_succeeded": bool,
         "axfr_refused": bool}

    `text` may hold several dig runs joined together, which is what
    run_dns_enum passes in, so statuses is a list with one entry per query
    that got a response header.
    """
    text = text or ""
    out = {"records": [], "hostnames": [], "statuses": [],
           "axfr_succeeded": False, "axfr_refused": False}

    for m in _DIG_ANSWER.finditer(text):
        rec = {
            "name": m.group("name"),
            "type": m.group("type"),
            "data": m.group("data").strip(),
        }
        if rec in out["records"]:
            continue             # six queries often repeat one SOA
        out["records"].append(rec)
        if rec["type"] == "SRV" and len(rec["data"].split()) == 4:
            _, _, port, host = rec["data"].split()
            role = rec["name"].split(".")[0].lstrip("_")
            out.setdefault("domain_services", {}).setdefault(role, []).append(
                f"{host.rstrip('.').lower()}:{port}")
        candidates = [rec["name"]]
        idx = _HOSTNAME_IN_DATA.get(rec["type"])
        if idx is not None:
            tokens = rec["data"].split()
            if tokens:
                candidates.append(tokens[idx])
        for candidate in candidates:
            if is_vhost_candidate(candidate):
                host = candidate.rstrip(".")
                if host not in out["hostnames"]:
                    out["hostnames"].append(host)

    out["statuses"] = _DIG_STATUS.findall(text)

    # --- zone transfer, judged ONLY on the zone-transfer query ---------------
    #
    # This used to be `"SOA" in types and len(types) > 1` over the WHOLE text.
    # run_dns_enum joins six queries together, and on a live domain controller
    # the MX and TXT lookups each returned an SOA in their authority section
    # while the NS lookup returned an NS. That satisfied the test, so a zone
    # transfer that had plainly answered "; Transfer failed." was reported as
    # having succeeded, and the session's headline finding was fabricated.
    #
    # Counting SOAs twice would not have saved it either: there were two, from
    # two different queries. Only scoping the question to the AXFR query does.
    axfr = _axfr_body(text)
    out["axfr_refused"] = bool(_AXFR_FAILED.search(axfr))
    # A real transfer opens and closes the zone with the SOA, so the SOA
    # appears at least twice inside that one query's output.
    soa_in_axfr = sum(
        1 for m in _DIG_ANSWER.finditer(axfr) if m.group("type") == "SOA"
    )
    out["axfr_succeeded"] = soa_in_axfr >= 2 and not out["axfr_refused"]

    # Belt and braces. These two cannot both be true, and the pair being
    # contradictory was sitting in the output with nothing to notice it.
    if out["axfr_succeeded"] and out["axfr_refused"]:        # pragma: no cover
        out["axfr_succeeded"] = False

    # A query that never reached the server is not a query that found nothing.
    out["unreachable"] = [
        label or "dig"
        for label, body in split_dig_sections(text)
        if _DIG_UNREACHABLE.search(body)
    ]

    # Format-change check. dig's header states how many answers it received,
    # so if the header says there were answers and none could be read, the
    # answer layout has moved and the result is not "no records".
    announced = sum(int(n) for n in _DIG_ANSWER_COUNT.findall(text))
    if announced and not out["records"]:
        out["parse_warning"] = (
            f"dig reported {announced} answer record(s) but this parser could "
            f"read none of them - dig's output format has probably changed. "
            f"The records are MISSING from these results; read the raw output "
            f"in the report instead of treating this as an empty lookup."
        )
    return out


# --------------------------------------------------------------------------- #
# human-readable rendering
# --------------------------------------------------------------------------- #
def render_markdown(tool_name: str, parsed: dict) -> str:
    """
    Render a parsed result as a readable Markdown table for the report.

    v0.4.0 switched nmap to `-oX -`, which made stdout XML. The report writes
    stdout verbatim, so the study artifact - the thing `architecture.md` calls
    the deliverable - started showing raw XML where it used to show nmap's
    readable table. Structuring the output for the model must not cost the
    operator legibility.

    Returns an empty string when there is nothing worth rendering, in which
    case the caller falls back to raw output.
    """
    if not parsed or parsed.get("parse_error"):
        return ""

    if tool_name == "run_nmap":
        rows = []
        for host in parsed.get("hosts", []):
            for p in host.get("ports", []):
                if p.get("state") != "open":
                    continue
                svc = p.get("service") or ""
                if p.get("tunnel") == "ssl" and not svc.startswith("https"):
                    svc = f"{svc} (ssl)"
                version = " ".join(x for x in (p.get("product"), p.get("version")) if x)
                rows.append((p.get("port"), p.get("protocol") or "tcp", svc, version or "-"))
        if not rows:
            return "No open ports found.\n"
        out = ["| Port | Proto | Service | Version |", "|---|---|---|---|"]
        out += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows]
        if parsed.get("hostnames"):
            out.append("")
            out.append(f"**Hostnames:** {', '.join(parsed['hostnames'])}")
        # NSE script output is where the useful detail often is, so keep it -
        # just out of the way.
        scripted = [
            (p["port"], sid, text)
            for host in parsed.get("hosts", [])
            for p in host.get("ports", [])
            for sid, text in (p.get("scripts") or {}).items()
        ]
        if scripted:
            out.append("")
            out.append("<details><summary>NSE script output</summary>")
            out.append("")
            for port, sid, text in scripted:
                out.append(f"- **{port}/{sid}**: {text.splitlines()[0][:300]}"
                           if text else f"- **{port}/{sid}**")
            out.append("")
            out.append("</details>")
        return "\n".join(out) + "\n"

    if tool_name in {"run_ffuf", "run_gobuster"}:
        results = parsed.get("results", [])
        if not results:
            return "No results.\n"
        is_ffuf = "input" in results[0]
        head = "| Found | Status | Size |" if is_ffuf else "| Path | Status | Size |"
        out = [head, "|---|---|---|"]
        for r in results[:100]:
            name = r.get("input") if is_ffuf else r.get("path")
            size = r.get("length") if is_ffuf else r.get("size")
            if r.get("redirect"):
                name = f"{name} -> {r['redirect']}"
            out.append(f"| {name} | {r.get('status')} | {size if size is not None else '-'} |")
        if len(results) > 100:
            out.append("")
            out.append(f"_...and {len(results) - 100} more (full count: {parsed.get('count')})_")
        return "\n".join(out) + "\n"

    if tool_name == "run_whatweb":
        plugins = parsed.get("plugins") or {}
        if not plugins:
            return ""
        out = ["| Plugin | Detail |", "|---|---|"]
        for name, values in sorted(plugins.items()):
            out.append(f"| {name} | {', '.join(values)[:200] if values else '-'} |")
        return "\n".join(out) + "\n"

    if tool_name == "run_dns_enum":
        records = parsed.get("records", [])
        out = []
        if parsed.get("axfr_succeeded"):
            out.append("**Zone transfer (AXFR) appears to have succeeded.**")
            out.append("")
        if records:
            out += ["| Name | Type | Data |", "|---|---|---|"]
            out += [
                f"| {r.get('name')} | {r.get('type')} | {str(r.get('data'))[:120]} |"
                for r in records[:100]
            ]
        return "\n".join(out) + "\n" if out else ""

    return ""


def render_html(tool_name: str, parsed: dict) -> str:
    """
    Render a parsed result as an HTML table for the report.

    All values are HTML-escaped: these come from the target, and a service
    banner is attacker-controlled text in a document somebody opens in a
    browser. That rule predates this function - see report.py - and applies
    here for exactly the same reason.
    """
    import html as _html

    if not parsed or parsed.get("parse_error"):
        return ""
    e = _html.escape

    def table(headers, rows):
        head = "".join(f"<th>{e(str(h))}</th>" for h in headers)
        body = "".join(
            "<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in row) + "</tr>"
            for row in rows
        )
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

    if tool_name == "run_nmap":
        rows = []
        for host in parsed.get("hosts", []):
            for p in host.get("ports", []):
                if p.get("state") != "open":
                    continue
                svc = p.get("service") or ""
                if p.get("tunnel") == "ssl" and not svc.startswith("https"):
                    svc = f"{svc} (ssl)"
                version = " ".join(x for x in (p.get("product"), p.get("version")) if x)
                rows.append([p.get("port"), p.get("protocol") or "tcp", svc, version or "-"])
        if not rows:
            return "<p>No open ports found.</p>"
        out = table(["Port", "Proto", "Service", "Version"], rows)
        if parsed.get("hostnames"):
            out += f"<p><strong>Hostnames:</strong> {e(', '.join(parsed['hostnames']))}</p>"
        return out

    if tool_name in {"run_ffuf", "run_gobuster"}:
        results = parsed.get("results", [])
        if not results:
            return "<p>No results.</p>"
        is_ffuf = "input" in results[0]
        rows = [
            [
                (r.get("input") if is_ffuf else r.get("path"))
                + (f" -> {r['redirect']}" if r.get("redirect") else ""),
                r.get("status"),
                (r.get("length") if is_ffuf else r.get("size")) or "-",
            ]
            for r in results[:100]
        ]
        out = table(["Found" if is_ffuf else "Path", "Status", "Size"], rows)
        if len(results) > 100:
            out += f"<p><em>...and {len(results) - 100} more.</em></p>"
        return out

    if tool_name == "run_whatweb":
        plugins = parsed.get("plugins") or {}
        if not plugins:
            return ""
        rows = [[n, ", ".join(v)[:200] if v else "-"] for n, v in sorted(plugins.items())]
        return table(["Plugin", "Detail"], rows)

    if tool_name == "run_dns_enum":
        records = parsed.get("records", [])
        out = ""
        if parsed.get("axfr_succeeded"):
            out += ("<p class='disclaimer'>Zone transfer (AXFR) appears to have "
                    "succeeded.</p>")
        if records:
            out += table(
                ["Name", "Type", "Data"],
                [[r.get("name"), r.get("type"), str(r.get("data"))[:120]] for r in records[:100]],
            )
        return out

    return ""


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
# Every pattern here has to take time in step with the size of the page. Until
# v1.13.1 they looked ahead for a ">" or "</form>" from every "<", and a page of
# 400,000 characters of "<a <a <a" held the tool for hours: a pattern can't be
# interrupted, so no deadline helped. Stopping at the next "<" is what fixes it.
_RE_TAG = re.compile(r"<([a-z]{1,10})\b([^<>]{0,6000})", re.IGNORECASE)
_RE_CLOSE = re.compile(r"</(title|form)\s{0,20}>", re.IGNORECASE)
_RE_ATTR = re.compile(r"""(?<![\w:-])(\w[\w:-]*)(?:\s{0,50}=\s{0,50}("[^"]*"|'[^']*'|[^\s"'>]+))""")


def tags(html: str, *names: str) -> list:
    """[(name, attributes, start, end)] of the opening tags asked for, in order. Closed or not."""
    return [(m[1].lower(), _attrs(m[2]), m.start(), m.end())
            for m in _RE_TAG.finditer(html or "") if m[1].lower() in names]


def _attrs(text: str) -> dict:
    """Attributes of one tag, quoted or not. The first of a pair counts, as in a browser."""
    out: dict = {}
    for k, v in _RE_ATTR.findall(text):
        out.setdefault(k.lower(), v[1:-1] if v[:1] in ("'", '"') else v)
    return out


def _comments(html: str, limit: int) -> list:
    out, at = [], 0
    while len(out) < limit and (at := html.find("<!--", at)) >= 0:
        end = html.find("-->", at + 4)
        if end < 0:
            break
        text = re.sub(r"\s+", " ", html[at + 4:end][:5000]).strip()
        # Conditional comments and licence blocks are boilerplate; a developer
        # note or a stray credential is not.
        if text and not text.lower().startswith(("[if", "[endif")):
            out.append(text[:300])
        at = end + 3
    return out


def parse_html(html: str) -> dict:
    """
    Pull out of a page the things a human reads page source FOR.

    Comments, form actions and input names, links, script sources, and the
    generator meta tag. On a box like RootMe this is the difference between
    "there is probably an upload form at /panel" - inferred from a directory
    name - and "confirmed: /panel posts multipart/form-data to upload.php with
    a field called 'fileToUpload'".

    Regex rather than an HTML parser, deliberately: the stdlib alternative
    chokes on malformed markup, and target pages are frequently malformed.
    This does not need a correct DOM, only the attributes, and it must never
    raise on garbage input.
    """
    out = {
        "title": None,
        "comments": [],
        "forms": [],
        "links": [],
        "scripts": [],
        "generator": None,
        "endpoints": [],
    }
    if not html:
        return out

    found = tags(html, "title", "meta", "form", "input", "textarea", "select", "a", "script")
    closed = [(m[1].lower(), m.start()) for m in _RE_CLOSE.finditer(html)]
    for name, a, _, end in found:
        if name == "title" and out["title"] is None:
            stop = next((at for what, at in closed if what == "title" and at >= end), None)
            if stop is not None:
                out["title"] = re.sub(r"\s+", " ", html[end:stop][:5000].lstrip(">")).strip()[:200]
            else:
                out["title"] = ""               # never closed: don't look for the end again
        elif name == "meta" and a.get("name", "").lower() == "generator" and not out["generator"]:
            out["generator"] = a.get("content", "").strip()[:120] or None
    out["title"] = out["title"] or None
    out["comments"] = _comments(html, 30)

    # A form's fields are those up to its end, or up to the next form.
    ends = [at for what, at in closed if what == "form"]
    form, until, e = None, 0, 0
    for name, a, start, _ in found:
        if name == "form":
            while e < len(ends) and ends[e] < start:
                e += 1
            until = ends[e] if e < len(ends) else len(html)
            form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                    "enctype": a.get("enctype", ""), "fields": []}
            out["forms"].append(form)
        elif name in ("input", "textarea", "select") and form is not None and start < until:
            field = a.get("name") or a.get("id")
            if field and len(form["fields"]) < 100:
                form["fields"].append({"name": field, "type": a.get("type", "text") if name == "input" else name})

    seen = set()
    for name, a, _, _ in found:
        h = a.get("href", "").strip() if name == "a" else ""
        if h and not h.startswith(("#", "javascript:", "mailto:")) and h not in seen:
            seen.add(h)
            out["links"].append(h[:200])

    out["scripts"] = list(dict.fromkeys(a["src"].strip()[:200] for name, a, _, _ in found
                                        if name == "script" and a.get("src")))

    out["endpoints"] = [x for x in endpoints_in(html)
                        if x not in seen and x not in out["scripts"]]

    # Cap everything; a page can be enormous and the report keeps the raw body.
    out["links"] = out["links"][:60]
    out["scripts"] = out["scripts"][:30]
    out["forms"] = out["forms"][:15]
    return out


# --------------------------------------------------------------------------- #
# Active Directory enumeration, anonymous and read-only
#
# Every parser below is written from captured output in tests/fixtures/real/ad,
# and the capture that shaped them most is `smb.shares.txt`. On a live domain
# controller `smbclient -L` printed "Anonymous login successful", exited 0, and
# returned a share table with a header, a separator and no rows at all. Read
# naively that says "the null session worked and the server has no shares".
# Both halves are false: a domain controller always has IPC$, NETLOGON and
# SYSVOL, so an empty table means the listing was refused. rpcclient confirmed
# it independently with NT_STATUS_ACCESS_DENIED.
#
# That is the same defect as the zone transfer reported as succeeding, dressed
# better: here the success signal is explicit and the exit code is 0. So these
# parsers never infer "nothing is there" from an empty list. They report what
# the server allowed, and where it refused, they say refused.
# --------------------------------------------------------------------------- #

# These wrappers join several commands, each under a "### label" header, the
# same shape run_dns_enum produces. Each sub-command's verdict is read from its
# own section: judging the whole buffer at once is precisely what made a
# refused AXFR report as a success.
_SMB_DENIED = re.compile(
    r"NT_STATUS_ACCESS_DENIED|NT_STATUS_LOGON_FAILURE|"
    r"NT_STATUS_ACCOUNT_DISABLED|NT_STATUS_INVALID_PARAMETER",
    re.IGNORECASE,
)
_SMB_UNREACHABLE = re.compile(
    r"NT_STATUS_(?:CONNECTION_REFUSED|HOST_UNREACHABLE|IO_TIMEOUT|"
    r"BAD_NETWORK_NAME|NETWORK_UNREACHABLE)|Connection to \S+ failed",
    re.IGNORECASE,
)
_SMB_ANON_OK = re.compile(r"Anonymous login successful", re.IGNORECASE)
# "	ADMIN$          Disk      Remote Admin"
# [ \t] and NOT \s, the same fix the LDAP parser needed: on THM Kenobi the
# "anonymous" share had an empty comment, \s* ran over the line break, and the
# whole IPC$ row became that share's comment. The model then reported the
# hostname as coming from "an IPC$ comment" and never mentioned the one share
# that mattered.
_SMB_SHARE_ROW = re.compile(
    r"^[ \t]+(?P<name>\S[^\n]*?)[ \t]+(?P<type>Disk|IPC|Printer)\b[ \t]*(?P<comment>[^\n]*)$",
    re.MULTILINE,
)
# rpcclient netshareenumall: "netname: anonymous" then indented remark/path.
_RPC_SHARE = re.compile(
    r"^netname:[ \t]*(?P<name>[^\n]+)\n(?:[ \t]+remark:[ \t]*(?P<remark>[^\n]*)\n)?"
    r"(?:[ \t]+path:[ \t]*(?P<path>[^\n]*))?",
    re.MULTILINE,
)
# rpcclient querydominfo: "Server:\t\tKENOBI"
_RPC_DOMINFO = re.compile(r"^(?P<key>Domain|Server|Comment):[ \t]*(?P<value>[^\n]*)$",
                          re.MULTILINE)
# Shares every Samba or Windows host has. Listing their contents tells you
# nothing about this target, so the coverage gate does not ask for it.
# NETLOGON and SYSVOL left this set in v1.8.0: a domain controller that lets a
# stranger read its logon scripts and policies has a finding, not a default.
SMB_DEFAULT_SHARES = {"ipc$", "print$", "admin$"}
DC_SHARES = {"netlogon", "sysvol"}
_SMB_SHARE_NAME = re.compile(r"^[A-Za-z0-9_.$ -]{1,80}$")
_SMB_SHARE_HEADER = re.compile(r"^[ \t]*Sharename[ \t]+Type[ \t]+Comment", re.MULTILINE)
# "user:[svc-admin] rid:[0x44f]"
_RPC_ENTRY = re.compile(r"^(?P<kind>user|group):\[(?P<name>[^\]]*)\]\s*rid:\[(?P<rid>[^\]]*)\]",
                        re.MULTILINE)
# LDAP refuses an anonymous search on modern AD with this exact wording.
# AD creates its own application partitions. Their naming contexts look like
# domains but nothing is served under them, so turning them into hostnames
# would raise a vhost-fuzzing obligation no session could ever satisfy - the
# defect v0.5.11 cleared when an IP address became a hostname.
_LDAP_SEARCH_LABELS = {"users", "computers", "objects"}
_AD_PARTITIONS = {"domaindnszones", "forestdnszones"}
_LDAP_BIND_REQUIRED = re.compile(
    r"successful bind must be completed|LdapErr:.*DSID|Operations error|"
    r"Strong(?:er|\(er\))? auth|Insufficient access", re.IGNORECASE)
# [ \t] and NOT \s: \s matches a newline, so "dn:" with an empty value
# consumed the line break and claimed the NEXT line's text as its own value.
# The rootDSE capture starts with a bare "dn:", so this swallowed the
# dnsHostName on the line below it and reported no hostname at all.
_LDAP_ATTR = re.compile(r"^(?P<attr>[A-Za-z][A-Za-z0-9;-]*):(?P<b64>:)?[ \t]?(?P<value>.*)$",
                        re.MULTILINE)
_LDAP_LIMIT = re.compile(r"(?:Size|Administrative) limit exceeded", re.IGNORECASE)


# The capture script brackets each command with "### COMMAND:", "### ---" and
# "### EXIT:". Those share the "### " prefix with the real section labels the
# wrappers write, so they have to be removed BEFORE splitting or "### ---"
# becomes a section called "---" and the genuine label gets an empty body.
_CAPTURE_WRAPPER = re.compile(r"^### (?:COMMAND:|EXIT:|---).*$", re.MULTILINE)


# Control characters except tab and newline, plus the marks that reverse text
# direction. Printed raw, these can clear the screen, set the window title or
# make a line read as something else.
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def visible(value):
    """
    Show control characters as text ("\\x1b[2J") in a string, or in every
    string of a dict or list. Tool results pass through here once, before they
    reach the screen, the report or the model. They are shown and not removed
    because an escape code planted in a banner or a log line is evidence.
    """
    if isinstance(value, str):
        def show(m):
            code = ord(m.group())
            return f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}"
        return _CONTROL.sub(show, value.replace("\r\n", "\n"))
    if isinstance(value, dict):
        return {visible(k): visible(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [visible(v) for v in value]
    return value


def _short_lines(text: str, limit: int = 500) -> str:
    """
    Cut over-long lines before a regex sees them. Real smbclient output has
    none, and a crafted one made the share patterns take minutes.
    """
    return "\n".join(ln[:limit] for ln in (text or "").splitlines())


def _section_bodies(text: str) -> list:
    """Split a multi-command capture into (label, body) pairs, as split_dig_sections does."""
    return split_dig_sections(_CAPTURE_WRAPPER.sub("", text or ""))


def _strip_wrapper(body: str) -> str:
    """Belt and braces for any wrapper line that survived the pre-split strip."""
    return "\n".join(
        ln for ln in (body or "").splitlines()
        if not ln.startswith("### ")
    )


def parse_smb_enum(text: str) -> dict:
    """
    Parse the combined output of the anonymous SMB wrapper.

        {"anonymous_login": bool,
         "shares": [{"name", "type", "comment"}],
         "users": [...], "groups": [...],
         "denied": [labels], "unreachable": [labels],
         "listing_restricted": bool}

    `listing_restricted` is the one that matters: the server let us in and then
    showed us nothing. See the note at the top of this section.
    """
    text = _short_lines(text)
    out = {"anonymous_login": False, "shares": [], "users": [], "groups": [],
           "denied": [], "unreachable": [], "listing_restricted": False, "server": {}}
    if not text.strip():
        return {**out, "parse_error": "empty smb output"}

    saw_share_table, policy = False, []
    for label, raw in _section_bodies(text):
        body = _strip_wrapper(raw)
        label = label or "smb"
        if _SMB_ANON_OK.search(body):
            out["anonymous_login"] = True
        if _SMB_DENIED.search(body):
            out["denied"].append(label)
        # A connection error can appear and the command still succeed: the
        # first capture failed a NetBIOS name lookup, then connected by IP and
        # logged in anyway. So unreachable is only recorded when nothing else
        # in that section worked.
        if _SMB_UNREACHABLE.search(body) and not _SMB_ANON_OK.search(body):
            out["unreachable"].append(label)

        if _SMB_SHARE_HEADER.search(body):
            saw_share_table = True
            for m in _SMB_SHARE_ROW.finditer(body):
                name = m.group("name")
                if name.lower() in ("sharename", "---------"):
                    continue
                out["shares"].append({
                    "name": name,
                    "type": m.group("type"),
                    "comment": m.group("comment").strip(),
                    "path": "",
                })
        for m in _RPC_ENTRY.finditer(body):
            entry = {"name": m.group("name"), "rid": m.group("rid")}
            (out["users"] if m.group("kind") == "user" else out["groups"]).append(entry)
        if label == "share enum":
            for m in _RPC_SHARE.finditer(body):
                name = m.group("name").strip()
                path = (m.group("path") or "").strip()[:200]
                if not name:
                    continue
                known = next((sh for sh in out["shares"] if sh["name"] == name), None)
                if known is not None:
                    if path:
                        known["path"] = path
                else:
                    out["shares"].append({"name": name, "type": "", "path": path,
                                          "comment": (m.group("remark") or "").strip()})
        if label == "user notes":
            ad.add_descriptions(out["users"], body)
        if label == "password policy":
            policy.append(body)
        if label == "domain sid":
            if m := re.search(r"Domain Sid: (S-1-5-21[-0-9]{5,60})", body):
                out["server"]["domain_sid"] = m.group(1)
        if label == "domain info":
            for m in _RPC_DOMINFO.finditer(body):
                value = m.group("value").strip()[:120]
                if value:
                    out["server"][m.group("key").lower()] = value

    if found := ad.password_policy("\n".join(policy)):
        out["password_policy"] = found

    # The trap. A share table that printed its header and no rows, from a
    # server that accepted the login, is a refusal wearing a success. Every
    # Windows host has at least IPC$, and a domain controller also has
    # NETLOGON and SYSVOL, so "no shares" is not a result this can produce.
    if saw_share_table and not out["shares"]:
        out["listing_restricted"] = True

    # Newer smbclient no longer prints "Anonymous login successful", so on
    # Kenobi this stayed False while the null session handed back three
    # shares and the domain info. The model was told
    # session_setup_accepted: false and had to argue its way around it. Data
    # returned over -N and rpcclient -U '' IS the null session being accepted.
    if out["shares"] or out["users"] or out["groups"] or out["server"]:
        out["anonymous_login"] = True

    out["share_count"] = len(out["shares"])
    out["user_count"] = len(out["users"])
    return out


def parse_ldap_enum(text: str) -> dict:
    """
    Parse the combined output of the anonymous LDAP wrapper.

        {"root_dse": {attr: [values]},
         "naming_contexts": [...], "dns_host_name": str,
         "entries": [{attr: [values]}],
         "bind_required": [labels], "hostnames": [...]}

    Modern AD allows an anonymous read of the rootDSE and refuses anonymous
    searches, so a session commonly gets the first and is turned away from the
    second. `bind_required` records that refusal by name, because zero entries
    from a refused search is not zero users in the directory.
    """
    text = text or ""
    out = {"root_dse": {}, "naming_contexts": [], "dns_host_name": "",
           "entries": [], "bind_required": [], "hostnames": [], "searched": False,
           "users": [], "computers": [], "limited": []}
    if not text.strip():
        return {**out, "parse_error": "empty ldap output"}

    for label, raw in _section_bodies(text):
        body = _strip_wrapper(raw)
        label = label or "ldap"
        # Whether a directory search was sent at all. Without this a call that
        # only read the rootDSE and a search that came back empty look the
        # same, and the live run's model told the operator "an anonymous
        # search returned zero entries" about a search that never happened.
        if label.lower() in _LDAP_SEARCH_LABELS:
            out["searched"] = True
        if _LDAP_LIMIT.search(body):
            out["limited"].append(label)
        if _LDAP_BIND_REQUIRED.search(body):
            out["searched"] = True
            out["bind_required"].append(label)
            continue
        # One LDIF record per blank-line block. Up to v1.6.3 a whole search
        # was read as a single entry, so 25 users counted as one.
        for record in re.split(r"\n[ \t]*\n", body):
            attrs = {}
            for m in _LDAP_ATTR.finditer(record):
                attr = m.group("attr")
                value = ad.ldif_value(bool(m.group("b64")), m.group("value").strip())
                if value:
                    attrs.setdefault(attr, []).append(value)
            if label.lower() == "objects":
                # DNs only: enough to show the directory can be read.
                dn = re.search(r"^dn:[ \t]*(\S[^\n]*)$", record, re.MULTILINE)
                attrs = {"dn": [dn.group(1).strip()[:200]]} if dn else {}
            if not attrs:
                continue
            if "namingContexts" in attrs or "defaultNamingContext" in attrs:
                for key, values in attrs.items():
                    out["root_dse"].setdefault(key, []).extend(values)
            else:
                account = (attrs.get("sAMAccountName") or [""])[0]
                if label.lower() == "users" and account:
                    note = (attrs.get("description") or [""])[0]
                    out["users"].append({"name": account[:80], "rid": "",
                                         **({"description": note[:300]} if note else {})})
                elif label.lower() == "computers" and (attrs.get("name") or account):
                    out["computers"].append({
                        k: v for k, v in (
                            ("name", (attrs.get("name") or [account])[0][:80]),
                            ("dns", (attrs.get("dNSHostName") or [""])[0][:200]),
                            ("os", (attrs.get("operatingSystem") or [""])[0][:80])) if v})
                out["entries"].append(attrs)
                out["searched"] = True

    out["naming_contexts"] = list(dict.fromkeys(out["root_dse"].get("namingContexts", [])))
    host = (out["root_dse"].get("dnsHostName") or [""])[0]
    out["dns_host_name"] = host
    # The rootDSE names the domain controller without any credential at all,
    # which is the one genuinely useful thing an anonymous bind still gives up.
    if host and is_vhost_candidate(host):
        out["hostnames"].append(host.rstrip(".").lower())
    for ctx in out["naming_contexts"]:
        parts = [p.strip()[3:] for p in ctx.split(",") if p.strip().lower().startswith("dc=")]
        # Drop the application-partition prefix rather than the whole context:
        # DC=DomainDnsZones,DC=spookysec,DC=local still tells us the domain is
        # spookysec.local, which is worth keeping.
        while parts and parts[0].lower() in _AD_PARTITIONS:
            parts = parts[1:]
        if parts:
            name = ".".join(parts).lower()
            if is_vhost_candidate(name) and name not in out["hostnames"]:
                out["hostnames"].append(name)
    for c in out["computers"]:
        if is_vhost_candidate(c.get("dns", "")) and c["dns"].lower() not in out["hostnames"]:
            out["hostnames"].append(c["dns"].lower())
    level = (out["root_dse"].get("domainFunctionality") or [""])[0]
    if level:
        out["functional_level"] = ad.FUNCTIONAL_LEVELS.get(level, f"level {level}")
    # Active Directory lets a stranger search and then hides every object it
    # may not see, so the reply is a success with nothing of interest in it.
    out["nothing_visible"] = bool(
        out["searched"] and not out["bind_required"] and not out["users"]
        and not out["computers"] and (level or out["root_dse"].get("defaultNamingContext")))
    out["entry_count"] = len(out["entries"])
    return out


# --------------------------------------------------------------------------- #
# footprinting: FTP, NFS, RPC and SMB share listings (v1.5.0)
#
# THM Kenobi had FTP, rpcbind and NFS open and the session examined none of
# them, while the coverage gate said 4/4. These parsers back the read-only
# tools that close that gap. Every value here came from the target.
# --------------------------------------------------------------------------- #
MAX_LISTING = 100

# showmount -e: "Export list for 10.0.0.5:" then "/var *" rows.
_EXPORT_ROW = re.compile(r"^(?P<path>/[^\s]*)[ \t]+(?P<clients>[^\n]*)$", re.MULTILINE)
_NFS_REFUSED = re.compile(
    r"RPC: (?:Program not registered|Authentication error)|access denied|"
    r"Permission denied", re.IGNORECASE)
_NFS_UNREACHABLE = re.compile(
    r"RPC: (?:Port mapper failure|Unable to receive|Timed out|Remote system error)|"
    r"Unable to receive|No route to host|Connection refused", re.IGNORECASE)


def parse_showmount(text: str) -> dict:
    """
    `showmount -e` output.

        {"exports": [{"path", "clients": [...], "world": bool}],
         "header": bool, "refused": bool, "unreachable": bool}

    `world` is the finding: an export whose client list is `*` or
    `(everyone)` can be mounted from anywhere, including your attack box.
    """
    text = text or ""
    out = {"exports": [], "header": False, "refused": False, "unreachable": False}
    if not text.strip():
        return {**out, "parse_error": "empty showmount output"}
    out["header"] = "Export list for" in text
    if out["header"]:
        body = text.split("Export list for", 1)[1].split("\n", 1)[-1]
        for m in _EXPORT_ROW.finditer(body):
            clients = [c for c in re.split(r"[,\s]+", m.group("clients").strip()) if c]
            out["exports"].append({
                "path": m.group("path")[:200],
                "clients": clients[:20],
                "world": any(c in ("*", "(everyone)", "everyone") for c in clients),
            })
            if len(out["exports"]) >= MAX_LISTING:
                break
    out["refused"] = bool(_NFS_REFUSED.search(text))
    out["unreachable"] = bool(_NFS_UNREACHABLE.search(text)) and not out["header"]
    out["export_count"] = len(out["exports"])
    return out


# rpcinfo -p:   "    100003    3   tcp   2049  nfs"
# nmap rpcinfo: "  100003  3,4         2049/tcp   nfs"
_RPC_ROW_RPCINFO = re.compile(
    r"^[ \t]*(?P<program>\d{6,9})[ \t]+(?P<version>[\d,]+)[ \t]+(?P<proto>tcp6?|udp6?)"
    r"[ \t]+(?P<port>\d{1,5})(?:[ \t]+(?P<service>\S+))?[ \t]*$", re.MULTILINE)
_RPC_ROW_NMAP = re.compile(
    r"^[ \t]*(?P<program>\d{6,9})[ \t]+(?P<version>[\d,]+)[ \t]+(?P<port>\d{1,5})/"
    r"(?P<proto>tcp6?|udp6?)(?:[ \t]+(?P<service>\S+))?[ \t]*$", re.MULTILINE)


def parse_rpcinfo(text: str) -> dict:
    """
    The RPC programs a portmapper advertises, from `rpcinfo -p` or from the
    output of nmap's rpcinfo script (the two print the columns differently).

        {"programs": [{"program", "version", "proto", "port", "service"}],
         "services": [names], "nfs": bool, "mountd": bool}

    mountd is what matters for the next step: NFS exports are listed through
    it, so an advertised mountd means showmount -e has something to ask.
    """
    text = text or ""
    out = {"programs": [], "services": [], "nfs": False, "mountd": False}
    if not text.strip():
        return {**out, "parse_error": "empty rpcinfo output"}
    seen = set()
    for rx in (_RPC_ROW_RPCINFO, _RPC_ROW_NMAP):
        for m in rx.finditer(text):
            row = {
                "program": m.group("program"),
                "version": m.group("version"),
                "proto": m.group("proto"),
                "port": int(m.group("port")),
                "service": (m.group("service") or "")[:40],
            }
            key = (row["program"], row["proto"], row["port"])
            if key in seen:
                continue
            seen.add(key)
            out["programs"].append(row)
            if len(out["programs"]) >= MAX_LISTING:
                break
    out["services"] = sorted({r["service"] for r in out["programs"] if r["service"]})
    out["nfs"] = any(s in ("nfs", "nfs_acl") for s in out["services"])
    out["mountd"] = "mountd" in out["services"]
    if "No remote programs registered" in text:
        out["empty"] = True
    return out


# smbclient ls: "  log.txt      N    12237  Wed Sep  4 07:49:09 2019"
_SMB_LS_ROW = re.compile(
    r"^[ \t]+(?P<name>.+?)[ \t]+(?P<attr>[DAHSRNVI]+)[ \t]+(?P<size>\d+)[ \t]+"
    r"(?P<date>\w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d \d{4})[ \t]*$", re.MULTILINE)


def parse_smb_ls(text: str) -> dict:
    """
    One anonymous `smbclient //host/share -N -c ls`.

        {"entries": [{"name", "dir": bool, "size", "date"}],
         "denied": bool, "unreachable": bool}

    Names only. Nothing is downloaded, so this says a file exists and how
    big it is, never what is in it.
    """
    text = _short_lines(text)
    out = {"entries": [], "denied": False, "unreachable": False}
    if not text.strip():
        return {**out, "parse_error": "empty smbclient output"}
    for m in _SMB_LS_ROW.finditer(text):
        name = m.group("name").strip()
        if name in (".", ".."):
            continue
        out["entries"].append({
            "name": name[:200],
            "dir": "D" in m.group("attr"),
            "size": int(m.group("size")),
            "date": m.group("date"),
        })
        if len(out["entries"]) >= MAX_LISTING:
            out["truncated"] = True
            break
    out["denied"] = bool(_SMB_DENIED.search(text))
    out["unreachable"] = bool(_SMB_UNREACHABLE.search(text)) and not out["entries"]
    out["entry_count"] = len(out["entries"])
    return out


def is_listable_share(name: str, kind: str = "Disk") -> bool:
    """A share worth listing: a disk share that is not one every host has."""
    name = (name or "").strip()
    return (bool(_SMB_SHARE_NAME.match(name)) and name.lower() not in SMB_DEFAULT_SHARES
            and (kind or "Disk") == "Disk")


# FTP LIST output varies by server; the name is the last field of a Unix-style
# line, and anything that does not look like one is kept whole.
_FTP_UNIX_ROW = re.compile(
    r"^(?P<perm>[dl-][rwxsStT-]{9})\s+\S+\s+\S+\s+\S+\s+(?P<size>\d+)\s+"
    r"(?P<date>\w{3}\s+\d{1,2}\s+[\d:]{4,5})\s+(?P<name>.+)$")


def parse_ftp_listing(lines: list) -> list:
    out = []
    for raw in (lines or [])[:MAX_LISTING]:
        line = str(raw).rstrip()[:300]
        if not line:
            continue
        m = _FTP_UNIX_ROW.match(line)
        if m:
            out.append({"name": m.group("name")[:200], "dir": m.group("perm")[0] == "d",
                        "size": int(m.group("size")), "date": m.group("date")})
        else:
            out.append({"name": line, "dir": None, "size": None, "date": ""})
    return out


# rsync's daemon prints each module as "%-15s\t%s": name, tab, comment. The
# message of the day comes first on the same stream and has no fixed shape,
# so only rows with that padding and tab count as modules.
_RSYNC_MODULE = re.compile(r"^(?P<name>[^\s/][^\t\n]{0,99}?) *\t(?P<comment>[^\n]*)$",
                           re.MULTILINE)


def parse_rsync_modules(text: str) -> dict:
    """Module names from `rsync --list-only rsync://host/`. Names only."""
    out = []
    for m in _RSYNC_MODULE.finditer(text or ""):
        if len(m.group(0).split("\t", 1)[0]) < 15:
            continue
        out.append({"name": m.group("name").strip(),
                    "comment": m.group("comment").strip()[:200]})
        if len(out) >= MAX_LISTING:
            break
    return {"modules": out, "module_count": len(out)}


_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def parse_searchsploit(text: str) -> dict:
    """Titles and paths from searchsploit's table, without its colour codes."""
    rows = []
    for line in _ANSI.sub("", text or "").splitlines():
        title, sep, path = line.rpartition("|")
        title, path = title.strip(), path.strip()
        if sep and title and "/" in path:
            rows.append({"title": title[:200], "path": path[:120]})
    return {"exploits": rows[:MAX_LISTING], "exploit_count": len(rows)}


def parse_redis_ping(reply: str) -> dict:
    """
    What a Redis server said to PING: "open", "password", "protected" (it
    only talks to its own machine) or "" when the answer was not Redis.
    """
    reply = (reply or "").strip()
    access = ""
    if reply.startswith("+PONG"):
        access = "open"
    elif reply.startswith(("-NOAUTH", "-NOPERM")):
        access = "password"
    elif reply.startswith("-DENIED"):
        access = "protected"
    return {"access": access, "reply": reply[:200]}
