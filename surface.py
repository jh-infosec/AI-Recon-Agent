"""
surface.py
==========
Accumulates what the tools discovered, and checks the methodology against it.

Two pieces:

  `AttackSurface` - what is out there. Fed from the structured parser output
  after every tool call: open ports, services and versions, hostnames, web
  endpoints, whether DNS is exposed.

  `coverage()` - what was done about it. Compares the tool calls actually
  made against the surface discovered and returns a list of checks, each
  satisfied or not, with the reason.

Why this is deterministic Python and not a second model pass, from
`architecture.md`: the failure being caught is a model declaring completion
it did not reach. Asking a model to check that is asking the same faculty
that failed. Counting is a thing code is good at and confidence is not
required for.

The gate does not judge quality. It cannot tell a thorough gobuster run from
a lazy one. It answers one narrow question - was each discovered thing
followed up at all - which is exactly the question a study tool should ask,
because the methodology is what is being learned.
"""

import re
from dataclasses import dataclass, field

import ad
import doors
import parsers
from parsers import is_vhost_candidate
from safety import validate_ldap_base_dn

# Services that mean "there is a web server here" once nmap has identified
# them. `tunnel="ssl"` on an http service is how nmap reports HTTPS.
WEB_SERVICES = {"http", "https", "http-alt", "http-proxy", "https-alt"}

# Ports that speak HTTP as a TRANSPORT without serving content. nmap reports
# WinRM on 5985 as service "http", product "Microsoft HTTPAPI", so the naive
# rule marked it as a web service and then failed the run for not fingerprinting
# it - on a live THM Windows box, the model correctly declined to run gobuster
# against a PowerShell remoting endpoint and the gate marked it down for being
# right.
#
# That is the characteristic failure of a coverage gate: it cannot tell "was
# not done" from "correctly did not apply", so without this it penalises exactly
# the judgment it is supposed to be teaching.
NON_CONTENT_HTTP_PORTS = {
    5985: "WinRM (PowerShell remoting transport, not a web app)",
    5986: "WinRM over HTTPS (PowerShell remoting transport, not a web app)",
    623: "IPMI/ASF remote management",
    9100: "JetDirect printer control",
}

# Product strings that identify a management or API endpoint rather than a
# content-serving web server. Checked case-insensitively as a substring, so a
# genuine web server that merely mentions one of these is not caught.
# Matched case-insensitively as a substring against nmap's product string.
# `dcv` arrives as the PRODUCT on an "https-alt" service, which is why the
# service-name list below is not sufficient on its own.
NON_CONTENT_HTTP_PRODUCTS = (
    "microsoft httpapi",
    "microsoft windows rpc",
    "dcv",
    "nice dcv",
    "vnc",
    "teradici",
    "pcoip",
)

# nmap service names that speak TLS/HTTP as a transport for a remote-access or
# management product rather than serving a site. `dcv` is Amazon DCV, a remote
# desktop service nmap reports on 8443 as "https-alt"; a live run demanded a
# directory fuzz against it, which is the WinRM false positive again in a new
# costume.
NON_CONTENT_HTTP_SERVICES = {
    "dcv", "vnc-http", "rdp", "ms-wbt-server", "teradici-pcoip",
    "vmware-auth", "esxi", "ipmi", "jetdirect",
}

# Hostnames that are an artefact of where the box is hosted rather than a name
# the application answers to. Fuzzing virtual hosts against an EC2 internal
# DNS name finds nothing, because nothing is served under it.
_INFRA_HOSTNAME_PATTERNS = (
    re.compile(r"^ip-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}$"),          # AWS internal
    re.compile(r"^ip-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}\..*"),
    re.compile(r"^(ec2|compute)-.*\.amazonaws\.com$"),
    re.compile(r".*\.internal$"),
    re.compile(r".*\.compute\.internal$"),
    re.compile(r"^localhost$"),
)


def is_infrastructure_hostname(name: str) -> bool:
    """
    True for a hostname that describes the hosting environment rather than the
    application - an EC2 private DNS name, a .internal suffix, localhost.

    A discovered hostname normally means "there may be a virtual host here".
    These never do, and demanding a vhost fuzz against one marks a session
    incomplete for declining to do something pointless.
    """
    low = (name or "").strip().lower().rstrip(".")
    return any(p.match(low) for p in _INFRA_HOSTNAME_PATTERNS)


def is_content_web_service(port: int, service: str, product: str) -> tuple:
    """
    Decide whether an HTTP-speaking port actually serves content worth
    enumerating. Returns (is_content, reason_if_not).

    A reason is returned only for ports that LOOKED like web services, so the
    coverage table explains the ones a reader might expect to see checked and
    stays silent about the rest. Port 135 is msrpc with product "Microsoft
    Windows RPC"; it matches a management-API marker but was never a web
    candidate, and a row saying it was "correctly excluded from web checks"
    would be noise.
    """
    svc = (service or "").lower()
    looks_web = svc in WEB_SERVICES or port in NON_CONTENT_HTTP_PORTS
    if not looks_web:
        return False, ""

    if port in NON_CONTENT_HTTP_PORTS:
        return False, NON_CONTENT_HTTP_PORTS[port]
    if svc in NON_CONTENT_HTTP_SERVICES:
        return False, f"{service} is a remote-access/management service, not a web application"
    low = (product or "").lower()
    for marker in NON_CONTENT_HTTP_PRODUCTS:
        if marker in low:
            return False, (
                f"{product} is a remote-access or management service, "
                f"not a web application"
            )
    return True, ""


# An enumeration or fingerprint run produces one of these. "ok" means it
# produced usable evidence; "empty" means it ran cleanly and found nothing,
# which on a live web service is unusual rather than conclusive; "blocked"
# means it did not produce a readable result at all - a parse failure, a
# timeout with nothing, or a non-zero exit - and most often means bot
# protection, a dying lab box or a VPN drop. "partial" is a timed-out scan
# that still returned some results.
_OUTCOME_RANK = {"blocked": 0, "empty": 1, "partial": 2, "ok": 3}

# Anonymous AD outcomes, best first. "rootdse_only" sits above "denied"
# because something was read, and below "restricted" because the question the
# check asks (will the directory answer an anonymous search?) was never put.
AD_OUTCOMES = ("ok", "restricted", "rootdse_only", "denied")
_AD_RANK = {name: len(AD_OUTCOMES) - i for i, name in enumerate(AD_OUTCOMES)}


# Footprinting outcomes. "refused" is a satisfied check: the question was asked
# and the server said no (anonymous FTP off, no exports, share denied), which
# is correct configuration and a result in itself, as with SMB and LDAP.
SERVICE_OUTCOMES = ("ok", "refused", "blocked")
_SERVICE_RANK = {"blocked": 0, "refused": 1, "ok": 2}
SERVICE_KEY = re.compile(r"^(?:snmp|site:[a-z0-9.-]{1,253}:\d{1,5}|ftp:\d{1,5}|rsync:\d{1,5}|redis:\d{1,5}|door:[a-z0-9-]{1,20}:\d{1,5}|rpc|nfs|share:[A-Za-z0-9_.$ -]{1,80})$")
RPC_SERVICES = {"rpcbind", "nfs", "nfs_acl", "mountd", "nlockmgr", "status", "rquotad"}
MAX_SHARE_CHECKS = 5
MAX_SITE_CHECKS = 6
MAX_SITES_FROM_FUZZ = 15


_DNS_RANK = {"blocked": 0, "partial": 1, "ok": 2}


def best_dns_outcome(*outcomes: str) -> str:
    good = [o for o in outcomes if o in _DNS_RANK]
    return max(good, key=_DNS_RANK.get) if good else ""


def _dns_outcome(tool_input: dict, parsed: dict) -> str:
    """
    What a run_dns_enum call actually established. A PTR lookup alone never
    asks for the zone, and a zone transfer that timed out never got an
    answer, so neither is "enumerated".
    """
    queries = parsed.get("queries")
    if not isinstance(queries, list):
        # A result from before v1.5.1 has no per-query record. Judge it by
        # whether a domain was asked for, which is when the AXFR ran.
        return "ok" if str(tool_input.get("domain") or "").strip() else "partial"
    axfr = [q for q in queries if isinstance(q, dict) and "AXFR" in str(q.get("label"))]
    if axfr:
        return "ok" if any(q.get("answered") for q in axfr) else "blocked"
    answered = any(isinstance(q, dict) and q.get("answered") for q in queries)
    return "partial" if answered else "blocked"


SCAN_RANK = {"list": 1, "top1000": 2, "all": 3}


def best_service_outcome(*outcomes: str) -> str:
    good = [o for o in outcomes if o in _SERVICE_RANK]
    return max(good, key=_SERVICE_RANK.get) if good else ""


def _ftp_outcome(parsed: dict) -> str:
    if parsed.get("anonymous_login"):
        return "ok"
    if parsed.get("error") or not parsed.get("login_reply"):
        return "blocked"
    return "refused"


def _rpc_outcome(parsed: dict) -> str:
    if parsed.get("programs"):
        return "ok"
    return "refused" if parsed.get("empty") else "blocked"


def _nfs_outcome(parsed: dict) -> str:
    if parsed.get("exports"):
        return "ok"
    if parsed.get("header") or parsed.get("refused"):
        return "refused"
    return "blocked"


def _rsync_outcome(parsed: dict) -> str:
    if parsed.get("modules"):
        return "ok"
    return "refused" if parsed.get("answered") else "blocked"


def _redis_outcome(parsed: dict) -> str:
    return {"open": "ok", "password": "refused", "protected": "refused"}.get(
        parsed.get("access"), "blocked")


def _door_outcome(parsed: dict) -> str:
    return {"open": "ok", "login": "refused", "refused": "refused",
            "info": "refused"}.get(parsed.get("access"), "blocked")


def _share_outcome(parsed: dict, result: dict = None) -> str:
    """
    Until v1.5.1 anything that was not entries, a denial or a recognised
    network error counted as "answered, and empty". A timeout ("Timed out
    after 30s" on stderr) and a share that does not exist
    (NT_STATUS_BAD_NETWORK_NAME) both landed there and passed the check.
    An empty share is only believed when smbclient exited 0 in time.
    """
    result = result or {}
    if parsed.get("entries"):
        return "ok"
    if parsed.get("denied"):
        return "refused"
    if result.get("timed_out") or parsed.get("unreachable") or parsed.get("parse_error"):
        return "blocked"
    if result.get("returncode") == 0:
        return "ok"   # answered, and the share is empty
    return "blocked"


def best_ad_outcome(*outcomes: str) -> str:
    """The strongest of several AD outcomes; unknown values count for nothing."""
    known = [o for o in outcomes if o in _AD_RANK]
    return max(known, key=_AD_RANK.__getitem__) if known else ""


def is_root_hit(r) -> bool:
    """
    A fuzz result for the site root itself.

    dirb's common.txt carries a blank entry, so ffuf requests the bare URL and
    reports it. On the live IIS box that was the ONLY result - the 703-byte
    default page - and it counted as "the tool returned usable results". It is
    proof the site answered, which is worth having, but it is not content the
    scan discovered.
    """
    if not isinstance(r, dict):
        return False
    name = r.get("input") if "input" in r else r.get("path")
    return isinstance(name, str) and name.strip().strip("/") == ""


def _status_rank(status: int) -> int:
    """
    How good a fetch response is as evidence that a site has content.

    Any status proves the server answered, but they are not equal proof. A 2xx
    means we actually saw a page; a 404 only means the server was there to say
    no. The first live run fetched / (200) and then /robots.txt (404), and
    last-write-wins left the 404 on record, so the report cited a 404 as its
    evidence the service was up.
    """
    if 200 <= status < 300:
        return 4
    if 300 <= status < 400:
        return 3
    if status in (401, 403):
        return 2
    if 400 <= status < 500:
        return 1
    return 0


def served_content(status: int | None) -> bool:
    """
    True when a fetch actually returned a page.

    This is the bar for calling an empty scan corroborated: to say a site has
    nothing more to find, something has to have seen the site.
    """
    return isinstance(status, int) and 200 <= status < 300


def _enum_outcome(parsed: dict, result: dict) -> str:
    parsed, result = parsed or {}, result or {}
    if parsed.get("parse_error") or parsed.get("parse_warning"):
        return "blocked"
    if parsed.get("partial"):
        return "partial"
    if any(not is_root_hit(r) for r in parsed.get("results") or []):
        return "ok"
    # No results, or only the site root (see is_root_hit). A clean finish is "empty"; a timeout or error exit with
    # nothing to show is a scan that did not really run.
    # A result with nothing parsed never ran: the program or the wordlist is missing.
    if result.get("timed_out") or result.get("returncode") or (result and not parsed):
        return "blocked"
    return "empty"


def _fingerprint_outcome(parsed: dict, result: dict) -> str:
    parsed, result = parsed or {}, result or {}
    if parsed.get("parse_error") or parsed.get("parse_warning"):
        return "blocked"
    # whatweb reports at least a Server header for any service it reached, so
    # no plugins at all means it was blocked or the service is down, not that
    # the site has no fingerprint.
    if parsed.get("plugins"):
        return "ok"
    # A result with nothing parsed never ran: the program or the wordlist is missing.
    if result.get("timed_out") or result.get("returncode") or (result and not parsed):
        return "blocked"
    return "empty"


@dataclass
class AttackSurface:
    open_ports: set = field(default_factory=set)
    services: dict = field(default_factory=dict)      # port -> service string
    web_ports: dict = field(default_factory=dict)     # port -> is_https
    hostnames: set = field(default_factory=set)
    dns_open: bool = False
    smb_open: bool = False
    ldap_open: bool = False
    # "ok" | "restricted" | "denied" | None. "restricted" is the domain
    # controller that accepted the null session and then showed nothing.
    smb_outcome: str = ""
    ldap_outcome: str = ""
    # The defaultNamingContext the rootDSE reported, validated, so a gap that
    # says "search the directory" can name the base DN to search.
    ldap_base_dn: str = ""
    # HTTP-speaking ports deliberately NOT treated as web services, with why.
    non_content_http: dict = field(default_factory=dict)
    scanned: bool = False                             # has nmap run at all
    # v1.6.0: the widest port scan that ran, "all" | "top1000" | "list". Empty
    # for reports from before the scan recorded it.
    scan_scope: str = ""
    scan_note: str = ""
    guessed: set = field(default_factory=set)   # ports nmap only guessed a name for
    filtered_ports: set = field(default_factory=set)
    rsync_ports: set = field(default_factory=set)
    redis_ports: set = field(default_factory=set)
    # port -> which question doors.py has for it (v1.11.0).
    doors: dict = field(default_factory=dict)

    # v1.5.0 footprinting. THM Kenobi had FTP, rpcbind and NFS open, none was
    # looked at, and the gate said 4/4 because it had no rule for them.
    ftp_ports: set = field(default_factory=set)
    rdp_ports: set = field(default_factory=set)       # nmap read its certificate or names
    ssh_ports: dict = field(default_factory=dict)     # port -> nmap read a version
    rpcbind_open: bool = False
    rpc_programs_by_nmap: int = 0                     # rows in nmap's rpcinfo script
    nfs_open: bool = False
    rpc_aux_ports: set = field(default_factory=set)   # mountd, nlockmgr, status...
    # Non-default disk shares the null session listed, for the share check.
    smb_shares: list = field(default_factory=list)
    # "ftp:21" | "rpc" | "nfs" | "share:<name>" -> "ok" | "refused" | "blocked"
    service_outcome: dict = field(default_factory=dict)

    # what was done
    # port -> "ok" | "empty" | "blocked". The talk this came from calls the
    # failure "completion bias": an agent marks a step done that produced
    # nothing. A scan that ran but was blocked, timed out or came back empty is
    # not the same as one that enumerated content, and the coverage gate has to
    # tell them apart or it reports work that did not happen.
    enum_outcome: dict = field(default_factory=dict)
    fingerprint_outcome: dict = field(default_factory=dict)
    # Ports where a page fetch actually came back with an HTTP status. This is
    # independent proof the service answers, and it changes what an empty
    # enumeration means: telling someone to "check the target is up" after
    # their own session already fetched a 200 from it is advice that wastes
    # their time.
    responded: dict = field(default_factory=dict)
    # port -> [plugin names and values] from whatweb, for wordgen.py.
    fingerprints: dict = field(default_factory=dict)
    # port -> {path: status}. Fuzz results are the other half of the surface:
    # a port is where the application listens, a path is what it exposes, and
    # a rerun that cannot say "this path is new" is not reporting change.
    paths: dict = field(default_factory=dict)
    fingerprinted: set = field(default_factory=set)   # ports whatweb ran on
    enumerated: set = field(default_factory=set)      # ports gobuster/ffuf-dir ran on
    # Named sites on this box that serve something of their own, as
    # (hostname, port) -> https. Found by a vhost fuzz or a redirect.
    sites: dict = field(default_factory=dict)
    site_paths: dict = field(default_factory=dict)       # "host:port" -> {path: status}
    main_site: dict = field(default_factory=dict)        # port -> the name it redirects to
    bare_failed: set = field(default_factory=set)        # ports with no page by address alone
    vhost_unfinished: set = field(default_factory=set)   # ran, but not to the end
    vhost_fuzzed: set = field(default_factory=set)    # domains ffuf-vhost ran on
    dns_enumerated: bool = False
    searchsploit_queries: list = field(default_factory=list)

    # Work carried in from an earlier session's state file. Kept separate from
    # the sets above so every check can report which session satisfied it.
    prior_fingerprinted: set = field(default_factory=set)
    prior_enumerated: set = field(default_factory=set)
    prior_vhost_fuzzed: set = field(default_factory=set)
    prior_dns_enumerated: bool = False
    # v1.5.1: "ok" (a zone transfer was asked and answered) | "partial" (only
    # the reverse lookup ran) | "blocked" (no answer). Only "ok" satisfies.
    dns_outcome: str = ""
    prior_dns_outcome: str = ""
    prior_smb_outcome: str = ""
    prior_ldap_outcome: str = ""
    prior_enum_outcome: dict = field(default_factory=dict)
    prior_fingerprint_outcome: dict = field(default_factory=dict)
    prior_service_outcome: dict = field(default_factory=dict)
    prior_timestamp: str = ""

    # ------------------------------------------------------------------ feed
    def ingest(self, tool_name: str, tool_input: dict, parsed: dict | None,
               result: dict | None = None):
        """
        Update the surface from one tool call.

        `result` is the full tool-result dict (timed_out, returncode, parsed).
        It is optional so existing callers and tests that pass only `parsed`
        still work, but without it a scan that timed out with no results cannot
        be told from one that genuinely found nothing - the exact distinction
        the outcome classification exists to make - so agent.py passes it.
        """
        parsed = parsed or {}
        result = result or {}

        if tool_name == "run_nmap":
            self.scanned = True
            self.filtered_ports |= {p for p in parsed.get("filtered_ports") or []
                                    if isinstance(p, int)}
            scope = parsed.get("scope")
            if scope in SCAN_RANK and SCAN_RANK[scope] > SCAN_RANK.get(self.scan_scope, 0):
                self.scan_scope = scope
                self.scan_note = str(parsed.get("scope_note") or "")
            for host in parsed.get("hosts", []):
                for p in host.get("ports", []):
                    if p.get("state") != "open":
                        continue
                    port = p["port"]
                    self.open_ports.add(port)
                    svc = p.get("service") or ""
                    label = " ".join(
                        x for x in (svc, p.get("product"), p.get("version")) if x
                    )
                    self.services[port] = label or svc
                    (self.guessed.add if p.get("guess") else self.guessed.discard)(port)
                    is_web, why = is_content_web_service(port, svc, p.get("product") or "")
                    if door := doors.service_for(svc, p.get("product") or "", port,
                                                        bool(p.get("guess"))):
                        self.doors[port] = door
                        # A proxy and an image store speak HTTP and have no folders.
                        is_web = False
                    if is_web:
                        self.web_ports[port] = (
                            p.get("tunnel") == "ssl" or svc.startswith("https")
                        )
                    elif why:
                        # Record the exclusion rather than dropping it silently,
                        # so the report can say why no web checks ran there.
                        self.non_content_http[port] = why
                    if svc == "domain" or port == 53:
                        self.dns_open = True
                    if port in (139, 445) or "microsoft-ds" in svc or "netbios-ssn" in svc:
                        self.smb_open = True
                    if port in (389, 636, 3268, 3269) or svc.startswith("ldap"):
                        self.ldap_open = True
                    if svc == "ftp" or (port == 21 and svc in ("", "ftp")):
                        self.ftp_ports.add(port)
                    if svc == "rsync" or (port == 873 and svc in ("", "rsync")):
                        self.rsync_ports.add(port)
                    if svc == "redis" or (port == 6379 and not svc):
                        self.redis_ports.add(port)
                    if svc == "ms-wbt-server" and p.get("scripts"):
                        self.rdp_ports.add(port)
                    if svc == "ssh":
                        self.ssh_ports[port] = bool(p.get("product") or p.get("version"))
                    if svc == "rpcbind" or port == 111:
                        self.rpcbind_open = True
                        table = (p.get("scripts") or {}).get("rpcinfo")
                        if table:
                            rows = parsers.parse_rpcinfo(table).get("programs") or []
                            self.rpc_programs_by_nmap = max(self.rpc_programs_by_nmap, len(rows))
                            if any(r["service"] in ("nfs", "mountd") for r in rows):
                                self.nfs_open = True
                    if svc in ("nfs", "nfs_acl", "mountd") or port == 2049:
                        self.nfs_open = True
                    if svc in RPC_SERVICES and port not in (111, 2049):
                        self.rpc_aux_ports.add(port)
            self._add_hostnames(parsed)

        elif tool_name == "run_whatweb":
            port = int(tool_input.get("port", 80))
            self.fingerprinted.add(port)
            self.fingerprint_outcome[port] = _fingerprint_outcome(parsed, result)
            # What the fingerprint named, kept for wordgen.py to pick
            # technology seeds from. Plugin names and values only, bounded.
            names = []
            for plugin, values in sorted((parsed.get("plugins") or {}).items()):
                names.append(str(plugin)[:60])
                names += [str(v)[:60] for v in (values or [])[:3]]
            if names:
                self.fingerprints[port] = sorted(set(self.fingerprints.get(port, [])) | set(names))

        elif tool_name in ("run_gobuster", "run_ffuf") and self._is_side_site(tool_input):
            self._record_site(tool_input, parsed, result)

        elif tool_name == "run_gobuster":
            port = int(tool_input.get("port", 80))
            self._record_site(tool_input, parsed, result)
            self.enumerated.add(port)
            self._record_enum_outcome(port, parsed, result)
            self._add_paths(port, parsed)
            self._note_root_hits(port, parsed)

        elif tool_name == "run_ffuf":
            if tool_input.get("mode") == "vhost":
                domain = (tool_input.get("domain") or "").strip()
                # Counted only if it ran to the end. Until v1.6.6 a fuzz that
                # crashed, was refused or lost a third of its requests passed.
                if domain and not (
                        parsed.get("parse_error") or parsed.get("partial")
                        or result.get("timed_out") or (result and not parsed)):
                    self.vhost_fuzzed.add(domain)
                elif domain:
                    self.vhost_unfinished.add(domain)
                self._add_sites(domain, tool_input, parsed)
            else:
                port = int(tool_input.get("port", 80))
                self._record_site(tool_input, parsed, result)
                self.enumerated.add(port)
                self._record_enum_outcome(port, parsed, result)
                self._add_paths(port, parsed)
                self._note_root_hits(port, parsed)

        elif tool_name == "run_dns_enum":
            self.dns_outcome = best_dns_outcome(
                self.dns_outcome, _dns_outcome(tool_input, parsed))
            self.dns_enumerated = self.dns_outcome == "ok"
            self._add_hostnames(parsed)

        elif tool_name == "run_smb_enum":
            # Three distinct outcomes, and the middle one is the whole reason
            # this is not a boolean: a server that let us in and listed nothing
            # has refused, it has not reported an absence of shares.
            if parsed.get("shares") or parsed.get("users") or parsed.get("groups"):
                new = "ok"
            elif parsed.get("listing_restricted") or parsed.get("denied"):
                new = "restricted"
            else:
                new = "denied"
            # Best wins, as for web enumeration: a second call that fails must
            # not erase a first one that worked.
            self.smb_outcome = best_ad_outcome(self.smb_outcome, new)
            for sh in parsed.get("shares") or []:
                name = str(sh.get("name") or "")
                if parsers.is_listable_share(name, sh.get("type") or "Disk") \
                        and name not in self.smb_shares:
                    self.smb_shares.append(name)

        elif tool_name == "run_ftp_enum":
            try:
                port = int(tool_input.get("port", 21))
            except (TypeError, ValueError):
                port = 21
            self._record_service(f"ftp:{port}", _ftp_outcome(parsed))

        elif tool_name == "run_rsync_list":
            try:
                port = int(tool_input.get("port", 873))
            except (TypeError, ValueError):
                port = 873
            self._record_service(f"rsync:{port}", _rsync_outcome(parsed))

        elif tool_name == "run_redis_check":
            try:
                port = int(tool_input.get("port", 6379))
            except (TypeError, ValueError):
                port = 6379
            self._record_service(f"redis:{port}", _redis_outcome(parsed))

        elif tool_name == "run_door_check":
            service, port = parsed.get("service"), parsed.get("port")
            if service in doors.SERVICES and isinstance(port, int):
                outcome = _door_outcome(parsed)
                if outcome != "blocked":     # it spoke the protocol, whatever nmap called it
                    self.doors[port] = service
                    self.guessed.discard(port)
                    self.web_ports.pop(port, None)
                self._record_service(f"door:{service}:{port}", outcome)

        elif tool_name == "run_rpcinfo":
            self._record_service("rpc", _rpc_outcome(parsed))
            if parsed.get("nfs") or parsed.get("mountd"):
                self.nfs_open = True

        elif tool_name == "run_nfs_enum":
            self._record_service("nfs", _nfs_outcome(parsed))

        elif tool_name == "run_smb_share_list":
            # parsed is None when the share name itself was refused, which
            # asked the target nothing and so records nothing.
            share = str((parsed or {}).get("share") or "")
            if share:
                self._record_service(f"share:{share}", _share_outcome(parsed, result))

        elif tool_name == "run_ldap_enum":
            if parsed.get("nothing_visible"):
                new = "restricted"
            elif parsed.get("entries"):
                new = "ok"
            elif parsed.get("bind_required"):
                new = "restricted"
            elif parsed.get("root_dse") and not parsed.get("searched"):
                # The rootDSE answered and no search was ever sent. v0.7.0
                # called this "restricted" and passed the check with "the
                # target refused anonymous enumeration" - a refusal nobody had
                # asked for. A session that stopped after the first call would
                # have reported a hardened directory it never tested.
                new = "rootdse_only"
            elif parsed.get("root_dse"):
                new = "restricted"
            else:
                new = "denied"
            self.ldap_outcome = best_ad_outcome(self.ldap_outcome, new)
            dn = (parsed.get("root_dse") or {}).get("defaultNamingContext") or [""]
            dn = dn[0] if isinstance(dn, list) and dn else ""
            if not dn:   # OpenLDAP has naming contexts but no default one
                dn = next((c for c in parsed.get("naming_contexts") or []
                           if not c.lower().startswith("cn=")), "")
            if dn and not self.ldap_base_dn:
                try:
                    self.ldap_base_dn = validate_ldap_base_dn(dn)
                except Exception:  # noqa: BLE001
                    # Target-supplied text that is not a DN is not repeated
                    # into the report as an instruction to search it.
                    pass
            self._add_hostnames(parsed)

        elif tool_name == "fetch_page":
            status = parsed.get("status")
            if status is None and not tool_input.get("vhost"):
                self.bare_failed.add(int(tool_input.get("port", 80)))
            if isinstance(status, int) and status > 0:
                port = int(tool_input.get("port", 80))
                best = self.responded.get(port)
                if best is None or _status_rank(status) > _status_rank(best):
                    self.responded[port] = status
                if port in self.open_ports and port not in self.web_ports:
                    # nmap could not name it, but it just served a page.
                    self.web_ports[port] = bool(tool_input.get("https"))
                    self.non_content_http.pop(port, None)
                self._add_hostnames({"hostnames": parsed.get("hostnames_seen")})
                wants = parsed.get("wants_vhost")
                if wants:
                    self._add_hostnames({"hostnames": [wants]})
                    self.main_site[port] = wants
                    self.sites.setdefault((wants, port), bool(tool_input.get("https")))

        elif tool_name == "run_crawl":
            port = int(tool_input.get("port", 80))
            for page in parsed.get("pages") or []:
                status = page.get("status")
                best = self.responded.get(port)
                if isinstance(status, int) and (best is None or _status_rank(status) > _status_rank(best)):
                    self.responded[port] = status
            self._add_hostnames({"hostnames": parsed.get("hostnames_seen")})

        elif tool_name == "run_snmp_check":
            if parsed.get("answered"):
                self._record_service("snmp", "ok")

        elif tool_name == "searchsploit_lookup":
            q = (tool_input.get("query") or "").strip()
            if q:
                self.searchsploit_queries.append(q)

    def seed_from_state(self, previous: dict | None) -> None:
        """
        Carry an earlier session's work forward.

        Only ACTIONS are carried, never findings. A port that was open last
        week is not evidence it is open now - lab machines are redeployed and
        their addresses reused - so the surface still has to be established by
        this session's scan. What does carry is what was already DONE, so a
        follow-up run is not marked down for skipping a fuzz it completed.

        Everything here has been through state.normalise, and hostnames are
        re-checked against is_vhost_candidate on the way in regardless.
        """
        if not previous:
            return
        actions = previous.get("actions") or {}
        self.prior_fingerprinted |= {
            int(p) for p in actions.get("fingerprinted", []) if isinstance(p, int)
        }
        self.prior_enumerated |= {
            int(p) for p in actions.get("enumerated", []) if isinstance(p, int)
        }
        self.prior_vhost_fuzzed |= {
            d for d in actions.get("vhost_fuzzed", [])
            if isinstance(d, str) and is_vhost_candidate(d)
        }
        # Only an outcome counts. A snapshot from before v1.5.1 stored
        # dns_enumerated=True for any call, PTR-only and timed-out ones
        # included, so it is re-verified rather than trusted.
        self.prior_dns_outcome = best_dns_outcome(str(actions.get("dns_outcome") or ""))
        self.prior_dns_enumerated = self.prior_dns_outcome == "ok"
        self.prior_smb_outcome = best_ad_outcome(str(actions.get("smb_outcome") or ""))
        self.prior_ldap_outcome = best_ad_outcome(str(actions.get("ldap_outcome") or ""))
        for port, outcome in (actions.get("enum_outcome") or {}).items():
            self.prior_enum_outcome[int(port)] = outcome
        for port, outcome in (actions.get("fingerprint_outcome") or {}).items():
            self.prior_fingerprint_outcome[int(port)] = outcome
        for key, outcome in (actions.get("service_outcome") or {}).items():
            if isinstance(key, str) and SERVICE_KEY.match(key) and outcome in _SERVICE_RANK:
                self.prior_service_outcome[key] = outcome
        self.prior_timestamp = str(previous.get("timestamp") or "")

    def _is_side_site(self, tool_input: dict) -> bool:
        """
        A directory scan of a named site that is not simply where the port
        redirects. It says nothing about the port's own default site.
        """
        vhost = str(tool_input.get("vhost") or "").strip().rstrip(".").lower()
        return bool(vhost) and tool_input.get("mode") != "vhost" \
            and vhost != self.main_site.get(int(tool_input.get("port", 80)))

    def _record_site(self, tool_input: dict, parsed: dict, result: dict) -> None:
        vhost = str(tool_input.get("vhost") or "").strip().rstrip(".").lower()
        if not vhost or not is_vhost_candidate(vhost):
            return
        port = int(tool_input.get("port", 80))
        outcome = _enum_outcome(parsed, result)
        # An empty site is an answer; a scan that broke off is not.
        self._record_service(f"site:{vhost}:{port}",
                             "ok" if outcome in ("ok", "empty") else "blocked")
        found = self.site_paths.setdefault(f"{vhost}:{port}", {})
        for r in (parsed.get("results") or [])[:200]:
            name = r.get("path") or r.get("input") if isinstance(r, dict) else None
            if isinstance(name, str) and name and not parsed.get("parse_warning"):
                found["/" + name.lstrip("/")] = r.get("status")

    def _add_sites(self, domain: str, tool_input: dict, parsed: dict) -> None:
        hits = [r for r in parsed.get("results") or [] if isinstance(r, dict)]
        if len(hits) > MAX_SITES_FROM_FUZZ:
            return               # a wildcard that calibration missed
        for r in hits:
            name = f"{r.get('input')}.{domain}".strip().lower()
            if is_vhost_candidate(name):
                self.hostnames.add(name)
                self.sites.setdefault((name, int(tool_input.get("port", 80))),
                                      bool(tool_input.get("https")))

    def _record_service(self, key: str, outcome: str) -> None:
        if SERVICE_KEY.match(key):
            self.service_outcome[key] = best_service_outcome(
                self.service_outcome.get(key, ""), outcome)
            # The server spoke the protocol, so the port is that service whatever
            # nmap called it. A slow scan can leave FTP on 2121 as a guess, and
            # it was reported UNCOVERED after the FTP tool had examined it.
            name, _, port = key.partition(":")
            ports = {"ftp": self.ftp_ports, "rsync": self.rsync_ports,
                     "redis": self.redis_ports}.get(name)
            if ports is not None and port.isdigit() and outcome in ("ok", "refused"):
                ports.add(int(port))
                self.guessed.discard(int(port))

    def _record_enum_outcome(self, port: int, parsed: dict, result: dict) -> None:
        # The best outcome a port has seen this session wins: two gobuster runs
        # on :80, one blocked and one that found paths, is an enumerated port,
        # not a blocked one. _OUTCOME_RANK orders them.
        new = _enum_outcome(parsed, result)
        current = self.enum_outcome.get(port)
        if current is None or _OUTCOME_RANK[new] > _OUTCOME_RANK[current]:
            self.enum_outcome[port] = new

    def _note_root_hits(self, port: int, parsed: dict) -> None:
        """A fuzz hit on the site root is a fetch of /, so record it as one."""
        if parsed.get("parse_warning"):
            return
        for r in parsed.get("results") or []:
            status = r.get("status") if is_root_hit(r) else None
            if isinstance(status, int) and status > 0:
                best = self.responded.get(port)
                if best is None or _status_rank(status) > _status_rank(best):
                    self.responded[port] = status

    def _add_paths(self, port: int, parsed: dict) -> None:
        """
        Record discovered paths. A partial scan still contributes what it
        found, and a scan whose output could not be read contributes nothing:
        storing paths from a run flagged `parse_warning` would put a hole in
        the record and call it a finding.
        """
        if parsed.get("parse_warning"):
            return
        bucket = self.paths.setdefault(port, {})
        for r in parsed.get("results", []) or []:
            if not isinstance(r, dict):
                continue
            name = r.get("path") or r.get("input")
            status = r.get("status")
            if not isinstance(name, str) or not name:
                continue
            path = name if name.startswith("/") else "/" + name
            bucket[path] = status

    def _add_hostnames(self, parsed: dict) -> None:
        # Every hostname becomes a vhost-fuzzing obligation in the coverage
        # gate, so anything that cannot be a vhost is refused here, whichever
        # parser produced it. parse_dig used to pass A-record IPs through and
        # each one became a MISS that nothing could satisfy.
        for name in parsed.get("hostnames", []) or []:
            if isinstance(name, str) and is_vhost_candidate(name):
                # Lowercased because DNS is case-insensitive. On a live domain
                # controller nmap reported AttacktiveDirectory.spookysec.local
                # and dig reported attacktivedirectory.spookysec.local, and the
                # set treated them as two hosts, so the gate demanded vhost
                # fuzzing twice for one machine.
                self.hostnames.add(name.strip().rstrip(".").lower())

    # --------------------------------------------------------------- summary
    def summary(self) -> dict:
        return {
            "scanned": self.scanned,
            "open_ports": sorted(self.open_ports),
            "services": {str(k): v for k, v in sorted(self.services.items())},
            "web_ports": sorted(self.web_ports),
            "hostnames": sorted(self.hostnames),
            "dns_open": self.dns_open,
            "dns_outcome": self.dns_outcome,
            "non_content_http": {str(k): v for k, v in sorted(self.non_content_http.items())},
            "paths": {
                str(port): dict(sorted(found.items()))
                for port, found in sorted(self.paths.items())
            },
            "smb_open": self.smb_open,
            "ldap_open": self.ldap_open,
            "smb_outcome": self.smb_outcome,
            "ldap_outcome": self.ldap_outcome,
            "enum_outcome": {str(k): v for k, v in sorted(self.enum_outcome.items())},
            "fingerprint_outcome": {
                str(k): v for k, v in sorted(self.fingerprint_outcome.items())
            },
            "scan_scope": self.scan_scope,
            "filtered_ports": sorted(self.filtered_ports),
            "ftp_ports": sorted(self.ftp_ports),
            "rsync_ports": sorted(self.rsync_ports),
            "redis_ports": sorted(self.redis_ports),
            "nfs_open": self.nfs_open,
            "rpcbind_open": self.rpcbind_open,
            "smb_shares": list(self.smb_shares),
            "sites": [f"{h}:{p}" for h, p in sorted(self.sites)],
            "site_paths": {k: v for k, v in sorted(self.site_paths.items()) if v},
            "service_outcome": dict(sorted(self.service_outcome.items())),
        }


@dataclass
class Check:
    name: str
    satisfied: bool
    detail: str
    # True when a PREVIOUS session did this work, not this one. Coverage is
    # cumulative across sessions, but a check satisfied by an earlier run has
    # to say so: reporting prior work as if it happened today is exactly the
    # "absence implied rather than stated" failure this gate exists to catch.
    from_prior: bool = False
    # Finer-grained than satisfied/not. "pass" and "prior" are satisfied;
    # "miss" never ran; "empty" ran and found nothing; "blocked" ran but
    # produced no readable result; "partial" timed out with some. The last
    # three are the cases a bare pass/fail hid - a step that ran but did not
    # produce the evidence it was supposed to.
    state: str = "pass"

    def __post_init__(self):
        # A check built as unsatisfied without a state used to keep the
        # default "pass": the console printed a PASS badge on a failed check,
        # and the early-finish return (which looks for "miss") never saw it.
        # Found on the first homelab run in v0.10.2, where "Open ports found"
        # read PASS beside "1/2 checks satisfied". Unsatisfied with no stated
        # outcome means never attempted.
        if not self.satisfied and self.state in ("pass", "prior"):
            self.state = "miss"


def _evidence_check(name: str, now_outcome: str | None, prior_outcome: str | None,
                    when: str, responded: int | None = None) -> Check:
    """
    A check whose pass depends not on whether a tool ran but on whether it
    produced usable evidence.

    `now_outcome` / `prior_outcome` are "ok" | "partial" | "empty" | "blocked"
    | None (never run), for this session and for a carried-forward one.

    Only "ok" is a clean pass. "partial", "empty" and "blocked" ran but did
    not finish the job, so they are gaps with a state that says which, rather
    than a green tick over a scan that found nothing or was turned away. A
    prior clean result stands in for a missing or failed one this session,
    because the work was genuinely done before; a prior gap does not paper over
    a gap now.
    """
    ok = "the tool ran and returned usable results"
    gap = {
        "partial": "the scan was cut short or lost requests; MISSING IS NOT ABSENT, so this "
                   "is not a finished enumeration",
        # Reached only when nothing fetched a page from this port: the
        # corroborated case returns a pass above.
        "empty": (
            f"the scan ran but found nothing, and the only fetch of this port "
            f"returned HTTP {responded}, which shows the server answered but "
            f"not that it serves content - fetch / before trusting the blank"
        ) if responded else (
            "the scan ran but found nothing, which on a live service is "
            "unusual - fetch / to check the target is up rather than trusting "
            "the blank"
        ),
        "blocked": "the scan produced no readable result (blocked, timed out, or "
                   "errored); it did not really run",
    }
    if now_outcome == "ok":
        return Check(name, True, ok, state="pass")
    # An empty scan against a service something actually fetched a page from is
    # a finished piece of work, not an open gap: the site was seen and it has
    # nothing more to find. Left as a gap it made a correct session exit 3 and
    # could never be satisfied on a stock single-page site, and a gate that
    # flags correct work teaches you to ignore it. v0.5.11 cleared the same
    # shape of defect when a hostname check could never be satisfied.
    if now_outcome == "empty" and served_content(responded):
        return Check(
            name, True,
            f"the scan found nothing, and a page fetch on this port returned "
            f"HTTP {responded}, so the site was reached and genuinely has no "
            f"further content to find",
            state="pass",
        )
    if prior_outcome == "ok":
        stamp = f" ({when})" if when else ""
        return Check(name, True, f"{ok} in a previous session{stamp}",
                     from_prior=True, state="prior")
    if now_outcome in gap:
        return Check(name, False, gap[now_outcome], state=now_outcome)
    if prior_outcome in gap:
        stamp = f" ({when})" if when else ""
        return Check(name, False, f"{gap[prior_outcome]} (previous session{stamp})",
                     state=prior_outcome)
    return None  # never run anywhere; caller emits the plain miss


def coverage(surface: AttackSurface) -> list:
    """
    Compare methodology against surface. Returns an ordered list of Checks.

    Each rule states something a competent operator would have done given
    what was found. Rules only fire when the surface makes them applicable -
    a box with no web port is not marked down for having no gobuster run.
    """
    checks = []

    checks.append(
        Check(
            "Port scan performed",
            surface.scanned,
            "nmap ran" if surface.scanned else "no port scan was run at all",
        )
    )

    if not surface.scanned:
        # Nothing else can be judged without a scan.
        return checks

    if surface.scan_scope:
        checks.append(_scope_check(surface))

    if not surface.open_ports:
        checks.append(
            Check(
                "Open ports found",
                False,
                "the scan ran and found no open ports - before concluding anything, "
                "confirm the target is up and is the machine you meant (for HTB or "
                "THM, that the VPN is connected)",
                state="empty",
            )
        )
        return checks

    for port in sorted(surface.web_ports):
        fp_name = f"Web service on {port} fingerprinted"
        fp = _evidence_check(
            fp_name,
            surface.fingerprint_outcome.get(port),
            surface.prior_fingerprint_outcome.get(port),
            surface.prior_timestamp,
            surface.responded.get(port),
        )
        checks.append(fp or Check(
            fp_name, False,
            f"port {port} serves HTTP but was never fingerprinted", state="miss"))

        en_name = f"Web service on {port} content-enumerated"
        en = _evidence_check(
            en_name,
            surface.enum_outcome.get(port),
            surface.prior_enum_outcome.get(port),
            surface.prior_timestamp,
            surface.responded.get(port),
        )
        named = sorted(k.split(":")[1] for k, v in surface.service_outcome.items()
                       if k.startswith("site:") and k.endswith(f":{port}") and v == "ok")
        if named and port in surface.bare_failed and not (en and en.satisfied):
            # The server hangs up on anyone who does not name a site.
            en = Check(en_name, True, "nothing is served by address alone; enumerated "
                       f"through {', '.join(named[:3])}")
        checks.append(en or Check(
            en_name, False,
            f"port {port} serves HTTP but no directory enumeration was run",
            state="miss"))

    for port, why in sorted(surface.non_content_http.items()):
        checks.append(
            Check(
                f"Port {port} correctly excluded from web checks",
                True,
                f"{why} - directory enumeration would not be meaningful here",
            )
        )

    if surface.dns_open:
        checks.append(_dns_check(surface))

    # A Windows host with SMB or LDAP exposed and no attempt made against
    # either is a real gap: on a domain controller that is where the surface
    # actually is, and the web port is usually a decoy.
    for open_, outcome, prior, name, missing in (
        (surface.smb_open, surface.smb_outcome, surface.prior_smb_outcome,
         "SMB enumerated anonymously",
         "SMB is exposed but no anonymous share or domain enumeration was attempted"),
        (surface.ldap_open, surface.ldap_outcome, surface.prior_ldap_outcome,
         "LDAP enumerated anonymously",
         "LDAP is exposed but no anonymous bind was attempted"),
    ):
        if not open_:
            continue
        # Whichever session did better stands, and the check says which.
        effective = best_ad_outcome(outcome, prior)
        from_prior = bool(prior) and effective == prior and effective != best_ad_outcome(outcome)
        stamp = f" ({surface.prior_timestamp})" if from_prior and surface.prior_timestamp else ""
        if effective == "ok":
            checks.append(Check(name, True,
                                "anonymous enumeration returned data"
                                + (f" in a previous session{stamp}" if from_prior else ""),
                                from_prior=from_prior, state="prior" if from_prior else "pass"))
        elif effective == "restricted":
            # Satisfied: the question was asked and the target answered it.
            # A hardened host is a finding, not an outstanding task.
            checks.append(Check(name, True,
                                "the target refused anonymous enumeration, which is "
                                "correct configuration and a result in itself"
                                + (f", recorded in a previous session{stamp}" if from_prior else ""),
                                from_prior=from_prior, state="prior" if from_prior else "pass"))
        elif effective == "rootdse_only":
            dn = f" ({surface.ldap_base_dn})" if surface.ldap_base_dn else ""
            checks.append(Check(name, False,
                                "only the rootDSE was read, so whether the directory answers "
                                "an anonymous search was never tested - call run_ldap_enum "
                                f"again with base_dn set to the defaultNamingContext{dn}",
                                state="miss"))
        elif effective == "denied":
            checks.append(Check(name, False,
                                "the enumeration did not produce a readable result",
                                state="blocked"))
        else:
            checks.append(Check(name, False, missing, state="miss"))

    checks += _footprint_checks(surface)

    # Vhost fuzzing sends a Host header to a WEB server. With no content web
    # port there is nothing to send it to, so raising the obligation would be
    # a check no session could satisfy - the shape v0.5.11 cleared when an IP
    # address became a hostname. This became reachable in v0.7.0: the LDAP
    # rootDSE yields hostnames on domain controllers that serve no web at all.
    hostnames_to_check = sorted(surface.hostnames) if surface.web_ports else []
    if surface.hostnames and not surface.web_ports:
        checks.append(Check(
            f"Hostnames found ({len(surface.hostnames)}) correctly not vhost-fuzzed",
            True,
            "no web service is exposed, so there is nothing to send a Host "
            "header to; add them to /etc/hosts if a web port appears later",
            state="pass",
        ))

    for host in hostnames_to_check:
        if is_infrastructure_hostname(host):
            checks.append(
                Check(
                    f"Hostname {host} correctly skipped for vhost fuzzing",
                    True,
                    "names the hosting environment, not the application - "
                    "nothing is served under it",
                )
            )
            continue
        now = any(vhost_covered(host, d) for d in surface.vhost_fuzzed)
        prior = any(vhost_covered(host, d) for d in surface.prior_vhost_fuzzed)
        if not (now or prior) and any(vhost_covered(host, d) for d in surface.vhost_unfinished):
            checks.append(Check(
                f"Virtual hosts fuzzed for {host}", False,
                "the fuzz ran but failed, timed out or lost requests, so finding "
                "nothing proves nothing", state="partial"))
            continue
        checks.append(_did(
            f"Virtual hosts fuzzed for {host}",
            now, prior,
            _vhost_detail(host, surface.vhost_fuzzed) if now else "vhost fuzzing ran",
            _vhost_detail(host, surface.vhost_fuzzed),
            surface.prior_timestamp,
        ))

    checks += _uncovered_checks(surface)
    return checks


# --------------------------------------------------------------------------- #
# footprinting (v1.5.0)
# --------------------------------------------------------------------------- #
_SAFE_LABEL = re.compile(r"[^A-Za-z0-9 ._/()+:-]")


def _service_check(name: str, key: str, surface: "AttackSurface", missing: str,
                   ok: str, refused: str) -> Check:
    now = surface.service_outcome.get(key, "")
    prior = surface.prior_service_outcome.get(key, "")
    effective = best_service_outcome(now, prior)
    from_prior = bool(prior) and effective == prior and effective != best_service_outcome(now)
    stamp = (f" in a previous session ({surface.prior_timestamp})" if surface.prior_timestamp
             else " in a previous session") if from_prior else ""
    if effective == "ok":
        return Check(name, True, ok + stamp, from_prior=from_prior,
                     state="prior" if from_prior else "pass")
    if effective == "refused":
        return Check(name, True, refused + stamp, from_prior=from_prior,
                     state="prior" if from_prior else "pass")
    if effective == "blocked":
        return Check(name, False, "the tool ran but got no readable answer from the "
                     "service (timed out, reset, or not what it claimed to be)",
                     state="blocked")
    return Check(name, False, missing, state="miss")


def _footprint_checks(surface: "AttackSurface") -> list:
    """
    One check per non-web service this agent has a read-only tool for. Before
    v1.5.0 these had no rule at all, so a box whose interesting services were
    FTP and NFS could pass the gate on its web port alone.
    """
    checks = []
    for port in sorted(surface.ftp_ports):
        checks.append(_service_check(
            f"FTP on {port} checked for anonymous access", f"ftp:{port}", surface,
            f"port {port} runs FTP but its banner and anonymous login were never "
            f"checked (run_ftp_enum)",
            "anonymous login was accepted and the top-level directory listed",
            "the banner was read and the anonymous login was refused, which is "
            "correct configuration and a result in itself"))

    for port in sorted(surface.rsync_ports):
        checks.append(_service_check(
            f"rsync modules listed on {port}", f"rsync:{port}", surface,
            f"port {port} runs rsync but its modules were never listed (run_rsync_list)",
            "the daemon listed its modules without a password",
            "the daemon answered and listed no modules"))

    for port in sorted(surface.redis_ports):
        checks.append(_service_check(
            f"Redis on {port} checked for a password", f"redis:{port}", surface,
            f"port {port} runs Redis but nobody asked whether it needs a password "
            f"(run_redis_check)",
            "it answered PING without a password, so anyone who can reach it can use it",
            "it answered and wants a password or refuses remote clients, which is "
            "correct configuration and a result in itself"))

    for port, service in sorted(surface.doors.items()):
        checks.append(_service_check(
            f"{service} on {port} asked who it lets in", f"door:{service}:{port}", surface,
            f"port {port} runs {service} and nobody asked whether it works without a login "
            f"(run_door_check with service='{service}', port={port})",
            f"it works without a login: {doors.OPEN_MEANS.get(service, 'anyone can use it')}",
            "it answered, and nothing was open without a login as far as one question shows"))

    if quiet := _quiet_dc_ports(surface):
        names = ", ".join(f"{p} {ad.QUIET_DC_PORTS[p]}" for p in quiet)
        checks.append(Check(
            "Domain controller ports accounted for", True,
            f"{names}: these tell a stranger nothing. What the domain gives away without a "
            f"login is asked for through LDAP, SMB and DNS, which have their own checks"))
    for port in sorted(surface.rdp_ports):
        checks.append(Check(f"RDP on {port} fingerprinted", True,
                            "nmap read its certificate or host names; it offers nothing more "
                            "without a login"))
    for port, has_version in sorted(surface.ssh_ports.items()):
        if has_version:
            checks.append(Check(
                f"SSH on {port} fingerprinted", True,
                "nmap read the version and host keys, which is the whole of a "
                "read-only look at SSH", state="pass"))

    if surface.rpcbind_open:
        if surface.rpc_programs_by_nmap:
            checks.append(Check(
                "RPC services listed", True,
                f"nmap's rpcinfo script listed {surface.rpc_programs_by_nmap} "
                f"registered programs", state="pass"))
        else:
            checks.append(_service_check(
                "RPC services listed", "rpc", surface,
                "rpcbind is open on 111 but the programs it advertises were never "
                "listed (run_rpcinfo)",
                "rpcinfo listed the registered programs",
                "the portmapper answered with no registered programs"))

    if surface.nfs_open:
        checks.append(_service_check(
            "NFS exports listed", "nfs", surface,
            "NFS is advertised but its exports were never listed (run_nfs_enum)",
            "showmount listed the exports and who may mount them",
            "mountd answered and offered no exports, or refused to list them"))

    for (host, port), https in sorted(surface.sites.items())[:MAX_SITE_CHECKS]:
        checks.append(_service_check(
            f"Site {host} on {port} content-enumerated", f"site:{host}:{port}", surface,
            f"{host} is its own site on port {port} and nobody looked inside it (fetch_page "
            f"and run_gobuster or run_ffuf with vhost='{host}'"
            + (", https=true)" if https else ")"),
            "directory enumeration ran against this site", ""))
    if "snmp" in {*surface.service_outcome, *surface.prior_service_outcome}:
        checks.append(_service_check(
            "SNMP asked for its description", "snmp", surface, "",
            "it answers the default community string 'public', so anyone can read it", ""))

    for share in sorted(surface.smb_shares, key=lambda x: x.lower() in parsers.DC_SHARES)[
            :MAX_SHARE_CHECKS]:
        checks.append(_service_check(
            f"SMB share {share} contents listed", f"share:{share}", surface,
            f"the null session listed a non-default share '{share}' but its "
            f"contents were never listed (run_smb_share_list)",
            "the top level was listed over the null session",
            "the share refused the null session, so its name is all that leaks"))
    return checks


def _quiet_dc_ports(surface: "AttackSurface") -> list:
    if not ad.is_domain_controller(surface.open_ports):
        return []
    return sorted(set(ad.QUIET_DC_PORTS) & set(surface.open_ports))


def _claimed_ports(surface: "AttackSurface") -> set:
    """Open ports some check already speaks for."""
    claimed = set(surface.web_ports) | set(surface.non_content_http)
    claimed |= set(surface.ftp_ports) | set(surface.rpc_aux_ports)
    # SSH is claimed even without a version: a banner and host keys are all
    # a read-only look can get, and nmap already tried for both.
    claimed |= set(surface.ssh_ports) | set(surface.rsync_ports)
    claimed |= set(surface.redis_ports) | set(surface.rdp_ports) | set(surface.doors)
    claimed |= set(_quiet_dc_ports(surface))
    # Windows hands out dynamic RPC endpoints from 49152 up, and an all-ports
    # sweep finds a dozen of them. They are the service on 135, which is
    # reported in its own right, so they are not a dozen more gaps.
    if 135 in surface.open_ports:
        claimed |= {p for p, label in surface.services.items()
                    if p >= 49152 and (label or "").split(" ", 1)[0] in ("msrpc", "ncacn_http")}
    if surface.dns_open:
        claimed.add(53)
    for port, label in surface.services.items():
        svc = (label or "").split(" ", 1)[0]
        if surface.smb_open and (port in (139, 445) or svc in ("microsoft-ds", "netbios-ssn")):
            claimed.add(port)
        if surface.ldap_open and (port in (389, 636, 3268, 3269) or svc.startswith("ldap")):
            claimed.add(port)
        if svc == "domain":
            claimed.add(port)
    if surface.rpcbind_open:
        claimed.add(111)
    if surface.nfs_open:
        claimed.add(2049)
    return claimed


def _uncovered_checks(surface: "AttackSurface") -> list:
    """
    Every open port nothing above examined. Not satisfied, because nobody
    looked; and not a MISS, because the model has no tool for it and handing
    the finish back would only cost a turn. UNCOVERED says exactly that: the
    report is honest that "N/N" does not include this port, and the operator
    knows to look by hand.
    """
    out = []
    for port in sorted(set(surface.open_ports) - _claimed_ports(surface)):
        label = _SAFE_LABEL.sub("", surface.services.get(port, "") or "")[:60].strip()
        if label and port in surface.guessed:
            label = f"something nmap could not identify (usually {label})"
        hint = doors.by_hand(surface.services.get(port, ""))
        out.append(Check(
            f"Service on port {port} examined", False,
            f"{label or 'an unidentified service'} is open but no tool in this agent "
            f"examines it beyond nmap's banner; look at it by hand"
            + (f". It is {hint}" if hint else ""),
            state="uncovered"))
    return out


def vhost_covered(host: str, fuzzed: str) -> bool:
    """
    Does a vhost fuzz against `fuzzed` cover the hostname `host`?

    Yes when it is the same name, or when `host` sits under `fuzzed`, because
    fuzzing FUZZ.<domain> is what discovers names under that domain.

    This used to be a substring test in both directions, which meant any short
    fuzzed string satisfied every hostname containing it: one fuzz against
    "htb" marked box.htb, dev.box.htb and secret.internal.htb all covered, and
    a single character did the same. That is precisely the false pass this
    gate exists to prevent. A suffix match also requires the covering domain
    to have at least two labels, so a bare TLD cannot blanket-satisfy a run.
    """
    host = (host or "").strip().rstrip(".").lower()
    fuzzed = (fuzzed or "").strip().rstrip(".").lower()
    if not host or not fuzzed:
        return False
    if host == fuzzed:
        return True
    return "." in fuzzed and host.endswith("." + fuzzed)


def _did(name: str, now: bool, prior: bool, done_detail: str, missing_detail: str,
         when: str) -> Check:
    """
    One check, satisfied by this session or by a previous one.

    The satisfied flag is cumulative, which is the point of carrying state;
    the detail always says which session did the work, so a reader is never
    told something happened today when it happened last week.
    """
    if now:
        return Check(name, True, done_detail, state="pass")
    if prior:
        stamp = f" ({when})" if when else ""
        return Check(name, True, f"{done_detail} in a previous session{stamp}",
                     from_prior=True, state="prior")
    return Check(name, False, missing_detail, state="miss")


def _scope_check(surface: "AttackSurface") -> Check:
    """
    Whether every TCP port was looked at. UNCOVERED can only speak for ports
    the scan found: on THM VulnNet Internal the report said 6 of 7 while
    Redis, on a port outside nmap's top 1000, went unmentioned.
    """
    name = "Every TCP port checked"
    if surface.scan_scope == "all":
        return Check(name, True, "all 65,535 TCP ports were swept and the open ones scanned "
                     "in detail" + (f"; {surface.scan_note}" if surface.scan_note else ""),
                     state="pass")
    if surface.scan_note:
        # The sweep was tried and could not be completed: not worth a retry.
        return Check(name, False, surface.scan_note, state="partial")
    seen = ("only the 1000 most common ports were checked" if surface.scan_scope == "top1000"
            else "only a hand-picked list of ports was checked")
    return Check(name, False, f"{seen}, so a service on any other port would not appear "
                 f"in this report (run_nmap with ports='all')", state="miss")


def _dns_check(surface: "AttackSurface") -> Check:
    name = "DNS service enumerated"
    if surface.dns_outcome == "ok":
        return Check(name, True, "a zone transfer was attempted and the server answered",
                     state="pass")
    if surface.prior_dns_outcome == "ok":
        stamp = f" ({surface.prior_timestamp})" if surface.prior_timestamp else ""
        return Check(name, True, "a zone transfer was attempted and the server answered "
                     f"in a previous session{stamp}", from_prior=True, state="prior")
    if surface.dns_outcome == "blocked":
        return Check(name, False, "dig ran but the DNS server never answered (timed out "
                     "or unreachable)", state="blocked")
    if surface.dns_outcome == "partial":
        if surface.hostnames:
            # A domain is known, so the model can fix this: hand it back.
            return Check(name, False, "only a reverse (PTR) lookup ran; run_dns_enum "
                         "again with a domain to try a zone transfer and record lookups",
                         state="miss")
        return Check(name, False, "only a reverse (PTR) lookup ran because no domain is "
                     "known yet, so no zone transfer was tried", state="partial")
    return Check(name, False,
                 "port 53 is open but no zone transfer or record lookup was attempted",
                 state="miss")


def _vhost_detail(host: str, fuzzed: set) -> str:
    # This used to read "vhost fuzzing ran" whenever ANY vhost fuzz had run,
    # printed beside a MISS for a host that was never fuzzed. The detail has
    # to describe this host, and on a miss say what was fuzzed instead.
    matched = sorted(d for d in fuzzed if vhost_covered(host, d))
    if matched:
        return f"vhost fuzzing ran against {', '.join(matched)}"
    if fuzzed:
        return (f"hostname '{host}' was discovered but vhost fuzzing only ran "
                f"against {', '.join(sorted(fuzzed))}")
    return f"hostname '{host}' was discovered but never used for vhost fuzzing"


def coverage_summary(checks: list) -> dict:
    done = sum(1 for c in checks if c.satisfied)
    return {
        "total": len(checks),
        "satisfied": done,
        "complete": done == len(checks),
        "missed": [c.name for c in checks if not c.satisfied],
        # Satisfied by an earlier session rather than this one. Reported
        # separately so "5/5 complete" cannot quietly mean "this run did
        # nothing and inherited a pass".
        "from_prior": [c.name for c in checks if c.satisfied and c.from_prior],
        # Ran but produced no usable evidence. A bare miss means "never done";
        # these mean "attempted and came back empty, blocked or cut short",
        # which needs a different response - check the box is up, not do the
        # step you already did.
        "empty": [c.name for c in checks if c.state == "empty"],
        "blocked": [c.name for c in checks if c.state == "blocked"],
        "partial": [c.name for c in checks if c.state == "partial"],
        # Open ports with no tool behind them. Listed apart from "missed" in
        # spirit, though they are in it too: the session did not fail to do
        # something it could, it reached the edge of what this agent does.
        "uncovered": [c.name for c in checks if c.state == "uncovered"],
    }


# --------------------------------------------------------------------------- #
# returning an early finish
# --------------------------------------------------------------------------- #
def unattempted(checks: list) -> list:
    """
    The gaps a session can still act on: checks never attempted.

    Only MISS. A step that ran and came back blocked, empty or cut short has
    already been tried, and sending the model back to repeat it is the retry
    loop v0.5 spent several releases removing. A MISS is different: nothing
    was tried, and the model declared itself finished anyway. That is
    completion bias, and on the first live AD run it cost the session its
    exit code - "I have a solid, complete picture", with two hostnames never
    fuzzed and port 80 open.
    """
    return [c for c in checks if not c.satisfied and getattr(c, "state", "") == "miss"]


def gate_message(gaps: list) -> str:
    """
    What the model is told when its finish is returned. Every name and detail
    here is this project's own check text; the only target-derived parts are
    hostnames and a base DN, both validated before they reached a check.
    """
    lines = [
        "finish_session was NOT accepted. The coverage check found steps that "
        "were never attempted:",
        "",
    ]
    lines += [f"- {c.name}: {c.detail}" for c in gaps]
    lines += [
        "",
        "Do these now. If one genuinely cannot be done, say why in your "
        "summary instead. Then call finish_session again with the complete "
        "payload. This will be returned to you once only; the next "
        "finish_session is accepted whatever it says, and any remaining gap "
        "is reported as incomplete.",
    ]
    return "\n".join(lines)

