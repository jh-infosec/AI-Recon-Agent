"""
ad.py
=====
Reading what an Active Directory host says about itself without a login.

Everything here works on output the tools in tools/recon.py already collected
anonymously: nmap's own scripts, the LDAP rootDSE, null-session RPC and DNS.
Nothing in this module talks to a target, and nothing here tries a password,
guesses a username or asks Kerberos for a ticket. See architecture.md.
"""

import base64
import binascii
import re
from datetime import datetime, timezone

# Kerberos refuses a clock that is more than five minutes out, which is worth
# knowing before anyone spends an evening on KRB_AP_ERR_SKEW.
KERBEROS_TOLERANCE = 300

FUNCTIONAL_LEVELS = {
    "0": "Windows 2000", "1": "Windows 2003 interim", "2": "Windows Server 2003",
    "3": "Windows Server 2008", "4": "Windows Server 2008 R2", "5": "Windows Server 2012",
    "6": "Windows Server 2012 R2", "7": "Windows Server 2016 to 2022",
    "10": "Windows Server 2025"}

WINDOWS_BUILDS = {
    "7601": "Windows 7 or Server 2008 R2", "9200": "Windows 8 or Server 2012",
    "9600": "Windows 8.1 or Server 2012 R2", "14393": "Windows 10 1607 or Server 2016",
    "17763": "Windows 10 1809 or Server 2019", "19041": "Windows 10 2004",
    "20348": "Windows Server 2022", "22621": "Windows 11 22H2", "26100":
    "Windows 11 24H2 or Server 2025"}

# What a domain controller listens on that has nothing to say to a stranger.
# LDAP, SMB and DNS are where it does, and each has its own check.
QUIET_DC_PORTS = {88: "Kerberos", 135: "RPC endpoint mapper", 464: "Kerberos password change",
                  593: "RPC over HTTP", 9389: "AD web services"}

SRV_QUERIES = ("_ldap._tcp.dc._msdcs", "_kerberos._tcp", "_gc._tcp")

_NTLM = re.compile(r"^\s*(DNS_Computer_Name|DNS_Domain_Name|DNS_Tree_Name|NetBIOS_Domain_Name|"
                   r"Product_Version):\s*(\S+)", re.MULTILINE)
_KRB_TIME = re.compile(r"server time: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)Z")
_SMB_TIME = re.compile(r"date:\s*(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)")
_DISP = re.compile(r"Account: (?P<name>[^\t\n]+)\tName: (?P<full>[^\t\n]*)\tDesc: ?(?P<desc>[^\n]*)$",
                   re.MULTILINE)


def is_domain_controller(ports) -> bool:
    ports = set(ports or ())
    return 88 in ports and bool(ports & {389, 636, 3268}) and bool(ports & {445, 139})


def ldif_value(encoded: bool, value: str) -> str:
    """An LDIF value as text. `attr:: x` is base64, used for any accent."""
    if not encoded:
        return value
    try:
        raw = base64.b64decode(value, validate=True)
        return raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return "(binary value)"


def _utc(text: str, fmt: str):
    try:
        return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def clock_note(seen, started, finished) -> dict:
    """
    How far the target's clock is from ours. It was read at some moment during
    the scan, so only what lies outside the scan's own duration is certain.
    """
    if not (seen and started and finished):
        return {}
    ahead = (seen - finished).total_seconds()
    behind = (started - seen).total_seconds()
    off = ahead if ahead > 0 else -behind if behind > 0 else 0
    if abs(off) <= KERBEROS_TOLERANCE:
        return {"target_time": seen.isoformat(), "result":
                "clock is within 5 minutes of ours, which Kerberos accepts"}
    minutes = round(abs(off) / 60)
    return {"target_time": seen.isoformat(), "offset_seconds": int(off), "result":
            f"clock is about {minutes} minutes {'ahead of' if off > 0 else 'behind'} ours. "
            f"Kerberos refuses more than 5, so Kerberos tools run by hand need the time matched"}


def read_nmap_host(host: dict, started=None, finished=None) -> dict:
    """What nmap's scripts say about the machine: signing, clock, Windows build."""
    out, names = {}, []
    host_scripts = host.get("host_scripts") or {}
    signing = host_scripts.get("smb2-security-mode") or host_scripts.get("smb-security-mode") or ""
    low = " ".join(signing.lower().split())
    if low:
        if "not required" in low or "signing: disabled" in low or "signing disabled" in low:
            out["smb_signing"] = "NOT required, so this host would accept a relayed login"
        elif "required" in low:
            out["smb_signing"] = "required, so logins cannot be relayed to it over SMB"
    seen = None
    if m := _SMB_TIME.search(host_scripts.get("smb2-time", "")):
        seen = _utc(m.group(1), "%Y-%m-%dT%H:%M:%S")
    for p in host.get("ports") or []:
        if not seen and (m := _KRB_TIME.search(p.get("extrainfo") or "")):
            seen = _utc(m.group(1), "%Y-%m-%d %H:%M:%S")
        for script, text in (p.get("scripts") or {}).items():
            if not script.endswith("ntlm-info"):
                continue
            info = dict(_NTLM.findall(text or ""))
            for key in ("DNS_Computer_Name", "DNS_Domain_Name", "DNS_Tree_Name"):
                if info.get(key) and info[key].lower() not in names:
                    names.append(info[key].lower())
            build = (info.get("Product_Version") or "").split(".")[-1]
            if build.isdigit():
                out["windows"] = f"{WINDOWS_BUILDS.get(build, 'Windows')} (build {build})"
    if clock := clock_note(seen, started, finished):
        out["clock"] = clock
    if names:
        out["ntlm_names"] = names[:5]
    return out


def add_descriptions(users: list, text: str) -> None:
    """Merge querydispinfo's full names and descriptions into the user list."""
    known = {u["name"]: u for u in users}
    for m in _DISP.finditer(text or ""):
        name = m.group("name").strip()
        entry = known.get(name)
        if entry is None:
            entry = {"name": name, "rid": ""}
            known[name] = entry
            users.append(entry)
        for key, value in (("full_name", m.group("full")), ("description", m.group("desc"))):
            if value.strip():
                entry[key] = value.strip()[:300]


def password_policy(text: str) -> dict:
    """The domain password policy, from `querydominfo 1` and `querydominfo 12`."""
    out = {}
    for key, pattern in (("min_length", r"Minimum password length:\s*(\d+)"),
                         ("history", r"remember x passwords\):\s*(\d+)"),
                         ("lockout_after", r"Lockout after bad attempts:\s*(\d+)")):
        if m := re.search(pattern, text or ""):
            out[key] = int(m.group(1))
    if out:
        out["complexity_required"] = "DOMAIN_PASSWORD_COMPLEX" in text
    if out.get("lockout_after") == 0:
        out["result"] = "accounts are never locked out"
    return out


# Windows writes the same description for these on every domain.
BUILT_IN = {"administrator", "guest", "krbtgt", "defaultaccount", "wdagutilityaccount"}


def notes_first(users: list) -> list:
    """Accounts with something written about them, the built-in ones last."""
    noted = [u for u in users if u.get("description") or u.get("full_name")]
    return sorted(noted, key=lambda u: (u["name"].lower() in BUILT_IN, not u.get("description")))


def with_notes_first(users: list, limit: int = 100) -> dict:
    """
    A user list for the model: everyone with a description in full, since that
    is where a stray password is written, then the rest by name alone.
    """
    noted = notes_first(users)
    plain = [u["name"] for u in users if not (u.get("description") or u.get("full_name"))]
    out = {"user_count": len(users), "users_with_notes": noted[:60],
           "other_users": plain[:limit]}
    if len(noted) > 60 or len(plain) > limit:
        out["user_list_cut"] = "the full list is in the report"
    return out
