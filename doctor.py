"""
doctor.py
=========
`python agent.py --check`: what this machine is missing, and how to get it.

It looks only at this machine. Nothing is sent anywhere, nothing is installed,
and the API key is reported as set or not set and never shown.
"""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import console
import contained
import paths

MIN_PYTHON = (3, 10)

# binary, what it is for, then its package per family. None: not in that
# distribution's own repositories as far as we know, so it goes under "by hand".
TOOLS = (
    ("nmap", "port scan (required)", "nmap", "nmap", "nmap", "nmap"),
    ("gobuster", "web folders", "gobuster", None, None, None),
    ("ffuf", "web folders and hidden sites", "ffuf", None, None, None),
    ("whatweb", "web fingerprint", "whatweb", None, None, None),
    ("searchsploit", "known exploit titles", "exploitdb", None, None, None),
    ("dig", "DNS", "bind9-dnsutils", "bind-utils", "bind", "bind-utils"),
    ("smbclient", "Windows shares", "smbclient", "samba-client", "smbclient", "samba-client"),
    ("rpcclient", "Windows accounts", "smbclient", "samba-client", "smbclient", "samba-client"),
    ("ldapsearch", "LDAP", "ldap-utils", "openldap-clients", "openldap", "openldap2-client"),
    ("snmpget", "SNMP", "snmp", "net-snmp-utils", "net-snmp", "net-snmp"),
    ("showmount", "NFS", "nfs-common", "nfs-utils", "nfs-utils", "nfs-client"),
    ("rpcinfo", "RPC", "rpcbind", "rpcbind", "rpcbind", "rpcbind"),
    ("rsync", "rsync", "rsync", "rsync", "rsync", "rsync"),
)
FAMILIES = {"debian": (2, "sudo apt install"), "fedora": (3, "sudo dnf install"),
            "arch": (4, "sudo pacman -S"), "suse": (5, "sudo zypper install")}
BY_HAND = {
    "gobuster": "https://github.com/OJ/gobuster/releases",
    "ffuf": "https://github.com/ffuf/ffuf/releases",
    "whatweb": "https://github.com/urbanadventurer/WhatWeb",
    "searchsploit": "https://gitlab.com/exploit-database/exploitdb",
}
SECLISTS = "git clone --depth 1 https://github.com/danielmiessler/SecLists ~/SecLists"


def system(path: str = "/etc/os-release") -> dict:
    """{"name", "version", "family"}; family is "" when it isn't one we know."""
    info = {}
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            info[key.strip()] = value.strip().strip("\"'")
    except OSError:
        return {"name": sys.platform, "version": "", "id": "", "family": ""}
    ids = [info.get("ID", ""), *info.get("ID_LIKE", "").split()]
    known = {"ubuntu": "debian", "rhel": "fedora", "centos": "fedora", "opensuse": "suse",
             "sles": "suse"}
    family = next((f for i in ids for f in (known.get(i, i),) if f in FAMILIES), "")
    return {"name": info.get("PRETTY_NAME") or info.get("NAME") or "Linux",
            "version": info.get("VERSION_ID", ""), "id": info.get("ID", ""), "family": family}


def _in_apt(package: str) -> bool:
    """Whether apt can install it here. Ubuntu lacks a few that Kali has."""
    try:
        r = subprocess.run(["apt-cache", "policy", package], capture_output=True, text=True,
                           timeout=20, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return True              # cannot tell; let apt be the one to say no
    return "Candidate:" in r.stdout and "Candidate: (none)" not in r.stdout


def package_for(binary: str, family: str):
    row = next((t for t in TOOLS if t[0] == binary), None)
    if not row or family not in FAMILIES:
        return None
    return row[FAMILIES[family][0]]


def install_hint(binary: str, fallback: str = "") -> str:
    """One line saying how to get a missing tool on this system."""
    family = system()["family"]
    package = package_for(binary, family)
    if package and (family != "debian" or _in_apt(package)):
        return f"`{FAMILIES[family][1]} {package}`"
    if binary in BY_HAND:
        return f"your system does not package it, see {BY_HAND[binary]}"
    return f"install the package that provides it (on Kali: {fallback or binary})"


def network_advice(info: dict) -> list:
    """How to allow the private network the SMB share tool needs."""
    lines = ["Listing SMB shares needs a private network, and this system refused one."]
    if info.get("family") == "debian":
        lines.append("bubblewrap is installed and was refused as well." if shutil.which("bwrap")
                     else "Install bubblewrap, which is allowed to make one: "
                          "sudo apt install bubblewrap")
        if info.get("id") == "ubuntu" and info.get("version") in ("23.10", "24.04", "24.10"):
            lines += ["On this Ubuntu it also needs its own security profile switched on:",
                      "  sudo apt install apparmor-profiles",
                      "  sudo install -m 0644 /usr/share/apparmor/extra-profiles/"
                      "bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict",
                      "  sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict"]
    else:
        lines.append("Install bubblewrap (bwrap) with your package manager and check again.")
    lines.append("Everything else works without it.")
    return lines


def check(out=print) -> int:
    """Print the report. 0 if everything is here, 1 if something is missing."""
    info, missing = system(), 0

    def line(ok: bool, text: str):
        nonlocal missing
        missing += not ok
        out(console.finding(text) if ok else console.warn(text))

    out(f"System: {info['name']}")
    line(sys.version_info[:2] >= MIN_PYTHON,
         f"Python {sys.version.split()[0]}" + ("" if sys.version_info[:2] >= MIN_PYTHON
                                               else " is too old; 3.10 or newer is needed"))
    libs = [n for n in ("anthropic", "yaml", "regex") if importlib.util.find_spec(n) is None]
    line(not libs, "Python packages" if not libs else
         f"Python packages missing ({', '.join(libs)}): pip install -r requirements.txt")
    out("API key: " + ("set" if os.environ.get("ANTHROPIC_API_KEY") else
                       "not set in this terminal (needed to run, not for this check)"))

    out("\nTools")
    packages, by_hand = [], []
    for binary, purpose, *_ in TOOLS:
        found = bool(shutil.which(binary))
        line(found, f"{binary:13} {purpose}" + ("" if found else "  MISSING"))
        if found:
            continue
        package = package_for(binary, info["family"])
        if package and (info["family"] != "debian" or _in_apt(package)):
            packages.append(package)
        else:
            by_hand.append(binary)

    out("\nWordlists")
    for label, path in (("web folders", paths.COMMON_WORDLIST),
                        ("hidden sites", paths.SUBDOMAIN_WORDLIST)):
        found = paths.relocate_wordlist(path)
        ok = Path(found).is_file()
        line(ok, f"{label:13} {found}" if ok else f"{label:13} MISSING")
    no_common = not Path(paths.relocate_wordlist(paths.COMMON_WORDLIST)).is_file()
    no_subs = not Path(paths.relocate_wordlist(paths.SUBDOMAIN_WORDLIST)).is_file()

    out("\nStaying on the target")
    how = contained.available()
    line(bool(how), f"private network for SMB shares ({how})" if how else
         "private network for SMB shares  NOT AVAILABLE")

    if missing:
        out("\nTo fix")
        if packages:
            out(f"  {FAMILIES[info['family']][1]} {' '.join(dict.fromkeys(packages))}")
        for binary in by_hand:
            out(f"  {binary}: not in your system's packages. "
                f"{BY_HAND.get(binary, 'Install it by hand.')}")
        if no_common or no_subs:
            if info["id"] == "kali":
                out("  sudo apt install seclists wordlists")
            else:
                out(f"  {SECLISTS}")
        if not how:
            for text in network_advice(info):
                out(f"  {text}")
        out("\nThe agent still runs without the optional ones. It says so when a tool is missing.")
    else:
        out("\nEverything is here.")
    return 1 if missing else 0
