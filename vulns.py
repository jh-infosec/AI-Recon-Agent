"""
Known vulnerabilities for a version nmap reported, from the NVD.

This is the one part of the agent that talks to the internet. It sends the
vendor, product and version ("apache http_server 2.4.49") to the US National
Vulnerability Database and nothing about the target: no address, no hostname.

This product uses the NVD API but is not endorsed or certified by the NVD.

What an answer means:
  a hit      the version number is in the range. Linux distributions fix bugs
             without changing that number, so it still has to be checked.
  no hit     NOT "safe". Since April 2026 many new entries no longer say which
             products they affect, so nothing can be matched to them.
  no answer  nobody knows. Reported as such.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import parsers
import safety

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
TIMEOUT = 40
GAP = 6.5              # 5 requests in 30 seconds is the limit without a key
MAX_REPLY = 40_000_000
SHOWN = 12
_PART = r"[a-z0-9][a-z0-9._+-]{0,60}"
_CPE = re.compile(rf"^(?:cpe:/a:)?({_PART}):({_PART}):(\d[a-z0-9._+-]{{0,60}})(?::({_PART}))?$")
# nmap's name for it, and the NVD's.
ALIASES = {
    ("igor_sysoev", "nginx"): ("f5", "nginx"), ("nginx", "nginx"): ("f5", "nginx"),
    ("mysql", "mysql"): ("oracle", "mysql"), ("redislabs", "redis"): ("redis", "redis"),
    ("vsftpd", "vsftpd"): ("vsftpd_project", "vsftpd"),
}
_cache: dict = {}
_last = [0.0]
_offline = [0.0]        # when the network last failed, so that ten lookups don't wait ten times


def _listed() -> set:
    try:
        return {h.lower() for h in safety.load_allowlist()}
    except safety.NotAuthorizedError:
        return set()


def _is_target(name: str) -> bool:
    """An address or a lab hostname where a vendor or product should be."""
    return bool(re.search(r"\d+\.\d+\.\d+\.\d+", name)) or name.endswith(parsers.LAB_SUFFIXES) or name in _listed()


def split_cpe(text: str) -> tuple:
    """(vendor, product, version, update), or ValueError."""
    m = _CPE.match(str(text or "").strip().lower())
    if not m:
        raise ValueError("expected the cpe nmap reported, such as cpe:/a:apache:http_server:2.4.49, "
                         "or vendor:product:version")
    vendor, product, version, update = m[1], m[2], m[3], m[4] or ""
    if _is_target(vendor) or _is_target(product) or version in _listed():
        raise ValueError("that is the target, not a product. Nothing about the target is ever sent")
    if "mariadb" in version:                 # nmap: cpe:/a:mysql:mysql:5.5.5-10.11.14-mariadb-0ubuntu0
        vendor = product = "mariadb"
        version = version.removeprefix("5.5.5-").partition("-")[0]
    version = re.split(r"-\d*(?:ubuntu|debian|deb|\d+\+deb)", version)[0]
    if not update and (p := re.fullmatch(r"([\d.]+)(p\d+)", version)):   # OpenSSH 8.2p1
        version, update = p[1], p[2]
    vendor, product = ALIASES.get((vendor, product), (vendor, product))
    return vendor, product, version, update


def _order(version: str) -> list:
    """2.4.9 before 2.4.49, and 1.0.2 before 1.0.2k."""
    return [(1, int(x), "") if x.isdigit() else (0 if x in ("alpha", "beta", "rc") else 2, 0, x)
            for x in re.findall(r"\d+|[a-z]+", version.lower())]


def _below(a: str, b: str) -> bool:
    x, y = _order(a), _order(b)
    while len(x) < len(y):         # 2.4 is 2.4.0
        x.append((1, 0, ""))
    while len(y) < len(x):
        y.append((1, 0, ""))
    return x < y


def _covers(match: dict, vendor: str, product: str, version: str, update: str) -> bool:
    if match.get("vulnerable") is not True:
        return False
    parts = re.split(r"(?<!\\):", str(match.get("criteria") or "").lower())
    if len(parts) < 7 or parts[3].replace("\\", "") != vendor or parts[4].replace("\\", "") != product:
        return False
    exact, exact_update = parts[5].replace("\\", ""), parts[6].replace("\\", "")
    if exact not in ("*", "-"):
        return (not _below(exact, version) and not _below(version, exact)
                and (exact_update in ("*", "-", "") or exact_update == update))
    ends = [match.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                   "versionEndIncluding", "versionEndExcluding")]
    if not any(ends):
        return exact == "*"
    si, sx, ei, ex = (str(e) if e else "" for e in ends)
    return not ((si and _below(version, si)) or (sx and not _below(sx, version))
                or (ei and _below(ei, version)) or (ex and not _below(version, ex)))


def _score(cve: dict) -> tuple:
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = [r for r in metrics.get(key) or [] if isinstance(r, dict)]
        rows.sort(key=lambda r: r.get("type") != "Primary")
        for r in rows:
            data = r.get("cvssData") or {}
            if isinstance(data.get("baseScore"), (int, float)):
                return float(data["baseScore"]), str(data.get("baseSeverity") or r.get("baseSeverity") or "").lower()
    return 0.0, ""


def _text(value, limit: int) -> str:
    return re.sub(r"[^\x20-\x7e]+", " ", str(value or "")).strip()[:limit]


def read_reply(reply: dict, vendor: str, product: str, version: str, update: str = "") -> list:
    """The CVEs whose own version range covers this version, most urgent first."""
    found = []
    for item in reply.get("vulnerabilities") or []:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not re.fullmatch(r"CVE-\d{4}-\d{4,8}", str(cve.get("id"))):
            continue
        if str(cve.get("vulnStatus")).lower() == "rejected":
            continue
        matches = [m for c in cve.get("configurations") or [] for n in c.get("nodes") or []
                   for m in n.get("cpeMatch") or [] if isinstance(m, dict)]
        if not any(_covers(m, vendor, product, version, update) for m in matches):
            continue
        score, severity = _score(cve)
        about = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
        about = _text(about, 400)
        found.append({"id": cve["id"], "score": score, "severity": _text(severity, 12),
                      "used_in_attacks": bool(cve.get("cisaExploitAdd")),
                      "about": about[:237] + "..." if len(about) > 240 else about})
    return sorted(found, key=lambda f: (not f["used_in_attacks"], -f["score"], f["id"]))


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _get(query: dict) -> dict:
    wait = GAP - (time.monotonic() - _last[0])
    if _last[0] and wait > 0:
        time.sleep(wait)
    _last[0] = time.monotonic()
    request = urllib.request.Request(f"{URL}?{urllib.parse.urlencode(query)}",
                                     headers={"User-Agent": "ai-recon-agent"})
    with urllib.request.build_opener(_Stay()).open(request, timeout=TIMEOUT) as r:
        reply = json.loads(r.read(MAX_REPLY))
    if not isinstance(reply, dict) or not isinstance(reply.get("vulnerabilities"), list):
        raise ValueError("the reply was not in the NVD's format")
    return reply


def lookup(cpe: str) -> dict:
    """Known vulnerabilities for one product version. Never raises."""
    try:
        vendor, product, version, update = split_cpe(cpe)
    except ValueError as e:
        return {"command": "nvd lookup (refused)", "returncode": 2, "stdout": "", "stderr": str(e),
                "timed_out": False}
    name = f"{vendor}:{product}:{version}" + (f":{update}" if update else "")
    if name in _cache:
        return _cache[name]
    parsed = {"product": name, "answered": False, "count": None, "known": [], "used_in_attacks": 0}
    error = ""
    try:
        if _offline[0] and time.monotonic() - _offline[0] < 120:
            raise ConnectionError("it could not be reached a moment ago")
        # Everything about the product, then the ranges are compared here. Asking
        # for one exact version only works for versions in the NVD's own list.
        reply = _get({"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}", "resultsPerPage": 2000})
        hits = read_reply(reply, vendor, product, version, update)
        parsed.update(answered=True, count=len(hits), known=hits[:SHOWN],
                      used_in_attacks=sum(h["used_in_attacks"] for h in hits))
        total = reply.get("totalResults")
        if isinstance(total, int) and total > len(reply["vulnerabilities"]):
            parsed["note"] = f"only {len(reply['vulnerabilities'])} of {total} entries were checked"
        elif not reply["vulnerabilities"]:
            parsed["note"] = "the NVD has nothing under this product name, which may just be spelled differently there"
        parsed["meaning"] = (
            "These match by version number only. Linux distributions fix bugs without changing it, so "
            "check the package version before calling any of them real." if hits else
            "No match is not proof of safety: many newer entries do not say which products they affect.")
    except urllib.error.HTTPError as e:
        error = ("the NVD is limiting requests, try again in a minute" if e.code in (403, 429, 503)
                 else f"the NVD answered with an error ({e.code})")
    except (OSError, ValueError, RecursionError) as e:
        if isinstance(e, OSError) and not isinstance(e, ConnectionError):
            _offline[0] = time.monotonic()
        error = f"could not ask the NVD: {_text(e, 160)}"
    if error:
        parsed["meaning"] = "Nobody answered, so nothing is known either way."
    out = {"command": f"nvd lookup {name}", "returncode": 1 if error else 0, "stdout": "",
           "stderr": error, "timed_out": False, "parsed": parsed}
    if not error:
        _cache[name] = out
    return out


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        print("usage: python vulns.py apache:http_server:2.4.49")
        return 2
    r = lookup(sys.argv[1])
    p = r.get("parsed") or {}
    if r["stderr"]:
        print(r["stderr"])
        return 1
    print(f"{p['product']}: {p['count']} known, {p['used_in_attacks']} used in real attacks")
    for k in p["known"]:
        print(f"  {k['id']}  {k['score']:.1f}{'  USED IN ATTACKS' if k['used_in_attacks'] else ''}\n      {k['about']}")
    if p["count"] > len(p["known"]):
        print(f"  and {p['count'] - len(p['known'])} more")
    print("\n".join(x for x in (p.get("note"), p["meaning"], NOTICE) if x))
    return 0


if __name__ == "__main__":
    sys.exit(main())
