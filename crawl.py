"""
Follow a site's own links, the way a person would click through it.

gobuster and ffuf guess names. This reads the pages and goes where they point,
so it finds the page called `x7-invoices` that no wordlist holds, and the
parameters each page takes.

It stays on one site: same address, same port, same name. Other machines are
listed and never contacted. It only ever sends GET, fills in no form and keeps
no cookie. Links that look as if they change something (logout, delete, reset)
are listed for the student and not opened.
"""
from __future__ import annotations

import re
import time
import urllib.parse
from collections import deque

import parsers
from safety import (
    NotAuthorizedError,
    assert_authorized,
    url_host,
    validate_url_path,
    validate_vhost,
    validate_web_port,
)
from tools import recon

MAX_PAGES = 60
MAX_DEPTH = 5
SECONDS = 150          # for the whole crawl
SAME_SHAPE = 4         # /post/1, /post/2 ... are one kind of page
PAUSE = 0.03
STARTS = ("/", "/robots.txt", "/sitemap.xml")

_LINK = re.compile(r"""<(?:a|area|link|frame|iframe|script|form)\b[^>]*?\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.I)
_REFRESH = re.compile(r"""http-equiv\s*=\s*["']?refresh["']?[^>]*?url=([^"'>\s]+)""", re.I)
_ROBOTS = re.compile(r"^(?:dis)?allow:[ \t]*(/[^\s#*$]*)", re.I | re.M)
_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
# Whole words of an address, so /undeletable or /presets is still opened.
_CHANGES = re.compile(
    r"(?:^|[/?&=._-])(?:log[_-]?(?:out|off)|sign[_-]?(?:out|off)|delete|del|remove|rm|destroy|drop|"
    r"truncate|purge|wipe|erase|reset|clear|flush|kill|stop|shutdown|reboot|restart|disable|enable|"
    r"uninstall|install|unsubscribe|cancel|approve|reject|activate|deactivate|revoke|exec|execute|"
    r"run|cmd)(?:$|[/?&=._-])", re.I)
_LOOKS = re.compile(r"\.(?:css|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|mp[34]|webm|avi|mov)$", re.I)
_FILES = re.compile(r"\.(?:zip|tar|gz|tgz|bz2|7z|rar|sql|db|sqlite3?|bak|old|orig|save|swp|conf|cfg|ini|env|"
                    r"log|csv|xlsx?|docx?|pptx?|pdf|key|pem|p12|kdbx|jar|war|apk|exe|dll|iso|ova)$", re.I)


def _shape(path: str) -> str:
    """/post/17?id=4 and /post/18?id=9 are the same kind of page."""
    p, _, query = path.partition("?")
    names = sorted(k for k, _ in urllib.parse.parse_qsl(query, keep_blank_values=True))
    return re.sub(r"\d+|[0-9a-f]{12,}", "N", p.lower()) + "?" + "&".join(names)


def _found_in(body: str, path: str) -> list:
    """Every address a page points at, as written."""
    out = [a or b or c for a, b, c in _LINK.findall(body)]
    out += _REFRESH.findall(body) + parsers.endpoints_in(body, 200)
    if path == "/robots.txt":
        out += _ROBOTS.findall(body)
    if path.endswith(".xml"):
        out += _LOC.findall(body)
    return [x.strip() for x in out if x.strip()]


def crawl(target: str, port: int = 80, https: bool = False, vhost: str = "", path: str = "/") -> dict:
    assert_authorized(target)
    port, vhost = validate_web_port(port), validate_vhost(vhost)
    first = validate_url_path(path or "/")
    scheme = "https" if https else "http"
    base = f"{scheme}://{vhost or url_host(target)}:{port}"
    ours = {target.lower().strip("[]"), (vhost or target).lower().strip("[]")}
    out = {"pages": [], "parameters": {}, "forms": [], "files": [], "not_opened": [],
           "other_hosts": [], "stopped": "", "hostnames_seen": []}
    queue = deque((s, 0) for s in dict.fromkeys((first, *STARTS)))
    asked, shapes, bodies = {s for s, _ in queue}, {}, set()
    end, failures = time.monotonic() + SECONDS, 0

    def note(key, value, limit=40):
        value = parsers.visible(str(value))[:200]
        if value not in out[key] and len(out[key]) < limit:
            out[key].append(value)

    def consider(link: str, here: str, depth: int):
        try:
            u = urllib.parse.urlsplit(urllib.parse.urljoin(base + here, link.replace("&amp;", "&")))
            where = u.port or (443 if u.scheme == "https" else 80)
        except ValueError:
            return
        if u.scheme not in ("http", "https") or not u.hostname:
            return
        if u.hostname.lower() not in ours or where != port or (u.scheme == "https") != https:
            note("other_hosts", f"{u.scheme}://{u.netloc.rpartition('@')[2]}")
            return
        to = urllib.parse.quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._")
        if u.query:
            to += "?" + urllib.parse.quote(u.query, safe="/%:@!$&'()*+,;=~-._?")
            for k, _ in urllib.parse.parse_qsl(u.query, keep_blank_values=True):
                page, k = parsers.visible(u.path or "/")[:200], parsers.visible(k)[:60]
                if page not in out["parameters"] and len(out["parameters"]) >= 60:
                    break
                names = out["parameters"].setdefault(page, [])
                if len(names) < 20 and k not in names:
                    names.append(k)
        if to in asked or len(asked) > 2_000:
            return
        asked.add(to)
        bare = urllib.parse.unquote(to.partition("?")[0])
        if _LOOKS.search(bare):
            return
        if _FILES.search(bare):
            return note("files", to)
        if _CHANGES.search(urllib.parse.unquote(to)):
            return note("not_opened", to)
        shapes[_shape(to)] = shapes.get(_shape(to), 0) + 1
        if shapes[_shape(to)] > SAME_SHAPE or depth > MAX_DEPTH:
            return
        try:
            queue.append((validate_url_path(to), depth))
        except NotAuthorizedError:
            note("not_opened", to)

    while queue:
        if len(out["pages"]) >= MAX_PAGES:
            out["stopped"] = f"reached the limit of {MAX_PAGES} pages with {len(queue)} still to open"
            break
        if time.monotonic() > end:
            out["stopped"] = f"reached the limit of {SECONDS} seconds with {len(queue)} still to open"
            break
        at, depth = queue.popleft()
        got = recon.read_page(target, port, https, at, vhost, min(8, max(1, end - time.monotonic())))
        if got.get("error"):
            failures += 1
            if failures >= 5:
                out["stopped"] = "the site stopped answering"
                break
            continue
        failures = 0
        body, status = got["body"], got["status"]
        landed = urllib.parse.urlsplit(got["url"])
        final = (landed.path or "/") + (f"?{landed.query}" if landed.query else "")
        if final != at:
            if final in asked and any(p["path"] == parsers.visible(final)[:200] for p in out["pages"]):
                continue
            asked.add(final)
        for k, v in got["headers"].items():     # a redirect that was not followed
            if k.lower() == "location":
                consider(v, at, depth + 1)
        page = parsers.parse_html(body)
        same = (status, hash(body))
        repeat = body and same in bodies        # one error page for every address
        bodies.add(same)
        if at in STARTS[1:] and (status != 200 or repeat):
            continue
        out["pages"].append({"path": parsers.visible(final)[:200], "status": status,
                             "title": parsers.visible(page["title"] or "")[:100], "size": len(body)})
        for name in parsers.hostnames_in(body):
            note("hostnames_seen", name)
        for f in page["forms"]:
            row = {"page": parsers.visible(final)[:200], "action": parsers.visible(f["action"])[:200],
                   "method": f["method"][:10],
                   "fields": [parsers.visible(x["name"])[:60] for x in f["fields"][:20]]}
            if len(out["forms"]) < 30 and not any(
                    (r["action"], r["method"], r["fields"]) == (row["action"], row["method"], row["fields"])
                    for r in out["forms"]):
                out["forms"].append(row)
        if not repeat:
            for link in _found_in(body, at):
                consider(link, final, depth + 1)
        time.sleep(PAUSE)

    out["pages"].sort(key=lambda p: (p["status"] >= 400, p["path"]))
    answered = bool(out["pages"])
    return {"command": f"crawl {scheme}://{url_host(target)}:{port}{first}"
                       + (f" (Host: {vhost})" if vhost else ""),
            "returncode": 0 if answered else 1, "stdout": "",
            "stderr": "" if answered else "no page answered", "timed_out": False, "parsed": out}
