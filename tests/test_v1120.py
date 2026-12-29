"""v1.12.0: following a site's links, known vulnerabilities, and the anacron backdoor."""
from __future__ import annotations

import http.server
import json
import os
import subprocess
import threading
import time
import urllib.error
from pathlib import Path

import pytest

import agent
import console
import crawl
import envelope  # noqa: F401  (import order: the agent's modules load together)
import parsers
import privesc
import surface
import vulns
from tools import recon

# --------------------------------------------------------------------------- #
# crawl
# --------------------------------------------------------------------------- #
SITE = {
    "/": "<title>Shop</title><a href='/x7-invoices'>i</a> <a href=list.php?cat=1>c</a> <a href='/logout'>o</a>"
         "<a href='/admin/delete?id=3'>d</a><a href='http://10.99.99.99/x'>e</a><a href='//evil.example/'>e</a>"
         "<a href='../../etc/passwd'>t</a><a href='/runners'>u</a><a href='/deleteUser.php?id=1'>x</a><a href='/bye'>b</a><script src='/app.js'></script><img src='/a.png'>",
    "/robots.txt": "User-agent: *\nDisallow: /old-kitchen/\n",
    "/x7-invoices": "<a href='/y?page=1&amp;sort=up'>n</a><a href='/files/backup.zip'>b</a>",
    "/y": "<form action='/pay' method=post><input name=card></form>",
    "/app.js": "fetch('/api/v3/kettles')",
    "/api/v3/kettles": "[]", "/old-kitchen/": "<title>\x1b[2Jold</title>", "/runners": "fine",
    "/list.php": "".join(f"<a href='/item/{i}'>x</a>" for i in range(300)),
}


@pytest.fixture
def site(monkeypatch):
    """site(pages) serves them and returns (port, list of requests)."""
    monkeypatch.setattr(crawl, "assert_authorized", lambda h: {})
    monkeypatch.setattr(recon, "assert_authorized", lambda h: {})
    monkeypatch.setattr(crawl, "PAUSE", 0)
    servers = []

    def start(pages):
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen.append((self.command, self.headers["Host"], self.path))
                p = self.path.partition("?")[0]
                body = pages(self.path) if callable(pages) else pages.get(p)
                if body is None and p.startswith("/item/"):
                    body = p
                code, body = (200, body) if body is not None else (404, "gone")
                self.send_response(code)
                self.send_header("Content-Length", str(len(body.encode())))
                self.end_headers()
                self.wfile.write(body.encode())
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        servers.append(s)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s.server_address[1], seen
    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def test_it_goes_where_the_links_go_and_nowhere_else(site):
    port, seen = site(SITE)
    r = crawl.crawl("127.0.0.1", port)
    p = r["parsed"]
    paths = {x["path"] for x in p["pages"]}
    assert {"/x7-invoices", "/y?page=1&sort=up", "/api/v3/kettles", "/old-kitchen/", "/runners"} <= paths
    asked = {path for _, _, path in seen}
    assert not asked & {"/pay", "/deleteUser.php", "/deleteUser.php?id=1", "/logout", "/admin/delete?id=3", "/files/backup.zip", "/a.png"}
    assert "/logout" in p["not_opened"] and "/admin/delete?id=3" in p["not_opened"]
    assert p["files"] == ["/files/backup.zip"]
    assert p["other_hosts"] == ["http://10.99.99.99", "http://evil.example"]
    assert p["parameters"]["/y"] == ["page", "sort"]
    assert p["forms"] == [{"page": "/y?page=1&sort=up", "action": "/pay", "method": "post", "fields": ["card"]}]
    assert {m for m, _, _ in seen} == {"GET"} and len(seen) == len(set(seen))
    assert sum(x.startswith("/item/") for x in paths) == crawl.SAME_SHAPE
    assert "\x1b" not in json.dumps(p, ensure_ascii=False)
    assert any("GET" not in line and "form: POST /pay" in line for line in console.highlights("run_crawl", p))


def test_a_named_site_is_asked_for_by_name(site):
    port, seen = site({"/": "<a href='http://shop.htb:%d/in'>a</a><a href='http://other.htb/'>b</a>", "/in": "x"})
    crawl.crawl("127.0.0.1", port, vhost="shop.htb")
    assert {h.split(":")[0] for _, h, _ in seen} == {"shop.htb"}


@pytest.mark.parametrize("pages", [
    lambda path: "".join(f"<a href='{path.rstrip('/')}/{w}/'>x</a>" for w in "abcdef") + str(time.time()),
    lambda path: "".join(f"<a href='/{path[-3:]}{i}z?{path[-3:]}{i}=1'>x</a>" for i in range(3000)),
    lambda path: "<a href='" * 50_000,
])
def test_a_site_built_to_go_on_for_ever_is_cut_short(site, pages):
    port, seen = site(pages)
    r = crawl.crawl("127.0.0.1", port)
    assert len(r["parsed"]["pages"]) <= crawl.MAX_PAGES and len(seen) <= crawl.MAX_PAGES + 5
    assert len(json.dumps(r)) < 100_000


def test_the_time_limit_holds(site, monkeypatch):
    monkeypatch.setattr(crawl, "SECONDS", 1)

    def slow(path):
        time.sleep(0.3)
        return f"<a href='{path.rstrip('/')}/n/'>x</a>{time.time()}<a href='{path.rstrip('/')}/m/'>x</a>"
    port, _ = site(slow)
    began = time.monotonic()
    p = crawl.crawl("127.0.0.1", port)["parsed"]
    assert time.monotonic() - began < 4 and "seconds" in p["stopped"]


def test_crawl_asks_the_allowlist_first(monkeypatch):
    class Denied(Exception):
        pass

    def deny(host):
        raise Denied
    monkeypatch.setattr(crawl, "assert_authorized", deny)
    with pytest.raises(Denied):
        crawl.crawl("10.9.9.9")
    monkeypatch.setattr(recon, "assert_authorized", deny)
    with pytest.raises(Denied):
        recon.read_page("10.9.9.9", 80, False, "/")


# --------------------------------------------------------------------------- #
# known vulnerabilities. The replies are built to the NVD's documented format.
# --------------------------------------------------------------------------- #
def cve(n, *matches, score=7.5, kev=False, status="Analyzed", about="A bug."):
    row = {"id": f"CVE-2021-{n}", "vulnStatus": status, "descriptions": [{"lang": "en", "value": about}],
           "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": "HIGH"}}]},
           "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": list(matches)}]}]}
    if kev:
        row["cisaExploitAdd"] = "2021-11-03"
    return {"cve": row}


def rng(version="*", vuln=True, product="apache:http_server", update="*", **ends):
    return {"vulnerable": vuln, "criteria": f"cpe:2.3:a:{product}:{version}:{update}:*:*:*:*:*:*", **ends}


def ids(reply, cpe):
    return [f["id"][9:] for f in vulns.read_reply({"vulnerabilities": reply}, *vulns.split_cpe(cpe))]


def test_ranges_are_compared_here():
    reply = [
        cve(10001, rng("2.4.49")), cve(10002, rng(versionStartIncluding="2.4.0", versionEndIncluding="2.4.49")),
        cve(10003, rng(versionEndExcluding="2.4.49")), cve(10004, rng(versionStartExcluding="2.4.49")),
        cve(10005, rng(versionEndExcluding="2.4.5")), cve(10006, rng("2.4.49", vuln=False)),
        cve(10007, rng("2.4.49", product="apache:tomcat")), cve(10008, rng("2.4.49"), status="Rejected"),
        cve(10009, rng("*")), cve(10010, rng("-")),
    ]
    assert ids(reply, "cpe:/a:apache:http_server:2.4.49") == ["10001", "10002", "10009"]


def test_openssh_patch_levels_and_letters():
    ssh = "openbsd:openssh"
    reply = [cve(20001, rng("8.2", product=ssh, update="p1")), cve(20002, rng("8.2", product=ssh, update="p2")),
             cve(20003, rng(product=ssh, versionStartIncluding="8.0", versionEndExcluding="9.8"))]
    assert ids(reply, "cpe:/a:openbsd:openssh:8.2p1") == ["20001", "20003"]
    assert vulns._below("1.0.2", "1.0.2k") and vulns._below("2.4.9", "2.4.49") and not vulns._below("2.4", "2.4.0")
    assert vulns._below("9.0rc1", "9.0")


def test_the_ones_used_in_attacks_come_first():
    reply = [cve(30001, rng(), score=9.8), cve(30002, rng(), score=5.0, kev=True)]
    assert ids(reply, "apache:http_server:2.4.1") == ["30002", "30001"]


@pytest.mark.parametrize("bad", ["", "apache", "cpe:/a:apache:http_server", "a:b:latest", "a b:c:1.0", "a:b:1&x=2",
                                 "cpe:/o:linux:linux_kernel:5.4", "http://x/", "-a:b:1", None, "a:b:1.0\nx"])
def test_only_a_product_and_version_can_be_sent(bad, monkeypatch):
    monkeypatch.setattr(vulns, "_get", lambda q: pytest.fail("asked"))
    assert vulns.lookup(bad)["returncode"] == 2


@pytest.fixture
def nvd(monkeypatch):
    vulns._cache.clear()
    monkeypatch.setattr(vulns, "_offline", [0.0])
    asked = []

    def answer(reply):
        def get(query):
            asked.append(query)
            if isinstance(reply, Exception):
                raise reply
            return reply
        monkeypatch.setattr(vulns, "_get", get)
        return asked
    return answer


def test_lookup_says_what_a_hit_and_a_miss_mean(nvd):
    asked = nvd({"totalResults": 1, "vulnerabilities": [cve(40001, rng("1.18.0", product="f5:nginx"), kev=True,
                                                          about="x\x1b[2J" + "y" * 900)]})
    p = vulns.lookup("cpe:/a:igor_sysoev:nginx:1.18.0")["parsed"]
    assert asked == [{"virtualMatchString": "cpe:2.3:a:f5:nginx", "resultsPerPage": 2000}]
    assert (p["count"], p["used_in_attacks"]) == (1, 1) and "check the package version" in p["meaning"]
    assert "\x1b" not in str(p) and len(p["known"][0]["about"]) <= 240
    vulns.lookup("cpe:/a:igor_sysoev:nginx:1.18.0")
    assert len(asked) == 1                              # remembered for the session
    miss = vulns.lookup("cpe:/a:igor_sysoev:nginx:1.99.0")["parsed"]
    assert miss["count"] == 0 and "not proof of safety" in miss["meaning"]


@pytest.mark.parametrize("error", [urllib.error.HTTPError("u", 429, "slow down", {}, None), OSError("no route"),
                                   TimeoutError("timed out"), ValueError("not JSON"), RecursionError("[[[")])
def test_no_answer_is_not_no_vulnerabilities(nvd, error):
    nvd(error)
    r = vulns.lookup("apache:http_server:2.4.49")
    assert r["returncode"] == 1 and r["parsed"]["count"] is None and not r["parsed"]["answered"]
    assert console.highlights("known_vulns_lookup", r["parsed"])[0].startswith("!")
    vulns._offline[0] = 0.0
    nvd({"totalResults": 0, "vulnerabilities": []})     # and a failure is not remembered
    assert vulns.lookup("apache:http_server:2.4.49")["parsed"]["answered"]


@pytest.mark.parametrize("junk", [[None], [{"cve": None}], [{"cve": {"id": "x"}}], [{"cve": {"id": "CVE-2021-1234"}}],
                                  [{"cve": {"id": "CVE-2021-1234", "configurations": [{"nodes": [{"cpeMatch": [{
                                      "vulnerable": True, "criteria": "cpe"}]}]}]}}]])
def test_junk_in_a_reply_is_skipped(junk):
    assert ids(junk, "apache:http_server:2.4.49") == []


def test_nmap_cpe_is_kept():
    xml = ('<nmaprun><host><address addr="10.0.0.1"/><ports><port protocol="tcp" portid="80"><state state="open"/>'
           '<service name="http" product="Apache httpd" version="2.4.49"><cpe>cpe:/a:apache:http_server:2.4.49</cpe>'
           '<cpe>cpe:/o:linux:linux_kernel</cpe></service></port></ports></host></nmaprun>')
    assert parsers.parse_nmap_xml(xml)["hosts"][0]["ports"][0]["cpe"] == "cpe:/a:apache:http_server:2.4.49"


def test_both_tools_are_wired_in(monkeypatch):
    names = {t["name"] for t in agent.TOOLS}
    assert {"run_crawl", "known_vulns_lookup"} <= names <= set(console.TOOL_LABELS) | {"finish_session"}
    assert "run_crawl" in agent.TARGET_TEXT_TOOLS and "known_vulns_lookup" not in agent.TARGET_TEXT_TOOLS
    monkeypatch.setattr(vulns, "lookup", lambda c: c)
    assert agent.dispatch_tool("known_vulns_lookup", {"cpe": "a:b:1"}, "10.0.0.1") == "a:b:1"
    s = surface.AttackSurface()
    s.ingest("run_crawl", {"port": 80}, {"pages": [{"path": "/", "status": 200}], "hostnames_seen": ["dev.box.htb"]})
    assert "dev.box.htb" in s.hostnames


# --------------------------------------------------------------------------- #
# anacron, CVE-2026-159651
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("version,bad", [
    ("2.3-46", True), ("2.3-53", True), ("2.3-50+b1", True), ("2.3-50ubuntu1", True),
    ("2.3-45", False), ("2.3-36", False), ("2.3-53.1", False), ("2.3-53.1ubuntu1", False),
    ("2.3-50ubuntu1.1", False), ("2.3-54", False), ("", False), ("nonsense", False)])
def test_the_backdoored_anacron_is_told_from_the_fixed_one(version, bad):
    text = f"FOOTHOLD|1\nID|uid=1000(a) gid=1000(a)\nPACKAGE|anacron {version}\nANACRON|-rw-r--r-- 1 a a 4096 /tmp/anacron-Zx\n"
    rep, _ = privesc.analyse(text)
    hits = [f for f in rep.sorted() if "CVE-2026-159651" in str(f)]
    assert bool(hits) is bad


def test_a_removed_anacron_is_not_reported(tmp_path):
    fake = tmp_path / "dpkg-query"
    fake.write_text("#!/bin/sh\nprintf 'rc anacron 2.3-50\\nii sudo 1.9.5p2-3\\n'\n")
    fake.chmod(0o755)
    script = Path(privesc.__file__).with_name("foothold.sh")
    line = next(x for x in script.read_text().splitlines() if "dpkg-query -W" in x)
    r = subprocess.run(["sh", "-c", 'have() { command -v "$1" >/dev/null; }; tag() { sed "s/^/$1|/"; }\n' + line],
                       env={"PATH": f"{tmp_path}:{os.environ['PATH']}"}, capture_output=True, text=True)
    assert r.stdout.splitlines() == ["PACKAGE|sudo 1.9.5p2-3"]
