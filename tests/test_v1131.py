"""v1.13.1: what a sandbox run against real sites found. First of all: a crawl must not change anything."""
from __future__ import annotations

import time

import pytest

import crawl
import doors
import parsers
import repeats
import safety
import surface
import vulns
from tests.test_v1120 import nvd, site  # noqa: F401  (fixtures)
from tools import recon

HARMFUL = ["/deleteUser.php?id=1", "/doDelete?x=2", "/deleteuser.php?u=3", "/users/removeAll", "/wipeall", "/logoutUser",
           "/api/user/1/destroyAccount", "/index.php/Delete/4", "/admin/truncateTable", "/panel?action=deleteAll",
           "/panel?do=remove_user&id=4", "/panel?op=dropTable", "/%64elete", "/%2564elete/1", "/user/LOGOUT", "/log-out",
           "/unsubscribe?m=1", "/system/shutdown"]
RISKY = ["/resetDb.php", "/admin/restoreBackup?f=1", "/revokeKey?k=1", "/admin/cleanupLogs", "/cache/clearAll", "/x?cmd=addUser",
         "/x?action=save", "/install.php", "/poll/vote/3", "/x?do=update&id=1"]
FINE = ["/", "/login", "/x7-invoices", "/runners", "/preset/1", "/dropdown", "/killer-queen", "/?p=1", "/doku.php?do=login",
        "/wp-login.php?action=lostpassword", "/js/deleteUser.js?v=1", "/clearance", "/download.php?file=a", "/file?expires=99",
        "/executive-team", "/users", "/admin", "/address", "/reports/created"]


@pytest.mark.parametrize("path", HARMFUL)
def test_no_tool_opens_a_link_that_deletes(path, monkeypatch):
    assert safety.undoes_something(path) and safety.changes_something(path)
    monkeypatch.setattr(recon, "assert_authorized", lambda h: {})
    monkeypatch.setattr(recon.urllib.request, "build_opener", lambda *_: pytest.fail("opened"))
    assert "changes nothing on a target" in recon.fetch_page("10.0.0.1", 80, False, path)["stderr"]


@pytest.mark.parametrize("path", RISKY)
def test_the_crawler_lists_what_might(path):
    assert safety.changes_something(path)


@pytest.mark.parametrize("path", FINE)
def test_ordinary_pages_are_opened(path):
    assert not safety.changes_something(path)


def test_a_crawl_of_a_careless_site_changes_nothing(site):  # noqa: F811
    links = "".join(f"<a href='{p}'>x</a>" for p in HARMFUL + RISKY)
    port, seen = site({"/": links + "<form method=post action='/transfer'><input name=to></form><script>go('/transfer')</script>"})
    p = crawl.crawl("127.0.0.1", port)["parsed"]
    assert {path for _, _, path in seen} - {"/panel", "/x"} == {"/", "/robots.txt", "/sitemap.xml"}
    assert len(p["not_opened"]) >= len(HARMFUL + RISKY) and p["forms"][0]["action"] == "/transfer"


def test_a_redirect_does_not_get_round_it():
    r = recon._SameHostRedirect("10.0.0.1")
    with pytest.raises(recon.urllib.error.HTTPError, match="changes something"):
        r.redirect_request(recon.urllib.request.Request("http://10.0.0.1/bye"), None, 302, "", {}, "http://10.0.0.1/logoutUser")


def test_scripts_do_not_use_up_the_pages(site):  # noqa: F811
    pages = {f"/js/s{chr(97 + i % 26)}{chr(97 + i // 26)}.js": "x" * i for i in range(90)}
    pages["/"] = "".join(f"<script src='{p}?v=1'></script>" for p in pages) + "<script src=/vendor/jquery.min.js></script><a href=/real>r</a>"
    pages["/real"] = "<title>Real</title><a href='/deep'>d</a>"
    pages["/deep"] = "here"
    port, seen = site(pages)
    p = crawl.crawl("127.0.0.1", port)["parsed"]
    assert {"/real", "/deep"} <= {x["path"] for x in p["pages"]}
    assert sum(".js" in path for _, _, path in seen) == crawl.SCRIPTS and p["parameters"] == {}


def test_base_href_and_written_out_characters(site):  # noqa: F811
    port, _ = site({"/": "<base href='/app/'><a href=posts>p</a><a href='&#x2f;enc&#47;oded'>e</a><a href='/c?a=1&copy=2&amp;reg=3'>c</a>",
                    "/app/posts": "p", "/enc/oded": "e", "/c": "c"})
    assert {"/app/posts", "/enc/oded", "/c?a=1&copy=2&reg=3"} <= {x["path"] for x in crawl.crawl("127.0.0.1", port)["parsed"]["pages"]}


def test_a_folder_is_read_before_the_rest(site):  # noqa: F811
    port, seen = site({"/": "<a href=/other>o</a>", "/wiki/start": "<a href=/other>o</a><a href=page>p</a>", "/wiki/page": "x", "/other": "o"})
    crawl.crawl("127.0.0.1", port, path="/wiki/start")
    assert [path for _, _, path in seen][:2] == ["/wiki/start", "/wiki/page"]


@pytest.mark.parametrize("tool", ["run_gobuster", "run_ffuf"])
def test_a_scan_that_never_ran_is_not_a_clean_one(tool):
    """The wordlist was missing. The report said the site had nothing more to find."""
    s = surface.AttackSurface()
    s.ingest("run_nmap", {}, {"open_ports": [80], "hosts": [{"ports": [
        {"port": 80, "state": "open", "service": "http", "protocol": "tcp"}]}]}, {"returncode": 0})
    s.ingest("run_crawl", {"port": 80}, {"pages": [{"path": "/", "status": 200}]}, {"returncode": 0})
    s.ingest(tool, {"port": 80}, None, {"returncode": None, "stderr": "Wordlist could not be resolved", "stdout": ""})
    check = next(c for c in surface.coverage(s) if "content-enumerated" in c.name)
    assert not check.satisfied and check.state == "blocked"


@pytest.mark.parametrize("cpe", ["10.10.10.10:x:1", "x:10.10.10.10:1", "dev.box.htb:x:1", "cpe:/a:a:b:10.10.10.10"])
def test_the_target_is_never_looked_up(cpe, nvd, monkeypatch):  # noqa: F811
    asked = nvd({"vulnerabilities": []})
    monkeypatch.setattr(safety, "load_allowlist", lambda: {"10.10.10.10": {}})
    assert vulns.lookup(cpe)["returncode"] == 2 and asked == []


@pytest.mark.parametrize("cpe,want", [
    ("cpe:/a:mysql:mysql:5.5.5-10.11.14-mariadb-0ubuntu0.24.04.1", ("mariadb", "mariadb", "10.11.14", "")),
    ("cpe:/a:mysql:mysql:8.0.36-0ubuntu0.22.04.1", ("oracle", "mysql", "8.0.36", "")),
    ("cpe:/a:apache:http_server:2.4.58", ("apache", "http_server", "2.4.58", ""))])
def test_mariadb_is_not_an_ancient_mysql(cpe, want):
    assert vulns.split_cpe(cpe) == want


def test_offline_is_found_out_once(nvd, monkeypatch):  # noqa: F811
    monkeypatch.setattr(vulns, "_offline", [0.0])
    asked = nvd(OSError("no route"))
    for v in ("1.0", "1.1", "1.2"):
        assert not vulns.lookup(f"a:b:{v}")["parsed"]["answered"]
    assert len(asked) == 1


def test_small_things():
    assert parsers.hostnames_in("u=http%3A%2F%2Fblog.box.thm%2Fx") == ["blog.box.thm"]
    assert repeats.CallLog._describe({"parsed": {"pages": [1, 2]}}) == "it read 2 page(s)"

    class Line:
        data = b"\x4a\0\0\0\x0a5.5.5-10.11.14-MariaDB\0" + b"\0" * 60

        def take(self, n):
            out, self.data = self.data[:n], self.data[n:]
            return out
    assert doors._mysql(Line())["version"] == "10.11.14-MariaDB"


@pytest.mark.parametrize("piece", ["<a ", "<base ", "<form action='/a'>", "<!--", "<form><input ", "<meta ", "<script ", "<title>",
                                   "<title> ", "<a href='", "&#x41;", '"/', "a/", "a.", "url=", "<loc> ", "x =", " ", "</form>"])
def test_a_page_cannot_hold_the_tool_up(piece):
    """400,000 characters of "<a <a <a" took hours, in fetch_page as well, and no deadline can stop a pattern."""
    body = piece * (recon.MAX_PAGE_BYTES // len(piece))
    began = time.monotonic()
    parsers.parse_html(body)
    crawl._found_in(body, "/s.xml", set())
    parsers.hostnames_in(body)
    assert time.monotonic() - began < 8


def test_forms_are_read_the_way_a_browser_does():
    page = ("<TITLE>\n Two </TITLE><FORM ACTION=/a METHOD=POST><INPUT NAME=x type=hidden><textarea name='note'></textarea>"
            "<select name=s></select></FORM><input name=stray><form action='/never-closed'><input id=y>")
    p = parsers.parse_html(page)
    assert p["title"] == "Two"
    assert [(f["action"], f["method"], [x["name"] for x in f["fields"]]) for f in p["forms"]] == [
        ("/a", "post", ["x", "note", "s"]), ("/never-closed", "get", ["y"])]
