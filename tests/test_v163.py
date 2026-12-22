"""
tests/test_v163.py
==================
v1.6.3: the version scan may not lose ports the sweep found. Replays the live
run in tests/fixtures/thm-attacktive-20261222/run-v1.6.2.txt.
"""

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import state  # noqa: E402
from surface import AttackSurface, coverage  # noqa: E402
from tests.test_v160 import nmap, xml  # noqa: E402, F401
from tools import recon  # noqa: E402

RUN = ROOT / "tests" / "fixtures" / "thm-attacktive-20261222" / "run-v1.6.2.txt"
TARGET = "10.112.153.136"


@pytest.fixture(scope="module")
def live():
    first = RUN.read_text(encoding="utf-8").split("[tool] ")[1]
    swept = [int(p) for p in re.search(r"-p (\d+,[\d,]+)", first)[1].split(",")]
    kept = {int(p): svc for p, svc in re.findall(r"(\d+)/tcp open - (\S+)", first)}
    filtered = [int(p) for p in re.search(r"no answer\): ([\d, ]+)", first)[1].split(",")]
    return swept, kept, filtered


def _rows(ports, st="open", svc="x"):
    return [(p, st, svc, "") for p in ports]


def test_what_the_live_run_lost(live):
    swept, kept, _ = live
    assert (len(swept), len(kept)) == (27, 17)
    assert {53, 80, 139, 445, 3389} <= set(swept) - set(kept)


def test_lost_ports_are_scanned_again(nmap, live):  # noqa: F811
    calls, queue = nmap
    swept, kept, filtered = live
    lost = sorted(set(swept) - set(kept))
    queue += [xml(_rows(swept) + _rows(filtered, "filtered")),
              xml(_rows(kept) + _rows(lost, "filtered") + _rows(filtered, "closed")),
              xml(_rows(lost, svc="found-on-retry"))]
    r = recon.run_nmap(TARGET)
    p = r["parsed"]
    assert p["open_ports"] == sorted(swept)
    assert calls[2][calls[2].index("-p") + 1] == ",".join(map(str, lost))
    assert "scope_note" not in p and "filtered_ports" not in p
    services = {x["port"]: x["service"] for x in p["hosts"][0]["ports"] if x["state"] == "open"}
    assert services[445] == "found-on-retry" and len(services) == 27
    assert r["command"].count("nmap") == 3


def test_ports_that_stay_quiet_are_kept_and_noted(nmap, live):  # noqa: F811
    calls, queue = nmap
    swept, kept, _ = live
    names = {53: "domain", 80: "http", 445: "microsoft-ds"}
    queue += [xml([(p, "open", names.get(p, "x"), "") for p in swept]),
              xml(_rows(kept)), xml([])]
    p = recon.run_nmap(TARGET)["parsed"]
    assert p["open_ports"] == sorted(swept) and "guess" in p["scope_note"]
    s = AttackSurface()
    s.ingest("run_nmap", {}, p)
    names = [c.name for c in coverage(s)]
    # The checks that went missing on the live run's first scan.
    assert "DNS service enumerated" in names and "SMB enumerated anonymously" in names
    assert "Web service on 80 fingerprinted" in names


def test_a_failed_retry_still_keeps_them(nmap, live):  # noqa: F811
    calls, queue = nmap
    swept, kept, _ = live
    queue += [xml(_rows(swept)), xml(_rows(kept)), "timeout"]
    assert recon.run_nmap(TARGET)["parsed"]["open_ports"] == sorted(swept)


def test_no_third_scan_when_nothing_is_lost(nmap):  # noqa: F811
    calls, queue = nmap
    queue += [xml(_rows([22, 80]))] * 2
    recon.run_nmap(TARGET)
    assert len(calls) == 2


def test_filtered_needs_both_scans_to_agree(nmap):  # noqa: F811
    calls, queue = nmap
    queue += [xml(_rows([22]) + _rows([9090, 19710, 20155], "filtered")),
              xml(_rows([22, 20155]) + _rows([9090], "filtered") + _rows([19710], "closed"))]
    p = recon.run_nmap(TARGET)["parsed"]
    assert p["filtered_ports"] == [9090]
    assert p["open_ports"] == [22, 20155]


def test_hostnames_from_a_retry_are_merged():
    a = {"hosts": [], "open_ports": [], "hostnames": []}
    recon._merge_ports(a, {"hosts": [{"address": "x", "ports": [{"port": 3389, "state": "open"}]}],
                           "hostnames": ["dc.box.local"], "cert_names": {3389: ["dc.box.local"]}})
    assert a["open_ports"] == [3389] and a["hostnames"] == ["dc.box.local"]
    assert a["cert_names"] == {3389: ["dc.box.local"]}


def test_windows_dynamic_rpc_moving_is_not_a_change():
    def surf(svc):
        return {"scanned": True, "scan_scope": "all", "open_ports": list(svc), "services": svc}
    before = {"surface": surf({135: "msrpc", 49681: "msrpc Microsoft Windows RPC"})}
    assert state.diff(before, surf({135: "msrpc", 49824: "msrpc Microsoft Windows RPC"}))["unchanged"]
    assert state.diff(before, surf({49824: "msrpc"}))["ports_gone"] == [135]
