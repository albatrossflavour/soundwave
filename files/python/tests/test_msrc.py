"""Run from files/python with: python3 -m pytest tests -q"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import soundwave as SW  # noqa: E402
from lib import findings as F  # noqa: E402
from lib import msrc as M  # noqa: E402

WS2025, WS2025_CORE, WS2022, NET2025, NET2022 = "1", "2", "3", "4", "5"


def _fix(kb, build, supersedes="", subtype="Security Update", products=(WS2025, WS2025_CORE)):
    return {"Type": 2, "Description": {"Value": kb}, "SubType": subtype, "Supercedence": supersedes,
            "FixedBuild": build, "ProductID": list(products)}


def _cvrf(issued, *remediations):
    return {
        "DocumentTracking": {"InitialReleaseDate": f"{issued}T08:00:00"},
        "ProductTree": {"FullProductName": [
            {"ProductID": WS2025, "Value": "Windows Server 2025"},
            {"ProductID": WS2025_CORE, "Value": "Windows Server 2025 (Server Core installation)"},
            {"ProductID": WS2022, "Value": "Windows Server 2022"},
            {"ProductID": NET2025, "Value": "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2025"},
            {"ProductID": NET2022, "Value": "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022"},
        ]},
        "Vulnerability": [{"CVE": "CVE-2026-0001", "Remediations": list(remediations)}],
    }


# The shape of Windows Server 2025 on the lab in November and December 2026.
NOV = _cvrf("2026-11-11",
            _fix("5131080", "10.0.26100.33822", "5126646"),
            _fix("5131077", "10.0.26100.33822", "5126646", subtype=M.HOTPATCH),
            _fix("5135386", "10.0.26100.33812"),
            _fix("5130001", "10.0.20348.4000", "5120000", products=(WS2022,)),
            _fix("5101003", "2.0.50727.9182 & 4.8.9340.0", products=(NET2025,)))
DEC = _cvrf("2026-12-09",
            _fix("5134635", "10.0.26100.34029", "5131080"),
            _fix("5134633", "10.0.26100.34029", "5131077", subtype=M.HOTPATCH),
            _fix("5141821", "10.0.26100.33991", "5131080"),
            _fix("5139999", "10.0.20348.4100", "5130001", products=(WS2022,)),
            _fix("5137282", "2.0.50727.9192 AND 4.8.9366.0", products=(NET2025,)),
            _fix("5137999", "4.8.9999.0", products=(NET2022,)))


def _index(tmp_path):
    (tmp_path / "2026-Nov.json").write_text(json.dumps(NOV))
    (tmp_path / "2026-Dec.json").write_text(json.dumps(DEC))
    return M.load({"msrc": "directory", "msrc_dir": str(tmp_path)})


def test_a_hotpatch_kb_is_dropped_when_a_normal_update_also_fixes_it(tmp_path):
    assert M.pick(_index(tmp_path), ["KB5131077", "KB5135386"], "Windows Server 2025") == ["5135386"]


def test_a_kb_walks_forward_to_the_cumulative_update_by_build(tmp_path):
    # KB5141821 (a PowerShell update) supersedes KB5131080 as well, at a lower build.
    assert M.pick(_index(tmp_path), ["5131080"], "Windows Server 2025") == ["5134635"]


def test_a_lone_hotpatch_kb_is_sent_as_scanned(tmp_path):
    assert M.pick(_index(tmp_path), ["5131077"], "Windows Server 2025") == ["5131077"]


def test_the_walk_stays_on_the_hosts_product(tmp_path):
    index = _index(tmp_path)
    assert M.pick(index, ["5130001"], "Windows Server 2022") == ["5139999"]
    assert M.pick(index, ["5131080"], "Windows Server 2022") == ["5131080"]


def test_a_dotnet_kb_goes_to_the_newest_update_on_its_product_line(tmp_path):
    # MSRC records no supersedence between .NET updates, and the other OS's line must not win.
    assert M.pick(_index(tmp_path), ["5101003"], "Windows Server 2025") == ["5137282"]


def test_the_dotnet_rule_leaves_a_host_with_no_product_alone(tmp_path):
    assert M.pick(_index(tmp_path), ["5101003"], "") == ["5101003"]


def test_a_kb_microsoft_does_not_know_is_sent_as_scanned(tmp_path):
    assert M.pick(_index(tmp_path), ["5000001"], "Windows Server 2025") == ["5000001"]


def test_without_an_index_the_kbs_go_as_scanned():
    assert M.pick(None, ["KB5131077", "5135386"]) == ["5131077", "5135386"]


def test_off_loads_nothing(tmp_path):
    assert M.load({"msrc": "off", "msrc_dir": str(tmp_path)}) is None


def test_an_empty_directory_loads_nothing(tmp_path):
    assert M.load({"msrc": "directory", "msrc_dir": str(tmp_path)}) is None


def test_an_unreadable_month_is_left_out(tmp_path):
    (tmp_path / "2026-Nov.json").write_text(json.dumps(NOV))
    (tmp_path / "2026-Dec.json").write_text("{not json")
    index = M.load({"msrc": "directory", "msrc_dir": str(tmp_path)})
    assert M.pick(index, ["5126646"], "Windows Server 2025") == ["5131080"]


def _refresh(tmp_path, monkeypatch, updates, months=2, fail=()):
    fetched = []

    def fake_fetch(url, path, timeout=120, headers=None):
        assert headers == {"Accept": "application/json"}
        month = url.rsplit("/", 1)[1]
        if month in fail:
            raise OSError("boom")
        fetched.append(month)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"month": month}, handle)

    monkeypatch.setattr(M, "_get_json", lambda url, timeout: {"value": updates})
    monkeypatch.setattr(M, "fetch", fake_fetch)
    M.refresh({"msrc": "download", "msrc_dir": str(tmp_path), "msrc_months": str(months)})
    return fetched


def _update(month, initial, revised):
    return {"ID": month, "InitialReleaseDate": initial, "CurrentReleaseDate": revised}


def test_refresh_keeps_the_newest_months_and_ignores_the_second_id(tmp_path, monkeypatch):
    updates = [_update("2026-Oct", "2026-10-14", "2026-10-14"), _update("2026-Nov", "2026-11-11", "2026-11-11"),
               _update("2026-Dec", "2026-12-09", "2026-12-09"), _update("Dec-2026", "2026-12-09", "2026-12-09")]
    assert sorted(_refresh(tmp_path, monkeypatch, updates)) == ["2026-Dec", "2026-Nov"]


def test_refresh_fetches_a_month_again_only_when_it_is_revised(tmp_path, monkeypatch):
    first = [_update("2026-Nov", "2026-11-11", "2026-11-11"), _update("2026-Dec", "2026-12-09", "2026-12-09")]
    _refresh(tmp_path, monkeypatch, first)
    revised = [_update("2026-Nov", "2026-11-11", "2026-12-08"), _update("2026-Dec", "2026-12-09", "2026-12-09")]
    assert _refresh(tmp_path, monkeypatch, revised) == ["2026-Nov"]


def test_refresh_removes_months_that_have_aged_out(tmp_path, monkeypatch):
    _refresh(tmp_path, monkeypatch, [_update("2026-Oct", "2026-10-14", "2026-10-14")], months=1)
    _refresh(tmp_path, monkeypatch, [_update("2026-Oct", "2026-10-14", "2026-10-14"),
                                     _update("2026-Nov", "2026-11-11", "2026-11-11")], months=1)
    assert sorted(p.name for p in tmp_path.iterdir() if not p.name.startswith(".")) == ["2026-Nov.json"]


def test_a_failed_month_is_tried_again_next_run(tmp_path, monkeypatch):
    updates = [_update("2026-Dec", "2026-12-09", "2026-12-09")]
    assert _refresh(tmp_path, monkeypatch, updates, fail=("2026-Dec",)) == []
    assert _refresh(tmp_path, monkeypatch, updates) == ["2026-Dec"]


def test_a_failed_index_keeps_the_months_already_there(tmp_path, monkeypatch):
    (tmp_path / "2026-Nov.json").write_text(json.dumps(NOV))

    def broken(url, timeout):
        raise OSError("offline")

    monkeypatch.setattr(M, "_get_json", broken)
    M.refresh({"msrc": "download", "msrc_dir": str(tmp_path)})
    assert (tmp_path / "2026-Nov.json").exists()


def test_to_vr_sends_the_picked_kb_for_the_hosts_product(tmp_path):
    hosts = {"win.lab": {**F.EMPTY_HOST, "status": "scanned", "ipaddress": "192.0.2.10", "os_release": "Windows Server 2025"}}
    checks = {"vuls:KB5131080": {"name": "KB5131080: Windows Server 2025", "cvss_version": "3.1", "cves": []}}
    findings = [{"certname": "win.lab", "check_id": "vuls:KB5131080", "confidence": 100,
                 "packages": [], "kbs": ["5131080"]}]
    data, _ = F.to_vr(hosts, checks, findings, kb_index=_index(tmp_path))
    vuln = data[0]["vulnerabilities"][0]
    assert vuln["packages"] == ["5134635"]
    assert vuln["name"] == "KB5134635: Windows Server 2025"
    assert vuln["solution"].endswith("Apply KB5134635 to Windows Server 2025.")


def test_to_vr_keeps_the_scanned_title_without_msrc():
    hosts = {"win.lab": {**F.EMPTY_HOST, "status": "scanned", "ipaddress": "192.0.2.10", "os_release": "Windows Server 2025"}}
    checks = {"vuls:KB5131080": {"name": "KB5131080: Windows Server 2025", "cvss_version": "3.1", "cves": [],
                                 "solution": "Apply KB5131080 to Windows Server 2025."}}
    findings = [{"certname": "win.lab", "check_id": "vuls:KB5131080", "confidence": 100,
                 "packages": [], "kbs": ["5131080"]}]
    data, _ = F.to_vr(hosts, checks, findings)
    assert data[0]["vulnerabilities"][0]["name"] == "KB5131080: Windows Server 2025"


def test_load_msrc_is_none_when_off():
    assert SW.load_msrc({"msrc": "off"}) is None
