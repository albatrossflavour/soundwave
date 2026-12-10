"""Run from files/python with: python3 -m pytest tests -q

The Ratchet responses below follow what ratchet serve returned on the lab on 2026-12-10.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from cassettes.ratchet import build  # noqa: E402

AT = "2026-12-10T04:25:49Z"
NET = "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2025"


def _answer(node, key, cves, cvss=None, severity=None, answer="affected"):
    return {"node": node, "answer": answer,
            "advisory": {"id": key, "cves": cves, "severity": severity, "cvss": cvss},
            "package": {"name": NET, "installed": ["4.8.9363.0"]},
            "fix": {"state": "ready", "fixed_version": "4.8.9366.0", "offered_version": "4.8.9366.0"},
            "evaluation": {"id": "eval-x", "at": AT}, "text": "Fix ready: 4.8.9366.0 is offered, not yet installed"}


class FakeRatchet:
    def __init__(self, routes):
        self.routes = routes
        self.asked = []

    def get(self, path):
        self.asked.append(path)
        return self.routes[path]


def _routes(**extra):
    routes = {
        "/v1/evaluation": {"at": AT, "status": "ok"},
        "/v1/windows-kbs": {"hosts": {"dc1.example.com": {"Windows Server 2025": "10.0.26100.33822", NET: "4.8.9363.0"},
                                      "w2.example.com": {NET: "4.8.9366.0", "Windows Server 2025": "10.0.26100.33822"}}},
        "/v1/do-first": {"items": [
            {"key": "KB5137282", "family": "windows", "label": NET, "kev": True},
            {"key": "RLSA-2026:1", "family": "Rocky", "label": "openssl"},
        ]},
        "/v1/stuck": {"released": []},
        "/v1/items/KB5137282": {"answers": [
            _answer("dc1.example.com", "KB5137282", ["CVE-2026-142748"],
                    {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C"}, "critical"),
            _answer("w2.example.com", "KB5137282", ["CVE-2026-142748"], answer="fixed"),
        ]},
    }
    routes.update(extra)
    return routes


def test_windows_item_becomes_one_check_and_a_finding_per_affected_host():
    doc = build(FakeRatchet(_routes())).to_dict()
    check = doc["checks"]["ratchet:KB5137282"]
    assert check["name"] == f"KB5137282: {NET}"
    assert check["cves"] == ["CVE-2026-142748"]
    assert (check["cvss_score"], check["cvss_version"], check["severity"]) == (9.8, "3.1", "critical")
    assert check["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert (check["vendor_severity"], check["fix_type"], check["kev"]) == ("critical", "vendor-fix", True)
    assert [f["certname"] for f in doc["findings"]] == ["dc1.example.com"]
    finding = doc["findings"][0]
    assert (finding["kbs"], finding["state"], finding["confidence"], finding["detected_at"]) == (["KB5137282"], "fixable", 100, AT)
    assert "4.8.9363.0 is below KB5137282's fixed build 4.8.9366.0" in finding["evidence"]


def test_every_judged_windows_host_is_a_host_block_with_no_address():
    doc = build(FakeRatchet(_routes())).to_dict()
    assert sorted(doc["hosts"]) == ["dc1.example.com", "w2.example.com"]
    host = doc["hosts"]["w2.example.com"]
    assert (host["status"], host["ipaddress"], host["scan_end"], host["os_family"]) == ("scanned", "", AT, "windows")
    assert host["os_release"] == "Windows Server 2025"
    assert doc["cassette"]["run_id"] == AT


def test_only_windows_items_are_read_and_stuck_released_ones_count_too():
    routes = _routes(**{"/v1/stuck": {"released": [{"key": "KB5000001", "family": "windows", "label": "Windows Server 2025"}]},
                        "/v1/items/KB5000001": {"answers": [_answer("w2.example.com", "KB5000001", ["CVE-2026-1"])]}})
    client = FakeRatchet(routes)
    doc = build(client).to_dict()
    assert "/v1/items/RLSA-2026%3A1" not in client.asked
    assert sorted(doc["checks"]) == ["ratchet:KB5000001", "ratchet:KB5137282"]


def test_a_check_with_no_score_carries_none_so_soundwave_holds_it_back():
    routes = _routes(**{"/v1/items/KB5137282": {"answers": [_answer("dc1.example.com", "KB5137282", ["CVE-2026-1"])]}})
    check = build(FakeRatchet(routes)).to_dict()["checks"]["ratchet:KB5137282"]
    assert "cvss_score" not in check
