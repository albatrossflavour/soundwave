#!/usr/bin/env python3
"""
ratchet cassette: Ratchet's Windows answers as the findings file (R4).

Ratchet judges each Windows host's OS and .NET Framework builds against
Microsoft's own fixed builds (MSRC), which neither scanner here can: the
Greenbone community feed has had no Microsoft bulletin tests since January
2026, and Vuls matches only the OS product. Only Windows is read. Vuls and
Greenbone already cover Linux, and pushing Ratchet's Linux answers as well
would put every package fix in VR twice.

It reads Ratchet's HTTPS API with this node's Puppet certificate, which has
to be in ratchet::central's serve_clients. A check is one KB on one product,
`ratchet:<KB>`, carrying the CVEs, worst MSRC severity and highest CVSS score
Ratchet gives it. A finding is one affected host.

What it will not invent:

  ipaddress      Ratchet keeps none. Left empty, and Soundwave's merge keeps
                 the address another cassette has for the host.
  confidence     Ratchet compares builds rather than guessing, so 100.

A run that can't read Ratchet writes nothing, so the previous file stays and
its age is what the staleness alert reports.

The format is docs/findings-file.md.
"""

import json
import logging
import os
import ssl
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib import findings as F  # noqa: E402
from lib.config_helper import load_transformer_parameters  # noqa: E402

logger = logging.getLogger("transformer")

CASSETTE = "ratchet"
FAMILY = "windows"
TIMEOUT = 60
CVE_NAMES = 10
# MSRC's ratings onto the PE enum the format's vendor_severity uses.
VENDOR_SEVERITY = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


class Ratchet:
    """GET against Ratchet's API, always verifying its certificate and presenting ours."""

    def __init__(self, url, cert_file, key_file, ca_cert, timeout=TIMEOUT):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.context = ssl.create_default_context(cafile=ca_cert)
        self.context.load_cert_chain(certfile=cert_file, keyfile=key_file)

    def get(self, path):
        with urllib.request.urlopen(f"{self.url}{path}", context=self.context, timeout=self.timeout) as response:
            return json.load(response)


def _cvss(advisory):
    """(score, version, vector) from Ratchet's advisory cvss, or (None, '', '')."""
    cvss = (advisory or {}).get("cvss") or {}
    score, vector = cvss.get("score"), cvss.get("vector") or ""
    if score is None:
        return None, "", ""
    head = vector.split("/", 1)[0]
    version = head.split(":", 1)[1] if head.startswith("CVSS:") else ""
    # Microsoft appends temporal metrics; the base vector is what the format and VR carry.
    base = "/".join(p for p in vector.split("/") if p.split(":", 1)[0] not in ("E", "RL", "RC"))
    return float(score), version, base


def _summary(key, product, cves):
    named = ", ".join(cves[:CVE_NAMES])
    more = f" and {len(cves) - CVE_NAMES} more" if len(cves) > CVE_NAMES else ""
    return f"{key} is Microsoft's security update for {product}. It fixes {named}{more}."


def add_item(document, item, detail):
    """One check for the item and a finding per affected host. Returns the findings added."""
    key, product = item["key"], item.get("label") or ""
    check_id = f"ratchet:{key}"
    added = 0
    for answer in detail.get("answers") or []:
        if answer.get("answer") != "affected":
            continue
        advisory = answer.get("advisory") or {}
        cves = sorted(advisory.get("cves") or [])
        score, version, vector = _cvss(advisory)
        check = {
            "name": f"{key}: {product}",
            "summary": _summary(key, product, cves),
            "solution": f"Apply {key} to {product}.",
            "fix_type": "vendor-fix",
            "vendor_severity": VENDOR_SEVERITY.get(advisory.get("severity") or "", ""),
            "cves": cves,
            "references": [f"https://msrc.microsoft.com/update-guide/vulnerability/{c}" for c in cves[:CVE_NAMES]],
            "kev": bool(item.get("kev")),
        }
        if score is not None:
            check.update(cvss_score=score, cvss_version=version, cvss_vector=vector, severity=F.severity_of(score))
        document.check(check_id, **check)
        fix = answer.get("fix") or {}
        installed = ", ".join((answer.get("package") or {}).get("installed") or [])
        document.finding(
            certname=answer["node"], check_id=check_id, detected_at=(answer.get("evaluation") or {}).get("at", ""),
            confidence=100, state="fixable", port=None, packages=[], kbs=[key],
            evidence=f"{product} at {installed} is below {key}'s fixed build {fix.get('fixed_version')}. "
                     f"{answer.get('text') or ''}".strip(),
        )
        added += 1
    return added


def build(client):
    """The ratchet document from Ratchet's Windows hosts and items. Raises when Ratchet can't be read."""
    evaluation = client.get("/v1/evaluation")
    at = evaluation.get("at") or ""
    document = F.Document(CASSETTE, "ratchet", run_id=at,
                          confidence_scale={"min": 0, "max": 100, "kind": "build-comparison"})
    for certname, builds in sorted((client.get("/v1/windows-kbs").get("hosts") or {}).items()):
        # msrc.pick walks a KB along the host's OS product line, which is the one product here that isn't .NET.
        os_release = next((p for p in builds or {} if ".NET Framework" not in p), "")
        document.host(certname, os_family=FAMILY, os_release=os_release, collection="local", status="scanned",
                      authenticated=True, scan_start=at, scan_end=at)
    items = (client.get("/v1/do-first").get("items") or []) + (client.get("/v1/stuck").get("released") or [])
    seen = set()
    for item in items:
        if item.get("family") != FAMILY or item["key"] in seen:
            continue
        seen.add(item["key"])
        add_item(document, item, client.get(f"/v1/items/{urllib.parse.quote(item['key'], safe='')}"))
    return document


def main():
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")
    params = load_transformer_parameters(section="RATCHET")
    pe = load_transformer_parameters(section="PE")
    defaults = load_transformer_parameters(section="DEFAULT")
    try:
        client = Ratchet(params["url"], pe["cert_file"], pe["key_file"], pe["ca_cert"])
        document = build(client)
    except Exception as err:
        logger.error(f"ratchet: could not read {params.get('url')}, keeping the previous cassette: {err}")
        return 1
    document.write(os.path.join(defaults["cassette_dir"], f"{CASSETTE}.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
