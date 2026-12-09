"""
Microsoft's security update data (MSRC CVRF), used to pick the one KB VR should match a Windows finding on (R2).

VR wants every KB a finding sends to be offered, a scanner lists every KB that
fixes a CVE, and Windows Update offers only the newest cumulative update. So a
finding sends one KB: hotpatch KBs go when a normal update also fixes it, and
the rest are walked forward through Microsoft's supersedence for the host's product.
"""

import json
import logging
import os
import re
import urllib.request

from lib.threat_intel import fetch

logger = logging.getLogger("transformer")

MSRC_URL = "https://api.msrc.microsoft.com/cvrf/v3.0"
MODES = ("off", "download", "directory")
STATE_FILE = ".revisions.json"
HOTPATCH = "Security Hotpatch Update"
DOTNET = "Microsoft .NET Framework"
_MONTH_RE = re.compile(r"^\d{4}-[A-Z][a-z]{2}$")
_KB_RE = re.compile(r"^(?:KB)?(\d{6,8})$", re.I)


# Without it MSRC answers in XML.
JSON = {"Accept": "application/json"}


def _get_json(url, timeout):
    request = urllib.request.Request(url, headers=JSON)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def _read_state(directory):
    try:
        with open(os.path.join(directory, STATE_FILE), encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def _write_state(directory, state):
    path = os.path.join(directory, STATE_FILE)
    with open(path + ".new", "w", encoding="utf-8") as handle:
        json.dump(state, handle, sort_keys=True)
    os.replace(path + ".new", path)


def refresh(defaults):
    """Fetch any month that is missing or has been revised. A failure is logged and keeps what's there."""
    if defaults.get("msrc", "off") != "download":
        return
    directory = defaults.get("msrc_dir", "")
    base = (defaults.get("msrc_url") or MSRC_URL).rstrip("/")
    months = int(defaults.get("msrc_months", 12))
    timeout = int(defaults.get("msrc_timeout", 300))
    try:
        index = _get_json(f"{base}/updates", timeout).get("value") or []
    except Exception as err:
        logger.error(f"msrc: index from {base}/updates failed, keeping the months already here: {err}")
        return
    # Microsoft also publishes the odd month under a second ID (Dec-2026), so only the YYYY-Mon form is read.
    wanted = sorted((u for u in index if _MONTH_RE.match(u.get("ID") or "")),
                    key=lambda u: u.get("InitialReleaseDate") or "")[-months:]
    state = _read_state(directory)
    for update in wanted:
        month, revised = update["ID"], update.get("CurrentReleaseDate") or ""
        path = os.path.join(directory, f"{month}.json")
        if os.path.exists(path) and state.get(month) == revised:
            continue
        try:
            fetch(f"{base}/cvrf/{month}", path, timeout, JSON)
            state[month] = revised
            logger.info(f"msrc: {month} downloaded (revised {revised})")
        except Exception as err:
            logger.error(f"msrc: {month} download failed, keeping any previous file: {err}")
    keep = {u["ID"] for u in wanted}
    for name in os.listdir(directory):
        if name.endswith(".json") and _MONTH_RE.match(name[:-5]) and name[:-5] not in keep:
            os.unlink(os.path.join(directory, name))
            state.pop(name[:-5], None)
    _write_state(directory, state)


def _bare(kb):
    match = _KB_RE.match(str(kb or "").strip())
    return match.group(1) if match else None


def load(defaults):
    """The KB index from every month in msrc_dir, or None when the mode is off or nothing loaded.

    {"released": {kb: ISO date it first appeared}, "build": {kb: (10, 0, 26100, 34029)}, "hotpatch": {kb},
     "next": {kb: {(product, kb that supersedes it)}}, "products": {kb: {product}}, "by_product": {product: {kb}}}
    """
    if defaults.get("msrc", "off") == "off":
        return None
    directory = defaults.get("msrc_dir", "")
    released, builds, hotpatch, nxt, kb_products = {}, {}, set(), {}, {}
    loaded = 0
    for name in sorted(os.listdir(directory) if os.path.isdir(directory) else []):
        if not name.endswith(".json") or name.startswith("."):
            continue
        try:
            with open(os.path.join(directory, name), encoding="utf-8") as handle:
                document = json.load(handle)
            products = {p["ProductID"]: p.get("Value", "")
                        for p in (document.get("ProductTree") or {}).get("FullProductName") or []}
            issued = ((document.get("DocumentTracking") or {}).get("InitialReleaseDate") or "")[:10]
        except Exception as err:
            logger.error(f"msrc: {name} unreadable, left out: {err}")
            continue
        loaded += 1
        for vulnerability in document.get("Vulnerability") or []:
            for remediation in vulnerability.get("Remediations") or []:
                kb = _bare((remediation.get("Description") or {}).get("Value"))
                if remediation.get("Type") != 2 or not kb:
                    continue
                if issued and (kb not in released or issued < released[kb]):
                    released[kb] = issued
                build = _build(remediation.get("FixedBuild"))
                if build > builds.get(kb, ()):
                    builds[kb] = build
                if remediation.get("SubType") == HOTPATCH:
                    hotpatch.add(kb)
                kb_products.setdefault(kb, set()).update(
                    products.get(i, i) for i in remediation.get("ProductID") or [])
                for old in re.split(r"[,;\s]+", remediation.get("Supercedence") or ""):
                    old = _bare(old)
                    if not old or old == kb:
                        continue
                    for product_id in remediation.get("ProductID") or []:
                        nxt.setdefault(old, set()).add((products.get(product_id, product_id), kb))
    if not loaded:
        logger.error(f"msrc: no CVRF documents in {directory}, so Windows findings send their KBs as scanned")
        return None
    by_product = {}
    for kb, names in kb_products.items():
        for name in names:
            by_product.setdefault(name, set()).add(kb)
    return {"released": released, "build": builds, "hotpatch": hotpatch, "next": nxt,
            "products": kb_products, "by_product": by_product}


def _for_product(product, name):
    # MSRC splits each release into a full and a Server Core product, and names .NET "<framework> on <OS>".
    return bool(product) and (name == product or name.startswith(product + " (") or f" on {product}" in name)


def _build(text):
    try:
        return tuple(int(part) for part in str(text or "").split("."))
    except ValueError:
        return ()


def _newest(index, kbs):
    # A month's cumulative update and its standalone fixes (PowerShell, say) supersede the same KB; the build says which is the later.
    return max(kbs, key=lambda kb: (index["build"].get(kb, ()), index["released"].get(kb, ""), int(kb)))


def _walk(index, kb, product, limit=60):
    """The newest normal update that supersedes kb on its own product lines for this OS, or kb when nothing does."""
    lines = {name for name in index["products"].get(kb, ()) if _for_product(product, name)}
    # A KB MSRC names only as superseded has no products of its own, so the host's product stands in.
    on_line = (lambda name: name in lines) if lines else (lambda name: _for_product(product, name))
    seen, current = {kb}, kb
    for _ in range(limit):
        after = {k for name, k in index["next"].get(current, ())
                 if not product or on_line(name)}
        after = {k for k in after if k not in index["hotpatch"] and k not in seen}
        if not after:
            break
        current = _newest(index, after)
        seen.add(current)
    return _cumulative(index, current, lines)


def _cumulative(index, kb, lines):
    """For .NET Framework, the newest update on the same product line, since each one includes the ones before."""
    # shortcut: MSRC records no supersedence between .NET updates, so this trusts Microsoft to keep them cumulative.
    dotnet = [name for name in lines if name.startswith(DOTNET)]
    candidates = {k for name in dotnet for k in index["by_product"].get(name, ()) if k not in index["hotpatch"]}
    # FixedBuild lists several framework versions here, so release date orders them.
    return max(candidates | {kb}, key=lambda k: (index["released"].get(k, ""), int(k))) if candidates else kb


def pick(index, kbs, product=""):
    """The one KB VR should match this finding on, as a one-item list, or the KBs unchanged without an index."""
    kbs = [k for k in (_bare(kb) for kb in kbs or []) if k]
    if not index or not kbs:
        return kbs
    normal = [kb for kb in kbs if kb not in index["hotpatch"]] or kbs
    return [_newest(index, [_walk(index, kb, product) for kb in normal])]
