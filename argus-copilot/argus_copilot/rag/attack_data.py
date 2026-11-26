"""
MITRE ATT&CK Enterprise techniques as retrieval documents.

`build_from_stix` turns the official STIX bundle into a compact list of
techniques (id, name, tactics, platforms, description); `load_techniques`
reads the cached copy that ships with the repo, so indexing works offline.

Source: https://github.com/mitre-attack/attack-stix-data
ATT&CK is (c) The MITRE Corporation; see https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""

from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path
from typing import Any

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            "master/enterprise-attack/enterprise-attack.json")

DATA_PATH = Path(__file__).resolve().parents[2] / "data" / "attack_enterprise_techniques.json"

_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_CODE = re.compile(r"<code>(.*?)</code>")


def _clean(text: str) -> str:
    """Strip ATT&CK citation markers and markdown links from a description."""
    text = _CITATION.sub("", text or "")
    text = _MD_LINK.sub(r"\1", text)
    text = _CODE.sub(r"\1", text)
    return re.sub(r"\s+", " ", text).strip()


def _attack_id(obj: dict[str, Any]) -> tuple[str, str]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url", "")
    return "", ""


def build_from_stix(bundle: dict[str, Any]) -> dict[str, Any]:
    """Extract active (not revoked, not deprecated) techniques from a STIX bundle."""
    objects = bundle.get("objects", [])
    version = next((o.get("x_mitre_version") for o in objects
                    if o.get("type") == "x-mitre-collection"), None)

    raw = []
    for o in objects:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid, url = _attack_id(o)
        if not tid:
            continue
        raw.append((tid, url, o))

    names = {tid: o.get("name", "") for tid, _, o in raw}
    techniques = []
    for tid, url, o in raw:
        name = o.get("name", "")
        parent = tid.split(".")[0] if "." in tid else None
        full_name = f"{names.get(parent, parent)}: {name}" if parent else name
        techniques.append({
            "id": tid,
            "name": full_name,
            "url": url,
            "tactics": sorted({p["phase_name"] for p in o.get("kill_chain_phases", [])
                               if p.get("kill_chain_name") == "mitre-attack"}),
            "platforms": o.get("x_mitre_platforms", []),
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
            "description": _clean(o.get("description", "")),
        })
    techniques.sort(key=lambda t: [int(p) if p.isdigit() else p
                                   for p in re.split(r"[T.]", t["id"]) if p])
    return {"attack_version": version, "source": STIX_URL, "techniques": techniques}


def fetch_and_save(path: Path = DATA_PATH, url: str = STIX_URL) -> dict[str, Any]:
    """Download the STIX bundle and write the compact technique list to `path`."""
    with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 (fixed https URL)
        bundle = json.load(resp)
    data = build_from_stix(bundle)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    return data


def load_techniques(path: Path = DATA_PATH) -> list[dict[str, Any]]:
    return json.loads(Path(path).read_text(encoding="utf-8"))["techniques"]


def document_text(t: dict[str, Any], max_chars: int = 1500) -> str:
    """The text that gets embedded for one technique."""
    head = f"{t['id']} {t['name']}. Tactics: {', '.join(t['tactics']) or 'n/a'}. "
    return (head + t["description"])[:max_chars]
