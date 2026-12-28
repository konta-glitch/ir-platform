"""
detection/remote_access.py — several remote-access tools on one host.

One RMM tool is usually the IT provider. Several at once are how attackers keep
a way back in when one is found, so the combination is worth its own finding.
It is a lead: a managed host can have more than one for ordinary reasons.
"""
from __future__ import annotations

import json
import re

_FAMILIES = {
    "SimpleHelp": r"simplehelp|jwrapper|[\\/](?:simpleservice|elev_win)\.exe",
    "ScreenConnect": r"screenconnect|connectwise", "AnyDesk": r"anydesk",
    "TeamViewer": r"teamviewer", "NetLock RMM": r"netlock", "Splashtop": r"splashtop",
    "Atera": r"\batera", "LogMeIn": r"logmein|gotoassist", "RustDesk": r"rustdesk",
    "MeshCentral": r"meshagent|mesh\s?central", "Tactical RMM": r"tacticalrmm",
    "Action1": r"\baction1", "DWService": r"dwagent|dwservice", "Ammyy": r"ammyy",
    "UltraViewer": r"ultraviewer", "Syncro": r"\bsyncro\b", "Kaseya": r"kaseya",
    "Datto RMM": r"datto\s?rmm", "N-able": r"\bn-able", "Pulseway": r"pulseway",
}
_PATTERNS = {name: re.compile(p, re.I) for name, p in _FAMILIES.items()}


def detect_remote_access_overlap(engine) -> None:
    found: dict[str, list[dict]] = {}
    for f in engine.findings:
        # Only findings about a remote-access tool; a name in some unrelated
        # evidence is not an installed program.
        if f.get("mitre") != "T1219" and "rmm" not in f.get("title", "").lower():
            continue
        text = json.dumps(f.get("evidence", {}), default=str, ensure_ascii=False)
        for name, pattern in _PATTERNS.items():
            if pattern.search(text):
                found.setdefault(name, []).append(f)
    if len(found) < 2:
        return
    names = sorted(found)
    ids = [found[n][0]["id"] for n in names]
    extra = ""
    if "SimpleHelp" in found:
        extra = (" For SimpleHelp, read the server address in serviceconfig.xml "
                 "(JWrapper-Remote Access\\JWAppsSharedConfig) and the version: 5.5.7 and "
                 "older are open to CVE-2024-57727.")
    engine._add_finding(
        "correlated_risk", "high" if len(found) >= 3 else "medium",
        f"Several remote-access tools on one host: {', '.join(names)}",
        f"{len(names)} different remote-access tools were seen ({', '.join(names)}). "
        f"Attackers install a second one to keep access if the first is removed, but a "
        f"managed host can also have several for ordinary reasons. Check with IT which of "
        f"them are approved, and compare install times and the servers they connect to."
        f"{extra} Based on: {', '.join(ids)}.",
        "correlated",
        {"entity_kind": "remote_access", "tools": names, "finding_ids": ids},
        score=75 if len(found) >= 3 else 55, mitre="T1219",
    )
