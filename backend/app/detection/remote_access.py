"""
detection/remote_access.py — which remote-access tools are on this host.

One RMM tool is usually the IT provider. Several at once are how attackers keep
a way back in when one is found, so the set is worth its own finding. It is a
lead: a managed host can have more than one for ordinary reasons. The finding
therefore collects what is needed to decide: where each tool was seen, when its
service was installed, and which server it reports to.
"""
from __future__ import annotations

import re
from urllib.parse import unquote

from app.event_content import event_content

_FAMILIES = {
    "SimpleHelp": r"simplehelp|jwrapper|[\\/](?:simpleservice|elev_win)\.exe",
    "ScreenConnect": r"screenconnect", "AnyDesk": r"anydesk",
    "TeamViewer": r"teamviewer", "NetLock RMM": r"netlock[_ ]?(?:rmm|agent)", "Splashtop": r"splashtop",
    # Installers are named <company>_rmm_v<version>_oid<guid>_…; the agent lives
    # in "RMM Agent".
    "MSP360 RMM": r"msp360|_rmm_v\d[\d._]*_\s?oid|[\\/]rmm agent[\\/]|rmm\.agent(?:\.launcher)?\.exe",
    "Atera": r"\batera", "LogMeIn": r"logmein|gotoassist", "RustDesk": r"rustdesk",
    "MeshCentral": r"meshagent|mesh\s?central", "Tactical RMM": r"tacticalrmm",
    "Action1": r"\baction1", "DWService": r"dwagent|dwservice", "Ammyy": r"ammyy",
    "UltraViewer": r"ultraviewer", "Syncro": r"\bsyncro\b", "Kaseya": r"kaseya",
    "Datto RMM": r"datto\s?rmm|centrastage", "N-able": r"\bn-able", "Pulseway": r"pulseway",
    "TruGrid": r"trugrid|tg\.windows\.connector", "NinjaOne": r"ninjarmm",
}
_PATTERNS = {name: re.compile(p, re.I) for name, p in _FAMILIES.items()}
_ANY = re.compile("|".join(f"(?:{p})" for p in _FAMILIES.values()), re.I)
# Lists of programs that were installed or ran. Not file listings: a file name
# in a million-row listing says little and takes long to scan.
_PROGRAM_LISTS = ("prefetch", "pslist", "process", "service", "autorun", "userassist",
                  "bam", "scheduledtask", "yara")
_RELAY = re.compile(r"[?&]h=([A-Za-z0-9._-]+)(?:&p=(\d+))?", re.I)
_CLIENT_ID = re.compile(r"screenconnect client \(([0-9a-f]{16})\)", re.I)

_NOTES = {
    "SimpleHelp": "SimpleHelp: the server is in serviceconfig.xml (JWrapper-Remote Access\\"
                  "JWAppsSharedConfig); versions 5.5.7 and older are open to CVE-2024-57727.",
    "MSP360 RMM": "MSP360 RMM: the installer's file name starts with the company it was made "
                  "for. If that is not this organisation, treat it as an intrusion. Microsoft "
                  "described phishing in 2026 that installs MSP360 RMM and then ScreenConnect.",
}


def _text(row: dict, event: bool) -> str:
    """What in this row can name a program. Column names differ per collector,
    so take every value; of an event, only installs and the program's own log."""
    if event:
        provider = str(row.get("provider") or "")
        if provider.lower() in ("service control manager", "msiinstaller"):
            return provider + " " + " ".join(event_content(row, 1000).values())
        return provider
    return unquote(" ".join(str(v)[:600] for k, v in row.items()
                            if isinstance(v, str) and not str(k).startswith("_")))


def find_remote_access_tools(structured_data: dict) -> dict[str, dict]:
    """{tool: {places, installed, servers, example}}"""
    found: dict[str, dict] = {}
    for artifact, rows in structured_data.items():
        if artifact.startswith("_") or not isinstance(rows, list):
            continue
        name = artifact.lower().replace("_", "")
        events = "evtx" in name or "eventlog" in name
        if events:
            if not name.endswith(("system", "application")):
                continue
        elif not any(word in name for word in _PROGRAM_LISTS):
            continue
        for idx, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            text = _text(row, events)
            if not _ANY.search(text):
                continue
            for tool, pattern in _PATTERNS.items():
                if not pattern.search(text):
                    continue
                entry = found.setdefault(tool, {"places": [], "installed": set(),
                                                "servers": set(), "ids": set(),
                                                "example": ""})
                if not any(p["artifact"] == artifact for p in entry["places"]):
                    entry["places"].append({"artifact": artifact, "row_index": idx})
                # Service installed; MSI package installed.
                if events and str(row.get("event_id")) in ("7045", "1033", "11707"):
                    entry["installed"].add(str(row.get("timestamp", ""))[:19])
                if tool == "ScreenConnect":
                    for host, port in _RELAY.findall(text):
                        entry["servers"].add(f"{host}:{port}" if port else host)
                    entry["ids"].update(i.lower() for i in _CLIENT_ID.findall(text))
                if not entry["example"]:
                    values = event_content(row).values() if events else (
                        v for v in row.values() if isinstance(v, str) and ("\\" in v or "/" in v))
                    path = next((v for v in values if pattern.search(unquote(v))), "")
                    entry["example"] = unquote(path)[:220]
    return found


def remote_access_finding(structured_data: dict) -> dict | None:
    """A finding when two or more different tools are on the host."""
    found = find_remote_access_tools(structured_data)
    if len(found) < 2:
        return None
    names = sorted(found)
    details, places, seen = [], [], set()
    for name in names:
        entry = found[name]
        parts = [entry["example"] or "seen in the event log"]
        if entry["installed"]:
            parts.append("installed " + ", ".join(sorted(entry["installed"])[:4]))
        if entry["servers"]:
            parts.append("connects to " + ", ".join(sorted(entry["servers"])[:4]))
        if entry["ids"]:
            parts.append("client id " + ", ".join(sorted(entry["ids"])))
        details.append(f"{name}: " + "; ".join(parts))
        for place in entry["places"]:
            if place["artifact"] not in seen:
                seen.add(place["artifact"])
                places.append(place)
    own_servers = sorted({s.split(":")[0].lower() for s in
                          found.get("ScreenConnect", {}).get("servers", ())
                          if not s.split(":")[0].lower().endswith(".screenconnect.com")})
    return {
        "category": "remote_access", "severity": "high" if len(found) >= 3 else "medium",
        "title": f"Several remote-access tools on one host: {', '.join(names)}",
        "description": (
            f"{len(names)} different remote-access tools were found: {', '.join(names)}. "
            f"Attackers install a second one to keep access if the first is removed, but a "
            f"managed host can also have several for ordinary reasons. Ask IT which of them "
            f"are approved, and compare install times and servers."),
        # Kept apart from the description: a language model took the sentence
        # about a known campaign for something found on this host.
        "advice": " ".join(_NOTES[n] for n in names if n in _NOTES)
                  + (" The ScreenConnect server is not on screenconnect.com, so someone runs it "
                     "themselves: find out who owns the domain." if own_servers else ""),
        "artifact": "remote_access",
        "evidence": {"tools": details, "places": places,
                     "iocs": [{"type": "domain", "value": h} for h in own_servers]},
        "score": 75 if len(found) >= 3 else 55, "mitre": "T1219", "occurrences": 1,
    }
