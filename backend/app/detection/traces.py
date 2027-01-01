"""
detection/traces.py — what people and programs left behind: downloads, Jump
Lists, SRUM, program launches, loaded libraries, shares, firewall rules, names
inside archives, and addresses known from earlier attacks.
"""
from __future__ import annotations

import logging
import os
import re
from functools import lru_cache
from urllib.parse import urlsplit

from app.detection.base import location_of

logger = logging.getLogger(__name__)

_PROGRAM = r"exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|lnk|iso|img|vhdx?|command|pkg|dmg|sh|elf"
_DOUBLE = re.compile(rf"\.(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|zip)\s*\.(?:{_PROGRAM.replace('|pkg|dmg|sh|elf', '')})$", re.I)
_IP_URL = re.compile(r"^(?:https?|ftp)://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?/", re.I)
_PRIVATE = re.compile(r"^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)")
_SCORE = {"critical": 90, "high": 75, "medium": 50, "low": 25}


def _name(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


def _add(engine, key, idx, row, category, severity, title, text, mitre):
    engine._add_finding(category, severity, title, text[:700], key,
                        {"row_index": idx, **{k: str(v)[:400] for k, v in row.items() if v not in (None, "", [])}},
                        score=_SCORE[severity], mitre=mitre)


def _place(engine, path: str):
    """(where, severity) of the most telling suspicious folder, or None."""
    hits = [(d, s) for _, d, s in engine._check_suspicious_paths(path, proc_name=_name(path))]
    return max(hits, key=lambda h: _SCORE[h[1]]) if hits else None


def detect_browser_downloads(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        path, url = str(row.get("path") or ""), str(row.get("url") or "")
        who = f"{row.get('user') or 'A user'} downloaded '{_name(path)}' from {url[:300]} at {row.get('timestamp')}"
        ip = _IP_URL.match(url)
        if _DOUBLE.search(path):
            _add(engine, key, idx, row, "initial_access", "high", "Downloaded program disguised as a document", f"{who}.", "T1036.007")
        elif ip and not _PRIVATE.match(ip.group(1)) and re.search(rf"\.(?:{_PROGRAM})$", path, re.I):
            _add(engine, key, idx, row, "initial_access", "medium", "Program downloaded from a bare IP address",
                 f"{who}. Ordinary software comes from a named site.", "T1105")


def detect_archive_contents(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        path = str(row.get("path") or "")
        if _DOUBLE.search(path):
            _add(engine, key, idx, row, "suspicious_file", "high", "Archive with a program disguised as a document",
                 f"'{row.get('archive')}' contains '{path}'.", "T1036.007")


def detect_program_launches(engine, key: str, rows: list[dict]) -> None:
    """PCA (Windows 11): written when Explorer started the program."""
    for idx, row in enumerate(rows):
        path = str(row.get("path") or "")
        if place := _place(engine, path):
            _add(engine, key, idx, row, "execution_evidence", place[1], f"Program started from {location_of(place[0])}",
                 f"Windows recorded that '{path}' was started, last on {row.get('last_run')}.", "T1204.002")


def detect_srum(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        path, sent = str(row.get("path") or ""), int(row.get("bytes_sent") or 0)
        place = _place(engine, path)
        if not place:
            continue
        seen = f"between {row.get('first_seen')} and {row.get('last_seen')}"
        if sent >= 100_000_000:
            _add(engine, key, idx, row, "exfiltration", "high", "Large upload by a program in an unusual folder",
                 f"'{path}' in {location_of(place[0])} sent {sent / 1e6:,.0f} MB {seen}. SRUM does not say what or where to.", "T1041")
        elif "bytes_sent" in row and sent:
            _add(engine, key, idx, row, "network", place[1], "Program in an unusual folder used the network",
                 f"'{path}' in {location_of(place[0])} sent {sent / 1e6:,.1f} MB {seen}.", "T1071")
        else:
            _add(engine, key, idx, row, "execution_evidence", place[1], f"Program ran from {location_of(place[0])} (SRUM)",
                 f"'{path}' was running {seen}.", "T1204.002")


def detect_loaded_modules(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        path, signer = str(row.get("path") or ""), str(row.get("signed_by") or "")
        if signer and signer != "unsigned" and not signer.startswith("invalid"):
            continue
        if place := _place(engine, path):
            _add(engine, key, idx, row, "process_anomaly", place[1], "Unsigned library loaded from an unusual folder",
                 f"'{path}' in {location_of(place[0])} is loaded into: {str(row.get('processes'))[:200]}.", "T1574.001")


def detect_shares(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        options = f"{row.get('access') or ''} {row.get('options') or ''}"
        if re.search(r"(?:Everyone|Anonymous Logon|S-1-1-0)[^;]*(?:Full|Change)|guest ok=yes.*(?:writable|writeable)=yes|"
                     r"(?:writable|writeable)=yes.*guest ok=yes|\*\([^)]*\brw\b", options, re.I):
            _add(engine, key, idx, row, "configuration", "medium", "Shared folder that anyone can write to",
                 f"'{row.get('name')}' ({row.get('path')}): {options.strip()[:300]}", "T1021.002")
        if "no_root_squash" in options:
            _add(engine, key, idx, row, "configuration", "medium", "Shared folder gives remote root full rights",
                 f"'{row.get('name')}' is exported with no_root_squash: {options.strip()[:300]}", "T1548")


def detect_firewall_rules(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        if str(row.get("action")).lower() != "allow" or str(row.get("direction")).lower() != "in" or not row.get("enabled"):
            continue
        path = str(row.get("program") or "")
        if place := _place(engine, path):
            _add(engine, key, idx, row, "defense_evasion", place[1], "Firewall lets others reach a program in an unusual folder",
                 f"Rule '{row.get('name')}' allows incoming connections to '{path}' in {location_of(place[0])}.", "T1562.004")


# ── Addresses known from earlier attacks ──────────────────────────────────

@lru_cache(maxsize=2)
def _addresses(path: str, changed: float) -> dict[str, str]:
    """c2-iocs.txt of Neo23x0/signature-base: ADDRESS[;comment], groups in comments."""
    out, group, fresh = {}, "", True
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("#"):
                text = line.lstrip("# ").rstrip("-= ")
                if text and (fresh or not group):
                    group = text
                fresh = False
                continue
            fresh = True
            parts = line.lower().split(";")
            address = re.sub(r"^\*?\.|:\d+$", "", parts[0].strip())
            if re.fullmatch(r"[a-z0-9.-]+\.[a-z0-9-]{2,}|\d{1,3}(?:\.\d{1,3}){3}", address) and not _PRIVATE.match(address):
                out[address] = next((p for p in parts[1:] if p and not p.isdigit()), group)
    return out


def _hosts(row: dict):
    for field in ("remote", "Raddr", "RemoteAddress", "DestinationIp", "DestinationHostname", "QueryName"):
        if row.get(field):
            yield re.sub(r":\d+$", "", str(row[field])).strip("[]")
    for field in ("url", "origin", "referrer"):
        if "://" in str(row.get(field)):
            try:
                yield urlsplit(str(row[field])).hostname or ""
            except ValueError:
                pass
    if "ttl" in row:                        # DNS cache
        yield from (str(row.get("name") or ""), str(row.get("data") or ""))


def detect_known_addresses(engine, key: str, rows: list[dict]) -> None:
    path = os.path.join(os.environ.get("YARA_RULES_DIR", "/app/yara_rules"), "iocs", "c2-iocs.txt")
    try:
        known = _addresses(path, os.path.getmtime(path))
    except OSError:
        return
    seen = set()
    for idx, row in enumerate(rows):
        for host in _hosts(row) if isinstance(row, dict) else ():
            host = host.lower().rstrip(".")
            parts = host.split(".")
            # The address itself or a name below it.
            hit = next((h for h in (".".join(parts[i:]) for i in range(max(1, len(parts) - 1))) if h in known), None)
            if hit and hit not in seen:
                seen.add(hit)
                _add(engine, key, idx, {**row, "indicator": hit, "list": "Neo23x0/signature-base (DRL 1.1)"}, "known_address", "medium",
                     f"Address known from earlier attacks: {hit}",
                     f"'{host}' is on the list signature-base ({known[hit][:150]}). The list also holds old addresses that "
                     f"have changed owner since, so check it before drawing conclusions.", "T1071")
