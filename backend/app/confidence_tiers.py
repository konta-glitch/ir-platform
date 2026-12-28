"""
confidence_tiers.py — how well is each finding proven?

Gives every finding a tier — CONFIRMED, LIKELY or SUSPECTED — from the number of
independent KINDS of evidence that show the same thing, using the rules in
knowledge/tiering.yaml. Deterministic: same collection, same tiers. It replaces
the percentages that were either fixed (85% for critical) or made up by the model.

Two things count as "the same":
  - the same file path, or
  - the same file name when one side has no path (Prefetch stores only
    "X.EXE-1A2B3C4D.pf"), unless it is a common system tool. Every host has
    powershell.exe in Prefetch, so that would corroborate anything.
  - the same hash or the same remote address.

The tier is about whether the act happened, not whether it was malicious.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from collections import Counter, defaultdict
from functools import lru_cache

import yaml

from app.detection.event_sources import from_expected_log
from app.forensic_knowledge import KNOWLEDGE_DIR, note_for

logger = logging.getLogger(__name__)

TIERS = ("CONFIRMED", "LIKELY", "SUSPECTED", "UNCONFIRMED")
TIER_CONFIDENCE = {"CONFIRMED": 0.95, "LIKELY": 0.75, "SUSPECTED": 0.4, "UNCONFIRMED": 0.1}

_PATH_FIELDS = (
    "path", "Path", "FullPath", "OSPath", "image", "Image", "Exe", "ExecutablePath",
    "executable", "Executable", "NewProcessName", "ProcessName", "TargetFilename",
    "PathName", "image_path", "ImagePath", "binary_path", "name_decoded",
    "original_path", "filename", "FileName", "Name", "name", "EntryPath",
)
_COMMAND_FIELDS = ("CommandLine", "cmdline", "command_line", "command", "Command",
                   "Cmdline", "value", "Value")
_HASH_FIELDS = ("hash", "Hash", "sha256", "SHA256", "sha1", "SHA1", "md5", "MD5", "Hashes")
_REMOTE_FIELDS = ("remote", "Raddr", "RemoteAddress", "remote_address", "DestinationIp",
                  "dest_ip", "endpoint")

_PROGRAM_EXT = r"(?:exe|dll|sys|scr|com|pif|cpl|ocx|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|jar|msi|lnk|bin|dat|tmp)"
_PATH_RE = re.compile(rf"(?:[A-Za-z]:|\\Device\\HarddiskVolume\d+|\\VOLUME\{{[^}}]+\}})"
                      rf"\\[^\"*?<>|\r\n]*?\.{_PROGRAM_EXT}\b", re.I)
_NAME_RE = re.compile(rf"^[^\\/:*?\"<>|]+\.{_PROGRAM_EXT}$", re.I)
_PREFETCH_RE = re.compile(r"^(.+\.[A-Z0-9]{1,4})-[0-9A-F]{6,8}\.pf$", re.I)
_DEVICE_RE = re.compile(r"^(?:\\\\\?\\)?(?:[a-z]:|\\device\\harddiskvolume\d+|\\volume\{[^}]+\})", re.I)
_HASH_RE = re.compile(r"\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b", re.I)
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# Present on practically every Windows host: the name alone proves nothing.
_COMMON_NAMES = frozenset("""
svchost.exe explorer.exe cmd.exe powershell.exe pwsh.exe conhost.exe rundll32.exe
regsvr32.exe mshta.exe wscript.exe cscript.exe msiexec.exe schtasks.exe sc.exe
net.exe net1.exe reg.exe wmic.exe certutil.exe bitsadmin.exe taskhostw.exe
dllhost.exe services.exe lsass.exe csrss.exe smss.exe wininit.exe winlogon.exe
spoolsv.exe setup.exe install.exe installer.exe update.exe updater.exe
uninstall.exe chrome.exe msedge.exe firefox.exe onedrive.exe teams.exe
python.exe java.exe javaw.exe node.exe wmiprvse.exe searchindexer.exe
""".split())


@lru_cache(maxsize=1)
def _rules() -> dict:
    return yaml.safe_load((KNOWLEDGE_DIR / "tiering.yaml").read_text(encoding="utf-8"))


# ── Classes of evidence ───────────────────────────────────────────────────

@lru_cache(maxsize=4096)
def _base_class(artifact: str) -> str:
    name = artifact.lower()
    for rule in _rules()["artifacts"]:
        if any(m in name for m in rule["match"]):
            return rule["class"]
    return ""


@lru_cache(maxsize=4096)
def _event_class(is_sysmon: bool, event_id: str) -> str:
    try:
        eid = int(event_id)
    except ValueError:
        return "event"
    tables = _rules()["events"]
    for cls, ids in tables["sysmon" if is_sysmon else "any"].items():
        if eid in ids:
            return cls
    return "event"


def evidence_class(artifact: str, row: dict | None) -> str:
    """The kind of evidence a row is, or "" if it carries no weight."""
    cls = _base_class(artifact or "")
    if cls != "event":
        return cls
    row = row if isinstance(row, dict) else {}
    eid = row.get("event_id") or row.get("EventID") or row.get("Id") or ""
    source = f"{artifact} {row.get('channel') or ''} {row.get('provider') or ''}".lower()
    is_sysmon = "sysmon" in source
    if not is_sysmon and str(eid).isdigit() and not from_expected_log(int(eid), row):
        return "event"
    return _event_class(is_sysmon, str(eid))


# ── What a finding or row is about ────────────────────────────────────────

def _norm_path(value: str) -> str:
    return _DEVICE_RE.sub("", value.strip().strip('"').replace("/", "\\").lower())


def _path_entities(value: str):
    """Yield ("path", p) and ("name", n) from one field value."""
    value = value.strip().strip('"')
    pf = _PREFETCH_RE.match(value.replace("/", "\\").rsplit("\\", 1)[-1])
    if pf:
        yield "name", pf.group(1).lower()
        return
    if "\\" in value or "/" in value:
        m = _PATH_RE.search(value.replace("/", "\\"))
        if m:
            path = _norm_path(m.group())
            yield "path", path
            yield "name", path.rsplit("\\", 1)[-1]
    elif _NAME_RE.match(value):
        yield "name", value.lower()


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def entities(row: dict) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for field in _PATH_FIELDS + _COMMAND_FIELDS:
        value = row.get(field)
        if isinstance(value, str) and value:
            found.update(_path_entities(value[:2000]))
    for field in _HASH_FIELDS:
        value = row.get(field)
        if isinstance(value, str):
            found.update(("hash", h.lower()) for h in _HASH_RE.findall(value))
    for field in _REMOTE_FIELDS:
        value = row.get(field)
        if isinstance(value, str):
            found.update(("ip", ip) for ip in _IP_RE.findall(value) if _is_public(ip))
    return found


# ── What a finding claims ─────────────────────────────────────────────────

_ACTS = {
    "malware_signature": "malicious_content", "hash_reputation": "malicious_content",
    "implant_config": "malicious_content", "malware": "malicious_content",
    "persistence": "persistence", "network_anomaly": "network", "network": "network",
    "execution": "execution", "execution_evidence": "execution",
    "process_anomaly": "execution", "process_name": "execution",
    "program_presence": "presence", "remote_access": "presence", "suspicious_file": "presence",
    "device_install": "device",
    "sigma_detection": "pattern", "temporal_correlation": "pattern",
    "frequency_outlier": "pattern", "correlated_risk": "pattern",
    "timestamp_anomaly": "pattern",
}


def act_of(finding: dict, own_class: str) -> str:
    if own_class == "log_cleared":
        return "log_cleared"
    if finding.get("mitre") == "T1219" and finding.get("category") == "malware_signature":
        return "presence"  # the rule recognises a legitimate product, not malware
    act = _ACTS.get((finding.get("category") or "").lower())
    if own_class == "antivirus" and act != "pattern":
        return "malicious_content"
    if act:
        return act
    # Other categories (credential_access, lateral_movement …) usually come from
    # a logged event; what is proven is that the event was logged.
    if own_class in _rules()["groups"]["event_any"]:
        return "logged_event"
    return "pattern"


def _tier_for(act: str, classes: set[str]) -> str:
    rules = _rules()
    groups = rules["groups"]

    def holds(clause: dict) -> bool:
        if "class" in clause:
            return clause["class"] in classes
        pool = classes if clause["group"] == "ANY" else classes & set(groups[clause["group"]])
        return len(pool) >= clause.get("min", 1)

    for tier in ("CONFIRMED", "LIKELY"):
        for alternative in rules["acts"][act].get(tier, []):
            if all(holds(c) for c in alternative):
                return tier
    return "SUSPECTED"


_ACT_LABEL = {
    "execution": "the program ran", "presence": "the file existed",
    "malicious_content": "the content is malicious",
    "persistence": "the persistence entry exists",
    "network": "the connection took place", "log_cleared": "the log was cleared",
    "logged_event": "the event took place", "device": "the device was connected",
    "pattern": "the pattern is real activity",
}


def assign_tiers(findings: list[dict], structured_data: dict) -> Counter:
    """Add `tier`, `evidence_tier` and `forensic_note` to every finding.
    Returns how many findings got each tier."""
    prepared = []
    wanted: set[tuple[str, str]] = set()
    for f in findings:
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        rows = structured_data.get(f.get("artifact", ""))
        idx = ev.get("row_index")
        row = (rows[idx] if isinstance(rows, list) and isinstance(idx, int)
               and 0 <= idx < len(rows) and isinstance(rows[idx], dict) else {})
        own = evidence_class(f.get("artifact", ""), {**row, **{
            k: v for k, v in ev.items() if k == "event_id" and v}})
        about = entities(ev) | (entities(row) if row else set())
        # Without a path to compare, a common name would match everything.
        about = {e for e in about if not (e[0] == "name" and e[1] in _COMMON_NAMES)}
        prepared.append((f, own, about))
        wanted |= about

    # Where else does each of these things appear?
    seen: dict[tuple[str, str], dict[str, dict]] = defaultdict(dict)
    if wanted:
        for artifact, rows in structured_data.items():
            if artifact.startswith("_") or not isinstance(rows, list) or not _base_class(artifact):
                continue
            for idx, row in enumerate(rows):
                if not isinstance(row, dict):
                    continue
                # Cheap test first: most log rows are of no use here.
                cls = evidence_class(artifact, row)
                if not cls or cls == "event":
                    continue
                here = entities(row)
                hits = here & wanted
                if not hits:
                    continue
                has_path = any(kind == "path" for kind, _ in here)
                for hit in hits:
                    place = {"class": cls, "artifact": artifact, "row_index": idx}
                    # A name match counts only if this row has no path of its own.
                    key = hit if hit[0] != "name" or not has_path else ("name+path", hit[1])
                    seen[key].setdefault(cls, place)

    counts: Counter = Counter()
    for f, own, about in prepared:
        act = act_of(f, own)
        # A bare "event" shows only that something was logged.
        classes = {own} if own and (own != "event" or act in ("logged_event", "pattern")) else set()
        if (f.get("category") or "") == "hash_reputation":
            classes = {"known_bad_hash"}
        has_path = any(kind == "path" for kind, _ in about)
        others: dict[str, dict] = {}
        for entity in about:
            for cls, place in seen.get(entity, {}).items():
                others.setdefault(cls, place)
            if entity[0] == "name" and not has_path:
                for cls, place in seen.get(("name+path", entity[1]), {}).items():
                    others.setdefault(cls, place)
        corroboration = [p for c, p in sorted(others.items()) if c not in classes]
        classes |= set(others)
        # Findings built from several artifacts name the rows they rest on.
        for place in (f.get("evidence") or {}).get("places") or []:
            rows = structured_data.get(place.get("artifact", ""))
            i = place.get("row_index")
            row = rows[i] if isinstance(rows, list) and isinstance(i, int) and i < len(rows) else {}
            cls = evidence_class(place.get("artifact", ""), row)
            if cls:
                classes.add(cls)
                corroboration.append({"class": cls, **place})
        tier = _tier_for(act, classes)
        doubt = (f.get("evidence") or {}).get("possible_false_match")
        if doubt and tier in ("CONFIRMED", "LIKELY"):
            tier = "SUSPECTED"
        f["tier"] = tier
        f["evidence_tier"] = {
            "tier": tier, "act": act, "claim": _ACT_LABEL[act],
            "classes": sorted(classes), "corroborated_by": corroboration[:6],
        }
        if doubt:
            f["evidence_tier"]["lowered_because"] = doubt
        note = note_for(own, act)
        if note:
            present = " ".join(classes).replace("_", " ").lower()
            note["check_next"] = [c for c in note["check_next"]
                                  if c.lower().lstrip("$") not in present]
            f["forensic_note"] = note
        counts[tier] += 1
    logger.info(f"Evidence tiers: {dict(counts)}")
    return counts


def lower_tier(finding: dict, new_tier: str, reason: str) -> None:
    """Move a finding down. Going up is not possible: only evidence does that."""
    if TIERS.index(new_tier) <= TIERS.index(finding.get("tier", "SUSPECTED")):
        return
    finding.setdefault("evidence_tier", {})["lowered_from"] = finding.get("tier")
    finding["evidence_tier"].update(tier=new_tier, lowered_because=reason)
    finding["tier"] = new_tier


def recount(findings: list[dict]) -> dict[str, int]:
    counts = Counter(f.get("tier", "SUSPECTED") for f in findings)
    return {t: counts.get(t, 0) for t in TIERS}
