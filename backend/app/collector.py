"""
Collector Manager — handles upload processing for:
  1. Our standalone collector scripts (ir_collect.ps1 / ir_collect.sh)
  2. Velociraptor offline collector ZIP files
  3. Generic JSON/CSV/tar.gz uploads

Velociraptor collector ZIP structure:
  Collection-HOSTNAME-TIMESTAMP/
  ├── results/
  │   ├── Windows.System.Pslist.json
  │   ├── Windows.Network.Netstat.json
  │   └── ...
  ├── uploads/
  │   └── auto/ or file/ or ntfs/
  │       └── C%3A/Windows/System32/config/SAM
  ├── collection_context.json
  └── log.json

These ZIPs are often password-protected (default: "infected").
"""

import csv
import json
import logging
import asyncio
import multiprocessing
import os
import re
import shutil
import sys
import tempfile
import zipfile
import tarfile
import io
from collections import deque
from concurrent.futures import Future, ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

from app.config import get_settings
from app.coverage import note_limit

logger = logging.getLogger(__name__)

HIVE_NAMES = ("SAM", "SYSTEM", "SOFTWARE", "SECURITY", "DEFAULT", "NTUSER.DAT", "USRCLASS.DAT")

# Longest registry value kept. 200 characters cut encoded PowerShell commands
# in Run keys before any rule could see them.
MAX_REGISTRY_VALUE = 4000

# Lists written by ir_collect.ps1 / ir_collect.sh. With a single item they
# arrive as a bare object; see _parse_standard_zip.
SINGLE_ROW_ARTIFACTS = {
    "processes", "network_connections", "listening_ports", "dns_cache", "arp_table",
    "services", "scheduled_tasks", "autoruns", "eventlog_security", "eventlog_system",
    "eventlog_powershell", "eventlog_sysmon", "eventlog_defender", "eventlog_rdp",
    "eventlog_taskscheduler", "eventlog_wmi", "eventlog_firewall", "prefetch",
    "userassist", "bam_dam", "wmi_subscriptions", "bits_jobs", "recycle_bin",
    "powershell_history", "local_users", "local_groups", "logon_sessions",
    "browser_history", "recent_files", "installed_software", "hotfixes",
    "recently_modified_files", "defender_mplogs", "collected_files_manifest",
    "logged_in_users", "protection_state", "defender_detections", "collection_log",
    "shared_folders", "firewall_rules", "smb_sessions", "loaded_modules", "open_files",
    "personal_files", "archive_contents", "copied_artifacts", "audit_trail",
}

VELO_PASSWORDS = [b"infected", b"password", b"velociraptor", b""]

def _unique_key(data: dict, key: str, decoded_path: str) -> str:
    """A free key for an artifact. Two files with the same name (NTUSER.DAT of
    each user, Security.evtx from two folders) used to overwrite each other, so
    all but the last were silently lost."""
    if key not in data:
        return key
    folders = [p for p in PurePosixPath(decoded_path).parts[:-1] if p not in ("/", "..")]
    for depth in range(1, len(folders) + 1):
        candidate = f"{key}_{'_'.join(folders[-depth:])}"
        if candidate not in data:
            return candidate
    n = 2
    while f"{key}_{n}" in data:
        n += 1
    return f"{key}_{n}"


# Reading event logs is pure Python, so only separate processes can share the
# work. Starting them takes a second or two: not worth it for a few small logs.
PARALLEL_EVTX_BYTES = 40_000_000
WORKERS = max(1, min(4, (os.cpu_count() or 2) - 1))


def _shared_loads():
    """json.loads for many similar rows. Field names and short texts that repeat
    are kept once: a list of 850,000 files takes 40% less memory."""
    known: dict[str, str] = {}
    recent: dict[str, str] = {}     # long texts: the same path several times in a row

    def row(pairs):
        out = {}
        for k, v in pairs:
            if type(v) is str:
                if len(v) < 40:
                    v = known.get(v) or (known.setdefault(v, v) if len(known) < 200_000 else v)
                else:
                    if len(recent) > 1000:
                        recent.clear()
                    v = recent.setdefault(v, v)
            out[sys.intern(k)] = v
        return out
    return json.JSONDecoder(object_pairs_hook=row).decode


_PLAIN = {str, int, float, bool, bytes, type(None)}


def _plain(value):
    """The parser's own number types (uint8 …) cannot be sent between processes."""
    kind = type(value)
    if kind in _PLAIN:
        return value
    if kind is dict:
        # Field names too; one copy of each for all events.
        return {sys.intern(k if type(k) is str else str(k)): v if type(v) in _PLAIN else _plain(v)
                for k, v in value.items()}
    if kind is list:
        return [_plain(v) for v in value]
    for base in (int, float, str, bytes):
        if isinstance(value, base):
            return base(value)
    return value


def _parse_evtx_job(data: bytes | None) -> tuple[list[dict], list[str]]:
    if data is None:
        raise ValueError("no content")
    issues: list[str] = []
    return _plain(_parse_evtx_bytes(data, issues=issues)), issues


def _in_order(pool, work, items, ahead: int):
    """(item, future) in the order of items. Only a few are read ahead, so the
    whole collection is never in memory at once. `items` yields (item, data)."""
    waiting: deque = deque()
    for item, data in items:
        try:
            future = pool.submit(work, data)
        except Exception as e:                  # the pool died: the caller falls back
            future = Future()
            future.set_exception(e)
        waiting.append((item, future))
        if len(waiting) >= ahead:
            yield waiting.popleft()
    yield from waiting


def _evtx_artifacts(data: dict, decoded_path: str, records: list[dict]) -> dict[str, list]:
    """{artifact key: events} for one .evtx file, named after the log inside it.

    Detectors and Sigma rules choose their artifact by log name. An exported
    log is often called "DC01-monday.evtx", and under that name most rules
    never saw it. A file with events of several logs is split."""
    stem = PurePosixPath(decoded_path).stem
    by_log: dict[str, list] = {}
    for r in records:
        if r.get("event_id") is not None:
            by_log.setdefault(str(r.get("channel") or "").replace("/", "%4") or stem, []).append(r)
    out: dict[str, list] = {}
    for log, rows in by_log.items():
        if log.lower() == stem.lower():
            log = stem
        else:
            for r in rows:
                r["source_file"] = decoded_path
        out[_unique_key({**data, **out}, f"evtx_{log}", decoded_path)] = rows
    return out


def _parse_evtx_bytes(data: bytes, max_records: int = 0,
                      issues: list[str] | None = None) -> list[dict]:
    """Parse EVTX binary data using dissect.eventlog.

    IR REQUIREMENT: every event is parsed — no sampling, no caps. Forensic
    analysis cannot skip rows. max_records=0 means unlimited (default).
    A non-zero max_records is only used as a last-resort safety valve.

    dissect.eventlog.evtx.Evtx is directly iterable, yielding record objects.
    Anything that could not be read is described in `issues`.
    """
    records = []
    unreadable = 0
    issues = issues if issues is not None else []
    try:
        from dissect.eventlog import evtx
        fh = io.BytesIO(data)
        parser = evtx.Evtx(fh)

        for record in parser:
            try:
                rec = _evtx_record_to_dict(record)
                if rec and rec.get("event_id") is not None:
                    records.append(rec)
            except Exception:
                unreadable += 1
                continue
            # Safety valve only if explicitly set (0 = unlimited)
            if max_records and len(records) >= max_records:
                issues.append(f"stopped at {max_records} events")
                logger.warning(f"EVTX hit safety cap of {max_records} events")
                break

    except ImportError:
        records.append({"error": "dissect.eventlog not installed"})
        issues.append("dissect.eventlog not installed")
    except Exception as e:
        logger.warning(f"EVTX parse error: {e}")
        issues.append(f"parsing stopped after {len(records)} events: {type(e).__name__}: {e}")
    if unreadable:
        issues.append(f"{unreadable} events could not be read")
    return records


def _evtx_record_to_dict(record) -> dict:
    """Convert a dissect.eventlog record into a normalized dict.

    dissect.eventlog KeyValueCollection objects expose ALL event fields via
    .items() as a flat dict — Image, CommandLine, ParentImage, GrantedAccess,
    PipeName, TargetFilename, etc. We capture ALL of them so that
    sigma_engine.py and detection/sysmon.py can match on them directly.

    Previously this function only saved 5 fields (event_id, timestamp,
    provider, channel, computer) and discarded everything else into a 'data'
    string — causing Sigma rules and the sysmon detector to see empty fields
    and miss ~145 of 278 EVTX attack samples (all Sysmon-based files).
    """
    out = {}

    # dissect KeyValueCollection supports .items() — gives every field flat,
    # without needing to enumerate known keys in advance.
    try:
        raw = dict(record.items())
    except Exception:
        # Fallback for older dissect versions or other record shapes
        if hasattr(record, "_asdict"):
            try:
                raw = record._asdict()
            except Exception:
                raw = {}
        else:
            raw = {}

    # Copy ALL raw fields into out so Sigma rules and sysmon.py can access
    # Image, CommandLine, ParentImage, TargetFilename, GrantedAccess, etc.
    #
    # dissect keeps attribute values (Execution_ProcessID, Security_UserID …) in
    # objects shared by all records of a chunk that use the same template. Kept
    # as they are, they would all end up showing the values of the last record.
    for k, v in raw.items():
        if type(v).__name__ == "BxmlSub":
            v = v.get()
        if v is not None:
            out[k] = v

    # Normalize EventID — raw value is an int from dissect; also expose as
    # string under 'EventID' since some Sigma rules compare it as a string.
    eid = raw.get("EventID") or raw.get("event_id") or raw.get("Event_EventID")
    try:
        eid = int(eid) if eid is not None else None
    except (ValueError, TypeError):
        if isinstance(eid, dict):
            try:
                eid = int(eid.get("#text") or eid.get("text") or 0)
            except (ValueError, TypeError):
                eid = None
        else:
            eid = None

    out["event_id"] = eid
    # Sigma rules that use EventID as string condition need this alias
    out["EventID"] = str(eid) if eid is not None else ""
    # Normalized fields for cross-source compatibility
    out["timestamp"] = str(raw.get("TimeCreated_SystemTime") or raw.get("TimeCreated") or raw.get("timestamp") or "")
    out["provider"] = str(raw.get("Provider_Name") or raw.get("Provider") or raw.get("ProviderName") or "")
    out["channel"] = str(raw.get("Channel") or raw.get("channel") or raw.get("LogName") or "")
    out["computer"] = str(raw.get("Computer") or raw.get("computer") or raw.get("Hostname") or "")
    # Full record as fallback text search target
    out["data"] = str(raw)[:800]

    return out


def _parse_registry_bytes(data: bytes, hive_name: str,
                           max_values: int = 100_000,
                           issues: list[str] | None = None) -> list[dict]:
    """Parse registry hive binary data using dissect.regf.

    max_values is a safety valve only. It used to be 500, which cut the list of
    services on an ordinary host (700+), alphabetically."""
    entries = []
    issues = issues if issues is not None else []
    try:
        from dissect.regf import regf
        fh = io.BytesIO(data)
        hive = regf.RegistryHive(fh)

        # Keys of interest per hive type
        interesting_keys = {
            "SAM": [
                "SAM\\Domains\\Account\\Users",
            ],
            "SYSTEM": [
                "ControlSet001\\Services",
                "ControlSet001\\Control\\Session Manager\\AppCompatCache",
                "ControlSet001\\Control\\ComputerName\\ComputerName",
            ],
            "SOFTWARE": [
                "Microsoft\\Windows\\CurrentVersion\\Run",
                "Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                "Microsoft\\Windows NT\\CurrentVersion",
            ],
            "SECURITY": [],
        }

        keys_to_check = interesting_keys.get(hive_name.upper(), [])

        for key_path in keys_to_check:
            try:
                key = hive.open(key_path)
                # Get values
                for value in key.values():
                    try:
                        entries.append({
                            "hive": hive_name,
                            "key": key_path,
                            "name": str(value.name),
                            "value": str(value.value)[:MAX_REGISTRY_VALUE],
                            "type": str(value.type),
                        })
                    except Exception:
                        continue
                # Get subkeys (for services, users)
                for subkey in key.subkeys():
                    try:
                        entry = {
                            "hive": hive_name,
                            "key": f"{key_path}\\{subkey.name}",
                            "name": str(subkey.name),
                        }
                        for v in subkey.values():
                            try:
                                entry[str(v.name)] = str(v.value)[:MAX_REGISTRY_VALUE]
                            except Exception:
                                continue
                        entries.append(entry)
                    except Exception:
                        continue

                    if len(entries) >= max_values:
                        issues.append(f"stopped at {max_values} values under {key_path}")
                        break
            except Exception:
                continue

        if not keys_to_check:
            # Dump root keys if no specific path
            try:
                for subkey in hive.open("").subkeys():
                    entries.append({
                        "hive": hive_name,
                        "key": str(subkey.name),
                        "name": str(subkey.name),
                        "subkeys": len(list(subkey.subkeys())),
                    })
            except Exception:
                pass

    except ImportError:
        entries.append({"error": "dissect.regf not installed"})
        issues.append("dissect.regf not installed")
    except Exception as e:
        logger.warning(f"Registry parse error ({hive_name}): {e}")
        entries.append({"error": str(e)})
        issues.append(f"parser error: {type(e).__name__}: {e}")
    return entries
def _parse_csv_to_rows(file_path: Path) -> dict:
    """Parse CSV/TSV into structured rows for the detection engine."""
    import csv as csv_mod
    rows = []
    try:
        text = file_path.read_text(errors="replace")
        dialect = csv_mod.Sniffer().sniff(text[:4096], delimiters=",\t;|")
        reader = csv_mod.DictReader(text.splitlines(), dialect=dialect)
        for i, row in enumerate(reader):
            if i > 200_000:
                break
            rows.append(dict(row))
    except Exception:
        # Fallback: treat as text lines
        rows = [{"raw": line, "timestamp": ""} 
                for line in file_path.read_text(errors="replace").splitlines()
                if line.strip()]
    # Use "siem_export" as key so detection routing picks textlogs detector
    out = {"siem_export": rows}
    if len(rows) > 200_000:
        note_limit(out, "siem_export", "stopped at 200,000 CSV rows", kept=len(rows))
    return out


def _parse_textlog_to_rows(file_path: Path) -> dict:
    """Parse text log file into rows with raw line + best-effort timestamp."""
    import re
    TS_RE = re.compile(
        r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})'  # ISO
        r'|(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'      # syslog
    )
    rows = []
    stopped = False
    for line in file_path.read_text(errors="replace").splitlines():
        if not line.strip():
            continue
        if len(rows) >= 500_000:
            stopped = True
            break
        ts_match = TS_RE.search(line)
        rows.append({
            "raw": line,
            "timestamp": ts_match.group(0) if ts_match else "",
        })

    # Detect log type from filename for routing key
    name = file_path.name.lower()
    if "auth" in name or "secure" in name:
        key = "authlog"
    elif "apache" in name or "nginx" in name or "access" in name:
        key = "apache"
    elif "suricata" in name or "eve" in name:
        key = "suricata"
    elif "zeek" in name or "bro" in name:
        key = "zeek_conn"
    elif "syslog" in name:
        key = "syslog"
    else:
        key = "textlog"

    out = {key: rows}
    if stopped:
        note_limit(out, key, "stopped at 500,000 lines", kept=len(rows))
    return out


def _parse_jsonl_to_rows(file_path: Path) -> dict:
    """Parse JSONL (one JSON object per line) — common for Suricata EVE."""
    import json
    rows = []
    for line in file_path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            rows.append(obj if isinstance(obj, dict) else {"raw": line})
        except json.JSONDecodeError:
            rows.append({"raw": line})
        if len(rows) > 200_000:
            break
    return {"suricata": rows}

def _parse_mplog_lines(lines: list[str], source_file: str = "") -> list[dict]:
    """
    Parse Windows Defender MPLog (Microsoft Protection Log) plain-text lines
    into structured events.

    MPLog is collected as raw text by the PowerShell collector (see
    defender_mplogs in ir_collect.ps1) since it's not a binary format like
    EVTX/registry — parsing happens here so the logic lives in one place.

    Covers the 4 documented event types (per Microsoft/CrowdStrike DFIR
    research), each carrying evidence EVTX alone doesn't have:
      - DETECTION_ADD: a threat was found, with the file path or PID involved
      - EMS detection: memory-scan detections — process injection evidence
      - SDN events: file existence + SHA1/SHA256, independent of EVTX
      - Estimated Impact: per-process file-access evidence, including files
        accessed that the process itself may have since deleted

    Returns a list of dicts, one per matched event, with a `event_type`
    field so the detection engine can route by category.
    """
    events = []

    # DETECTION_ADD — e.g.:
    #   2021-07-22T15:38:04.557Z DETECTION_ADD Ransom:Win32/Conti.ZA file:C:\ProgramData\badfile.exe
    #   2021-07-22T15:38:04.557Z DETECTION_ADD Ransom:Win32/Conti.ZA process:pid:100128,ProcessStart:...
    detection_re = re.compile(
        r"(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+DETECTION_ADD\s+(?P<threat>\S+)\s+"
        r"(?:file:(?P<file>[^\s,]+)|process:pid:(?P<pid>\d+))"
    )

    # EMS detection — e.g.:
    #   Engine:EMS detection: HackTool:Win64/CobaltStrike.A!!CobaltStrike.A64, sigseq=..., pid=6108
    ems_re = re.compile(
        r"EMS detection:\s*(?P<threat>[^,]+),\s*sigseq=\S+,\s*pid=(?P<pid>\d+)"
    )

    # SDN event — file path followed by sha1/sha2 on nearby lines is too
    # unreliable to regex generically across MPLog format versions; capture
    # the common single-line variant: path + both hashes on one line.
    sdn_re = re.compile(
        r"(?P<file>[A-Za-z]:\\[^\s,]+)\s+.*?[Ss]ha1[:\s]+(?P<sha1>[0-9a-fA-F]{40}).*?"
        r"[Ss]ha2[56]*[:\s]+(?P<sha256>[0-9a-fA-F]{64})"
    )

    # Estimated Impact — e.g.:
    #   2020-06-14T20:11:42.880Z ProcessImageName: explorer.exe, TotalTime: 30,
    #   Count: 11, MaxTime: 15, MaxTimeFile: \Device\...\PuTTY (64-bit).lnk->, EstimatedImpact: 9%
    impact_re = re.compile(
        r"(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+ProcessImageName:\s*(?P<proc>[^,]+),\s*"
        r"TotalTime:\s*(?P<total_time>\d+),\s*Count:\s*(?P<count>\d+).*?"
        r"MaxTimeFile:\s*(?P<max_time_file>[^,]+?)(?:->)?,\s*EstimatedImpact:\s*(?P<impact>[\d.]+)%"
    )

    for line in lines:
        if not line or not line.strip():
            continue

        m = detection_re.search(line)
        if m:
            events.append({
                "event_type": "detection",
                "timestamp": m.group("ts"),
                "threat_name": m.group("threat"),
                "file": m.group("file") or "",
                "pid": m.group("pid") or "",
                "source_file": source_file,
                "raw": line[:300],
            })
            continue

        m = ems_re.search(line)
        if m:
            events.append({
                "event_type": "ems_detection",
                "threat_name": m.group("threat").strip(),
                "pid": m.group("pid"),
                "source_file": source_file,
                "raw": line[:300],
            })
            continue

        m = sdn_re.search(line)
        if m:
            events.append({
                "event_type": "sdn",
                "file": m.group("file"),
                "sha1": m.group("sha1"),
                "sha256": m.group("sha256"),
                "source_file": source_file,
                "raw": line[:300],
            })
            continue

        m = impact_re.search(line)
        if m:
            events.append({
                "event_type": "estimated_impact",
                "timestamp": m.group("ts"),
                "process": m.group("proc").strip(),
                "files_accessed": m.group("count"),
                "max_time_file": m.group("max_time_file").strip(),
                "estimated_impact_pct": m.group("impact"),
                "source_file": source_file,
                "raw": line[:300],
            })
            continue

    return events


class CollectorManager:
    def __init__(self):
        self.settings = get_settings()

    async def process_upload(self, file_path: str, incident_title: str = "") -> dict:
        """Process an uploaded collector result. Auto-detects format.

        The heavy parsing (ZIP extraction, EVTX/registry binary parsing) is
        CPU-bound and synchronous, so we run it in a worker thread. This keeps
        the async event loop free to serve the SSE progress stream — otherwise
        a long parse would block heartbeats and the client would lose the
        connection ("Connection to stream lost").
        """
        file_path = Path(file_path)
        if not file_path.exists():
            return {"error": "File not found", "data": {"error": "File not found"}}

        result = await asyncio.to_thread(
            self._process_upload_sync, file_path, incident_title
        )
        return result

    def _process_upload_sync(self, file_path: Path, incident_title: str = "") -> dict:
        """Synchronous parsing core, run inside a thread by process_upload."""
        extracted_data = {}
        source_type = "unknown"

        if file_path.suffix.lower() == ".zip":
            extracted_data, source_type = self._extract_zip_smart(file_path)
        elif file_path.suffix.lower() in (".gz", ".tgz", ".tar"):
            extracted_data, source_type = self._extract_targz(file_path)
        elif file_path.suffix.lower() == ".evtx":
            # Used to be read as text, in which no rule can find anything.
            issues: list[str] = []
            extracted_data = _evtx_artifacts({}, file_path.name, _parse_evtx_bytes(
                file_path.read_bytes(), issues=issues))
            if not extracted_data:
                extracted_data["error"] = ("This event log could not be read: " + "; ".join(issues) if issues
                                           else "This event log is empty.")
            for issue in issues:
                note_limit(extracted_data, file_path.name, issue)
            source_type = "evtx"
        elif file_path.suffix.lower() in (".json", ".jsonl"):
            extracted_data = self._read_json(file_path)
            source_type = "json"
        elif file_path.suffix.lower() in (".csv", ".tsv"):
            extracted_data = _parse_csv_to_rows(file_path)
            source_type = "csv"
        elif file_path.suffix.lower() in (".log", ".txt", ".syslog", ".out"):
            extracted_data = _parse_textlog_to_rows(file_path)
            source_type = "textlog"
        elif file_path.suffix.lower() in (".jsonl",):
            extracted_data = _parse_jsonl_to_rows(file_path)
            source_type = "textlog"
        else:
            extracted_data = _parse_textlog_to_rows(file_path)
            source_type = "textlog"

        self._postprocess_defender_mplogs(extracted_data)
        from app.detection.loki import normalize_loki
        normalize_loki(extracted_data)

        total_items = sum(
            len(v) if isinstance(v, list) else 1
            for k, v in extracted_data.items()
            if not k.startswith("_") and k != "error"
        )

        return {
            "filename": file_path.name,
            "size_bytes": file_path.stat().st_size,
            "source_type": source_type,
            "data_types": [k for k in extracted_data if not k.startswith("_")],
            "total_items": total_items,
            "data": extracted_data,
        }

    def _postprocess_defender_mplogs(self, extracted_data: dict) -> None:
        """
        Transform the raw defender_mplogs collector output (one entry per
        MPLog file, each with a `lines` array of raw text) into parsed,
        structured events under the same key, ready for the detection
        engine. Runs after any extraction path (zip/json/targz), since the
        collector output shape is the same regardless of container format.

        Mutates extracted_data in place. No-op if the key isn't present.
        """
        raw = extracted_data.get("defender_mplogs")
        if not raw or not isinstance(raw, list):
            return

        all_events = []
        for file_entry in raw:
            if not isinstance(file_entry, dict):
                continue
            if file_entry.get("error"):
                logger.warning(f"MPLog file unreadable: {file_entry.get('error')}")
                continue
            lines = file_entry.get("lines", [])
            filename = file_entry.get("filename", "unknown")
            if not lines:
                continue
            events = _parse_mplog_lines(lines, source_file=filename)
            all_events.extend(events)

        if all_events:
            logger.info(
                f"MPLog: parsed {len(all_events)} events "
                f"({sum(1 for e in all_events if e['event_type'] == 'detection')} detections, "
                f"{sum(1 for e in all_events if e['event_type'] == 'ems_detection')} EMS detections, "
                f"{sum(1 for e in all_events if e['event_type'] == 'sdn')} SDN, "
                f"{sum(1 for e in all_events if e['event_type'] == 'estimated_impact')} impact) "
                f"from {len(raw)} MPLog file(s)"
            )
        extracted_data["defender_mplogs"] = all_events

    def _extract_zip_smart(self, zip_path: Path) -> tuple[dict, str]:
        """
        Smart ZIP extraction — detects Velociraptor vs standalone collector.
        Tries passwords for encrypted ZIPs.
        """
        zf = None
        password_used = None

        # Try to open, with password attempts for encrypted ZIPs
        try:
            zf = zipfile.ZipFile(zip_path, 'r')
            # Check if encrypted by trying to read first file
            names = zf.namelist()
            if names:
                try:
                    zf.read(names[0])
                    password_used = None
                except RuntimeError:
                    # Encrypted — try passwords
                    zf.close()
                    zf = None
                    for pwd in VELO_PASSWORDS:
                        try:
                            zf = zipfile.ZipFile(zip_path, 'r')
                            zf.setpassword(pwd)
                            zf.read(names[0])
                            password_used = pwd.decode() if pwd else None
                            logger.info(f"ZIP decrypted with password: {password_used or '(empty)'}")
                            break
                        except (RuntimeError, zipfile.BadZipFile):
                            if zf:
                                zf.close()
                            zf = None
                            continue

        except zipfile.BadZipFile:
            return {"error": "Invalid ZIP file"}, "error"
        except Exception as e:
            return {"error": str(e)}, "error"

        if zf is None:
            return {
                "error": "Encrypted ZIP — could not decrypt. "
                         "Try passwords: infected, password, velociraptor"
            }, "error"

        try:
            names = zf.namelist()

            # Detect source type
            is_velociraptor = self._is_velociraptor_zip(names)

            if is_velociraptor:
                logger.info("Detected Velociraptor collector ZIP")
                data = self._parse_velociraptor_zip(zf, names, password_used)
                return data, "velociraptor"
            else:
                logger.info("Detected standard collector ZIP")
                data = self._parse_standard_zip(zf, names)
                return data, "collector"

        finally:
            zf.close()

    def _is_velociraptor_zip(self, names: list[str]) -> bool:
        """Detect if this ZIP is from a Velociraptor offline collector."""
        for name in names:
            decoded = unquote(name).lower()
            if "collection_context" in decoded:
                return True
            if "/results/" in decoded or "results/" in decoded:
                if any(art in decoded for art in [
                    "windows.", "linux.", "generic.", "server.",
                    "artifact.", "custom.", "triage",
                ]):
                    return True
            if "uploads/" in decoded:
                return True
        return False

    def _parse_velociraptor_zip(self, zf: zipfile.ZipFile,
                                 names: list[str],
                                 password: str | None) -> dict:
        """
        Parse a Velociraptor offline collector ZIP.
        Extracts results JSON files and collection metadata.
        """
        data = {}
        metadata = {
            "source": "velociraptor_collector",
            "password": password,
        }

        # Parse collection_context.json for metadata
        for name in names:
            decoded = unquote(name)
            if decoded.endswith("collection_context.json"):
                try:
                    content = zf.read(name).decode('utf-8', errors='replace')
                    ctx = json.loads(content)
                    metadata["hostname"] = ctx.get("client_id", "")
                    metadata["create_time"] = ctx.get("create_time", "")
                    metadata["artifacts_collected"] = ctx.get("artifacts_with_results", [])
                    metadata["total_collected_rows"] = ctx.get("total_collected_rows", 0)
                    metadata["total_uploaded_bytes"] = ctx.get("total_uploaded_bytes", 0)
                    metadata["state"] = ctx.get("state", "")
                except Exception as e:
                    logger.warning(f"Could not parse collection_context: {e}")
                break

        # Parse results files (URL-decode paths first)
        result_files = []
        upload_files = []
        for name in names:
            decoded = unquote(name).replace("\\", "/")
            lower = decoded.lower()
            if "results/" in lower and (decoded.endswith(".json") or decoded.endswith(".jsonl")):
                if not decoded.endswith(".index"):
                    result_files.append(name)
            if "uploads/" in lower and not decoded.endswith("/"):
                upload_files.append(name)

        # Also collect EVTX / registry-hive files found ANYWHERE in the ZIP,
        # not only under an "uploads/" folder. Plain folder ZIPs (e.g. the
        # EVTX-ATTACK-SAMPLES dataset, which groups logs as
        # "Defense Evasion/foo.evtx") have no Velociraptor "uploads/" prefix,
        # so without this their .evtx files were silently never parsed.
        for name in names:
            if name.endswith("/"):
                continue
            decoded = unquote(name).replace("\\", "/")
            lower = decoded.lower()
            basename = PurePosixPath(decoded).name.upper()
            is_binary_artifact = (
                lower.endswith(".evtx")
                or basename in ("SAM", "SYSTEM", "SOFTWARE", "SECURITY",
                                "DEFAULT", "NTUSER.DAT", "USRCLASS.DAT")
            )
            if is_binary_artifact and name not in upload_files:
                upload_files.append(name)

        logger.info(f"Found {len(result_files)} result files, {len(upload_files)} uploaded files")

        for name in result_files:
            try:
                # Extract artifact name from decoded path
                decoded = unquote(name).replace("\\", "/")
                path_parts = PurePosixPath(decoded)
                artifact_name = path_parts.stem
                artifact_name = artifact_name.replace(".", "_").replace("%2F", "_")

                # Parse JSONL (one JSON object per line — Velociraptor default)
                rows = []
                unreadable = 0
                loads = _shared_loads()
                # Line by line: the text of a list of 850,000 files, held next
                # to its rows, was the highest use of memory of the whole analysis.
                with zf.open(name) as raw, io.TextIOWrapper(
                        raw, encoding="utf-8", errors="replace", newline="\n") as content:
                    for line in content:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            row = loads(line.lstrip("\ufeff"))
                        except json.JSONDecodeError:
                            unreadable += 1
                            continue
                        if isinstance(row, dict):
                            # Track the source file path inside the ZIP
                            row.setdefault("_source_file", decoded)
                            rows.append(row)
                        elif isinstance(row, list):
                            for r in row:
                                if isinstance(r, dict):
                                    r.setdefault("_source_file", decoded)
                            rows.extend(row)

                if rows or unreadable:
                    artifact_name = _unique_key(data, artifact_name, decoded)
                if unreadable:
                    note_limit(data, artifact_name, f"{unreadable} lines were not valid JSON")
                if rows:
                    data[artifact_name] = rows
                    logger.info(f"  Parsed result: {artifact_name}: {len(rows)} rows")

            except Exception as e:
                logger.warning(f"Could not parse result file {name}: {e}")
                note_limit(data, unquote(name), f"could not be read: {e}")

        # Parse log.json for any errors
        for name in names:
            if name.endswith("log.json") and "/results/" not in name:
                try:
                    content = zf.read(name).decode('utf-8', errors='replace')
                    logs = []
                    for line in content.strip().split('\n'):
                        if line.strip():
                            try:
                                logs.append(json.loads(line))
                            except json.JSONDecodeError:
                                continue
                    # Only include errors/warnings
                    errors = [
                        l for l in logs
                        if l.get("level", "").lower() in ("error", "warning")
                    ]
                    if errors:
                        metadata["collection_errors"] = errors[:20]
                except Exception:
                    pass
                break

        self._parse_device_logs(zf, names, data)
        self._read_disk_artifacts(zf, names, data)
        # Content-scan any file bytes the collection carries.
        self._scan_zip_with_yara(zf, names, data)

        metadata.update(self._parse_binary_artifacts(zf, upload_files, data))

        data["_metadata"] = metadata

        if not data or (len(data) == 1 and "_metadata" in data):
            data["warning"] = (
                "No parsed results found in the ZIP. "
                "The collector may have only uploaded raw files (evtx, registry hives). "
                "These require the Disk Image analyzer to parse."
            )

        return data

    def _parse_standard_zip(self, zf: zipfile.ZipFile,
                             names: list[str]) -> dict:
        """Parse a standard collector ZIP (our ir_collect scripts).

        Handles JSON/JSONL/CSV results AND binary forensic artifacts
        (.evtx event logs, registry hives) found ANYWHERE in the archive —
        e.g. plain folder ZIPs like the EVTX-ATTACK-SAMPLES dataset that group
        logs as "Defense Evasion/foo.evtx" with no Velociraptor structure.
        """
        data = {}
        for name in names:
            key = PurePosixPath(name).stem
            if name.endswith(('.json', '.jsonl', '.csv')):
                try:
                    # utf-8-sig: Windows PowerShell writes a byte-order mark,
                    # which made every file of our own collector unreadable.
                    content = zf.read(name).decode('utf-8-sig', errors='replace')
                    if not content.strip():
                        continue
                    key = _unique_key(data, key, name)
                    if name.endswith('.csv'):
                        # CSV used to be stored as one text, which no detection
                        # rule ever looked at.
                        rows = [dict(r) for r in csv.DictReader(io.StringIO(content))]
                        if rows:
                            data[key] = rows
                    elif name.endswith('.jsonl'):
                        rows, unreadable = [], 0
                        for line in content.strip().split('\n'):
                            if line.strip():
                                try:
                                    rows.append(json.loads(line))
                                except json.JSONDecodeError:
                                    unreadable += 1
                        if unreadable:
                            note_limit(data, key, f"{unreadable} lines were not valid JSON")
                        if rows:
                            data[key] = rows
                    else:
                        parsed = json.loads(content)
                        # PowerShell writes a list with one item as a bare
                        # object. Without this, a host with ONE suspicious
                        # autorun had none as far as detection was concerned.
                        if (isinstance(parsed, dict) and "error" not in parsed
                                and key in SINGLE_ROW_ARTIFACTS):
                            parsed = [parsed]
                        data[key] = parsed
                except Exception as e:
                    logger.warning(f"Could not parse {name}: {e}")
                    note_limit(data, name, f"could not be read: {e}")

        # Parse EVTX / registry hives found anywhere in the ZIP.
        self._parse_binary_artifacts(zf, names, data)
        self._parse_device_logs(zf, names, data)
        self._read_disk_artifacts(zf, names, data)
        # Content-scan any file bytes the collection carries.
        self._scan_zip_with_yara(zf, names, data)
        self._read_collection_log(data)
        return data

    @staticmethod
    def _read_collection_log(data: dict) -> None:
        """What our collectors could not get becomes part of the coverage, and
        copied files get back the name they had on the examined computer."""
        log = data.pop("collection_log", None)
        for entry in log if isinstance(log, list) else []:
            if isinstance(entry, dict) and entry.get("reason"):
                note_limit(data, str(entry.get("artifact") or "?"), f"collector: {entry['reason']}")
        manifest = data.get("collected_files_manifest")
        names = {str(m.get("stored_as")): m["original_path"] for m in manifest or []
                 if isinstance(m, dict) and m.get("original_path")} if isinstance(manifest, list) else {}
        for artifact in ("yara_matches", "cobaltstrike_config"):
            for hit in data.get(artifact) or []:
                stored = str(hit.get("_source_file") or hit.get("filename") or "").rsplit("/", 1)[-1]
                if stored in names:
                    hit["filename"] = names[stored]

    @staticmethod
    def _read_disk_artifacts(zf: zipfile.ZipFile, names: list[str], data: dict) -> None:
        """Prefetch, Amcache, shortcuts, browser history ... from the original files."""
        from app.disk_artifacts import read_collection
        try:
            read_collection(zf, names, data)
        except Exception as e:
            logger.warning(f"Disk artifacts: {e}", exc_info=True)
            note_limit(data, "disk artifacts", f"could not be read: {type(e).__name__}: {e}")

    def _parse_device_logs(self, zf: zipfile.ZipFile, names: list[str], data: dict) -> None:
        """Turn setupapi.dev.log into an inventory of installed devices."""
        from app.detection.devices import ARTIFACT, is_device_log, parse_device_logs
        texts = []
        for name in names:
            decoded = unquote(name).replace("\\", "/")
            if not is_device_log(decoded):
                continue
            try:
                texts.append((decoded, zf.read(name).decode("utf-8", errors="replace")))
            except Exception as e:
                note_limit(data, decoded, f"could not be read: {e}")
        if texts:
            rows = parse_device_logs(texts)
            if rows:
                data[ARTIFACT] = rows
            logger.info(f"Device log: {len(rows)} devices from {len(texts)} file(s)")

    def _scan_zip_with_yara(self, zf: zipfile.ZipFile,
                            names: list[str], data: dict) -> None:
        """
        Scan file content inside the ZIP against YARA rules, merging hits into
        `data["yara_matches"]`.
 
        Shared by the standard and Velociraptor parsers so BOTH collection
        formats get content-based detection. Previously this ran only in the
        Velociraptor path, which meant a standalone ir_collect.ps1 collection
        was never content-scanned no matter what it contained.
 
        Every serious DFIR tool matches file CONTENT against malware patterns,
        not just metadata. We read straight from the ZIP bytes — no disk
        extraction — and each hit becomes a row in the 'yara_matches' artifact,
        which the detection engine's yara route turns into findings.
        100% offline.
 
        Filtering is delegated entirely to is_scannable(), which knows
        which paths and sizes are worth reading. That keeps the decision in one
        place instead of duplicating path logic per parser.
        """
        try:
            from app.detection.implant_config import ARTIFACT, extract_beacon_configs
            from app.yara_scanner import YaraScanner, is_scannable
            scanner = YaraScanner()

            yara_matches = []
            beacon_configs = []
            files_scanned = 0

            def contents():
                for name in names:
                    if name.endswith("/"):
                        continue
                    decoded = unquote(name).replace("\\", "/")
                    try:
                        info = zf.getinfo(name)
                    except KeyError:
                        continue
                    # Registry hives and databases under disk/ have their own readers.
                    if not is_scannable(decoded, info.file_size) or (
                            "disk/" in decoded and decoded.lower().endswith(".dat")):
                        continue
                    if not scanner.available:
                        note_limit(data, "yara", "YARA rules not available, file content not scanned")
                    try:
                        yield decoded, (decoded, zf.read(name))
                    except Exception as e:
                        note_limit(data, decoded, f"content could not be read: {e}")

            def scan(job):
                decoded, file_bytes = job
                return (extract_beacon_configs(file_bytes, decoded),
                        scanner.scan_bytes(file_bytes, filename=decoded))

            # YARA releases the interpreter while it scans, so threads are enough.
            with ThreadPoolExecutor(WORKERS) as pool:
                for decoded, result in _in_order(pool, scan, contents(), WORKERS * 2):
                    files_scanned += 1
                    configs, hits = result.result()
                    beacon_configs.extend(configs)
                    for hit in hits:
                        hit["_source_file"] = decoded
                        yara_matches.append(hit)

            if beacon_configs:
                data[ARTIFACT] = beacon_configs
                logger.warning(f"Cobalt Strike: {len(beacon_configs)} beacon configuration(s) decoded")
            if yara_matches:
                data["yara_matches"] = yara_matches
                logger.info(
                    f"YARA: {len(yara_matches)} match(es) across {files_scanned} "
                    f"scanned file(s)"
                )
            elif files_scanned:
                logger.info(f"YARA: no matches across {files_scanned} scanned file(s)")
            else:
                # Not an error: a metadata-only collection has nothing to scan.
                # Run the collector with -CollectFiles to capture file bytes.
                logger.info(
                    "YARA: no scannable file content in this collection "
                    "(metadata-only — re-run the collector with -CollectFiles)"
                )
        except Exception as e:
            logger.warning(f"YARA scanning failed: {e}")
            note_limit(data, "yara", f"content scan failed: {e}")

    @staticmethod
    def _read_evtx_in_parallel(zf: zipfile.ZipFile, names: list[str]):
        """(events, issues) of every non-empty log, in order; (None, None) where
        the caller has to read the log itself. Yields nothing for small jobs."""
        sizes = {n: zf.getinfo(n).file_size for n in names if n in zf.NameToInfo}
        names = [n for n in names if sizes.get(n)]
        if WORKERS < 2 or len(names) < 2 or sum(sizes.values()) < PARALLEL_EVTX_BYTES:
            return

        def contents():
            for n in names:
                try:
                    yield n, zf.read(n)
                except Exception:               # the caller tries again and reports why
                    yield n, None
        # "spawn": a fork of a server with running threads can hang.
        with ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("spawn")) as pool:
            for name, result in _in_order(pool, _parse_evtx_job, contents(), WORKERS + 1):
                try:
                    yield result.result()
                except Exception as e:
                    logger.warning(f"Parallel reading of {name} failed, reading it again: {e}")
                    yield None, None

    def _parse_binary_artifacts(self, zf: zipfile.ZipFile,
                                 names: list[str], data: dict) -> dict:
        """
        Parse every event log and registry hive among `names` into `data`
        (`evtx_<log>`, `registry_<hive>`), for all ZIP formats. Nothing is
        skipped for its size or number: a 69 KB log can hold the one event that
        matters. Returns what was read, for the collection's metadata.
        """
        candidates = []
        for name in names:
            decoded = unquote(name).replace("\\", "/")
            path = PurePosixPath(decoded)
            is_log = decoded.lower().endswith(".evtx")
            if name.endswith("/") or not (is_log or path.name.upper() in HIVE_NAMES):
                continue
            try:
                candidates.append((name, decoded, path, is_log, zf.getinfo(name).file_size))
            except KeyError:
                continue
        if not candidates:
            return {}

        # The important ones first: they give their names to the artifacts.
        def priority(c):
            _, decoded, path, is_log, _ = c
            if path.name.upper() in ("SAM", "SYSTEM", "SOFTWARE", "SECURITY"):
                return 0
            return 1 if is_log and any(k in decoded.lower() for k in (
                "security.evtx", "system.evtx", "powershell", "sysmon", "terminalservices",
                "taskscheduler", "windows defender", "wmi-activity", "/application.evtx")) else 2
        candidates.sort(key=priority)
        logger.info(f"Found {len(candidates)} binary artifacts (EVTX/registry) to parse")

        logs: dict[str, list] = {}
        hives: dict[str, list] = {}
        parsed = self._read_evtx_in_parallel(zf, [c[0] for c in candidates if c[3]])
        for name, decoded, path, is_log, size in candidates:
            if size == 0:
                continue
            try:
                if is_log:
                    records, issues = next(parsed, (None, None))
                    if records is None:         # not in parallel, or that did not work
                        records, issues = _parse_evtx_job(zf.read(name))
                    found = _evtx_artifacts({**data, **logs}, decoded, records)
                    logs.update(found)
                    key = next(iter(found), decoded)
                elif size < 500_000_000:
                    hive, issues = path.stem.upper(), []
                    entries = _parse_registry_bytes(zf.read(name), hive, issues=issues)
                    key = decoded
                    if entries:
                        key = _unique_key({**data, **hives}, f"registry_{hive}", decoded)
                        hives[key] = entries
                    found = {key: entries}
                else:
                    note_limit(data, decoded, "registry file over 500 MB, not read")
                    continue
                for issue in issues:
                    note_limit(data, key, issue)
                for k, rows in found.items():
                    logger.info(f"  {decoded} ({size} bytes) → {k}: {len(rows)} rows")
            except Exception as e:
                logger.warning(f"  Could not parse {name}: {e}")
                note_limit(data, decoded, f"could not be read: {e}")
        data.update(logs)
        data.update(hives)
        read = {"evtx_files": len(logs), "evtx_total_events": sum(map(len, logs.values())),
                "registry_hives": len(hives), "registry_total_entries": sum(map(len, hives.values()))}
        logger.info(f"Binary parsing: {read}")
        return {"uploaded_files": [{"path": c[1], "size": c[4]} for c in candidates],
                "binary_files_parsed": read}

    def _extract_targz(self, tar_path: Path) -> tuple[dict, str]:
        """Repack as a ZIP and read that, so that a tar archive gets everything
        a ZIP gets: event logs, registry, YARA, notes about unreadable files."""
        with tempfile.TemporaryDirectory(dir=tar_path.parent if os.access(tar_path.parent, os.W_OK) else None) as tmp:
            repacked = Path(tmp) / "collection.zip"
            try:
                with tarfile.open(tar_path, "r:*") as tf, \
                        zipfile.ZipFile(repacked, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
                    for member in tf:
                        if member.isfile():
                            with zf.open(member.name, "w", force_zip64=True) as out:
                                shutil.copyfileobj(tf.extractfile(member), out, 1 << 20)
            except (tarfile.TarError, OSError, EOFError) as e:
                return {"error": f"This archive could not be read: {e}"}, "tar.gz"
            return self._extract_zip_smart(repacked)

    def _read_json(self, path: Path) -> dict:
        """Read a JSON or JSONL file."""
        content = path.read_text(errors='replace')
        if path.suffix == '.jsonl':
            rows = [
                json.loads(l)
                for l in content.strip().split('\n')
                if l.strip()
            ]
            return {"results": rows}
        return {"results": json.loads(content)}

    async def process_upload_dir(self, dir_path: str) -> dict:
        """Process an extracted collection directory (e.g., Velociraptor output)."""
        dir_path = Path(dir_path)
        if not dir_path.is_dir():
            return {"error": "Not a directory", "data": {"error": "Not a directory"}}

        data = {}
        total_size = 0

        for json_file in sorted(dir_path.rglob("*.json")) + sorted(dir_path.rglob("*.jsonl")):
            if json_file.stat().st_size > 500_000_000:
                note_limit(data, json_file.name, "skipped: larger than 500 MB")
                continue
            total_size += json_file.stat().st_size

            try:
                content = json_file.read_text(encoding='utf-8-sig', errors='replace')
                key = _unique_key(data, json_file.stem.replace(".", "_"),
                                  json_file.relative_to(dir_path).as_posix())

                if json_file.suffix == '.jsonl' or '\n{' in content[:1000]:
                    rows = []
                    for line in content.strip().split('\n'):
                        if line.strip():
                            try:
                                rows.append(json.loads(line))
                            except json.JSONDecodeError:
                                continue
                    if rows:
                        data[key] = rows
                else:
                    parsed = json.loads(content)
                    data[key] = parsed
            except Exception as e:
                logger.warning(f"Could not parse {json_file}: {e}")
                note_limit(data, json_file.name, f"could not be read: {e}")

        # A folder is read for JSON results only.
        skipped = [p for p in dir_path.rglob("*") if p.is_file() and (
            p.suffix.lower() == ".evtx" or p.name.upper() in HIVE_NAMES)]
        if skipped:
            note_limit(data, "event logs and registry hives",
                       f"{len(skipped)} raw files in the folder were not parsed — "
                       f"analyse the ZIP instead of the extracted folder")

        source_type = "folder"
        for candidate in dir_path.rglob("collection_context.json"):
            source_type = "velociraptor"
            try:
                ctx = json.loads(candidate.read_text(errors='replace'))
                data["_metadata"] = {
                    "source": "velociraptor_collector",
                    "hostname": ctx.get("client_id", ""),
                    "artifacts_collected": ctx.get("artifacts_with_results", []),
                }
            except Exception:
                pass
            break

        self._postprocess_defender_mplogs(data)

        return {
            "filename": dir_path.name,
            "size_bytes": total_size,
            "source_type": source_type,
            "data_types": [k for k in data if not k.startswith("_")],
            "total_items": sum(
                len(v) if isinstance(v, list) else 1
                for k, v in data.items() if not k.startswith("_")
            ),
            "data": data,
        }
