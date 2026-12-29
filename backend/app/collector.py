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
import re
import zipfile
import tarfile
import tempfile
import io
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
}

VELO_PASSWORDS = [b"infected", b"password", b"velociraptor", b""]

# IR-relevant Event IDs to extract
IR_EVENT_IDS = {
    4624, 4625, 4634, 4648, 4672, 4688, 4697, 4698, 4720, 4728, 4732, 4756,
    7045, 7040, 1102,  # Security
    4103, 4104,  # PowerShell
    1, 3, 5, 7, 8, 11, 12, 13, 15, 22, 23, 25,  # Sysmon
    106, 140, 141, 200, 201,  # Task Scheduler
}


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
        elif file_path.name.endswith(".tar.gz") or file_path.suffix == ".gz":
            extracted_data = self._extract_targz(file_path)
            source_type = "tar.gz"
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
                content = zf.read(name).decode('utf-8', errors='replace')
                if not content.strip():
                    continue

                # Extract artifact name from decoded path
                decoded = unquote(name).replace("\\", "/")
                path_parts = PurePosixPath(decoded)
                artifact_name = path_parts.stem
                artifact_name = artifact_name.replace(".", "_").replace("%2F", "_")

                # Parse JSONL (one JSON object per line — Velociraptor default)
                rows = []
                unreadable = 0
                for line in content.strip().split('\n'):
                    line = line.strip()
                    if line:
                        try:
                            row = json.loads(line.lstrip("\ufeff"))
                            if isinstance(row, dict):
                                # Track the source file path inside the ZIP
                                row.setdefault("_source_file", decoded)
                                rows.append(row)
                            elif isinstance(row, list):
                                for r in row:
                                    if isinstance(r, dict):
                                        r.setdefault("_source_file", decoded)
                                rows.extend(row)
                        except json.JSONDecodeError:
                            unreadable += 1
                            continue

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
        # Content-scan any file bytes the collection carries.
        self._scan_zip_with_yara(zf, names, data)

        # upload_files was already correctly identified above (decoded paths).
        # Of those, only EVTX and registry hives are parseable — filter first
        # so we don't iterate hundreds of thousands of irrelevant collected files.
        binary_candidates = []
        for uf in upload_files:
            decoded = unquote(uf).replace("\\", "/")
            lower = decoded.lower()
            basename = PurePosixPath(decoded).name.upper()
            if lower.endswith(".evtx") or basename in (
                "SAM", "SYSTEM", "SOFTWARE", "SECURITY",
                "DEFAULT", "NTUSER.DAT", "USRCLASS.DAT"):
                binary_candidates.append((uf, decoded, lower, basename))

        # Prioritize IR-critical artifacts so they're never cut off by the cap.
        def _priority(c):
            _, decoded, lower, basename = c
            if basename in ("SAM", "SYSTEM", "SOFTWARE", "SECURITY"):
                return 0  # registry hives first
            if any(k in lower for k in ["security.evtx", "system.evtx",
                    "powershell", "sysmon", "terminalservices", "taskscheduler",
                    "windows defender", "wmi-activity", "/application.evtx"]):
                return 1  # key IR event logs
            return 2  # everything else
        binary_candidates.sort(key=_priority)

        logger.info(f"Found {len(upload_files)} uploaded files, "
                    f"{len(binary_candidates)} parseable (EVTX/registry)")

        if binary_candidates:
            metadata["uploaded_files"] = []
            evtx_data = {}
            registry_data = {}

            # Parse EVERY EVTX/registry candidate — no cap. IR cannot skip
            # forensic artifacts. (Sorted so IR-critical ones parse first.)
            for uf, decoded, lower, basename in binary_candidates:
                try:
                    info = zf.getinfo(uf)
                except KeyError:
                    continue
                metadata["uploaded_files"].append({
                    "path": decoded, "size": info.file_size,
                })

                # Parse EVERY EVTX file. IR completeness: a small log can still
                # hold critical events (we've seen 3-8 real events in 69KB logs).
                # The parser returns empty for true template files — cheap — but
                # we never skip a file that might contain evidence.
                if lower.endswith(".evtx") and info.file_size > 0:
                    try:
                        issues: list[str] = []
                        found = _evtx_artifacts({**data, **evtx_data}, decoded,
                                                _parse_evtx_bytes(zf.read(uf), issues=issues))
                        for issue in issues:
                            note_limit(data, next(iter(found), decoded), issue)
                        for key, rows in found.items():
                            logger.info(f"  EVTX {decoded} ({info.file_size} bytes) → {key}: {len(rows)} events")
                        evtx_data.update(found)
                    except Exception as e:
                        logger.warning(f"  EVTX parse failed for {uf}: {e}")
                        note_limit(data, decoded, f"could not be read: {e}")

                # Parse registry hives (SAM, SYSTEM, SOFTWARE, SECURITY)
                elif info.file_size > 0 and info.file_size < 500_000_000:
                    # Match registry hive files by name at end of path
                    basename = PurePosixPath(decoded).name.upper()
                    if basename in ("SAM", "SYSTEM", "SOFTWARE", "SECURITY",
                                     "DEFAULT", "NTUSER.DAT", "USRCLASS.DAT"):
                        hive_name = basename.replace(".", "_")
                        try:
                            raw = zf.read(uf)
                            hive_name = PurePosixPath(decoded).stem.upper()
                            logger.info(f"  Parsing registry: {hive_name} ({info.file_size} bytes)")
                            issues = []
                            entries = _parse_registry_bytes(raw, hive_name, issues=issues)
                            if entries:
                                key = _unique_key({**data, **registry_data},
                                                  f"registry_{hive_name}", decoded)
                                for issue in issues:
                                    note_limit(data, key, issue)
                                registry_data[key] = entries
                                logger.info(f"    → {len(entries)} entries")
                        except Exception as e:
                            logger.warning(f"  Registry parse failed for {uf}: {e}")
                            note_limit(data, decoded, f"could not be read: {e}")

            # Merge parsed binary data into results
            data.update(evtx_data)
            data.update(registry_data)

            if evtx_data or registry_data:
                metadata["binary_files_parsed"] = {
                    "evtx_files": len(evtx_data),
                    "evtx_total_events": sum(len(v) for v in evtx_data.values()),
                    "registry_hives": len(registry_data),
                    "registry_total_entries": sum(len(v) for v in registry_data.values()),
                }
                logger.info(
                    f"Binary parsing: {len(evtx_data)} EVTX files "
                    f"({sum(len(v) for v in evtx_data.values())} events), "
                    f"{len(registry_data)} registry hives "
                    f"({sum(len(v) for v in registry_data.values())} entries)"
                )
            else:
                logger.warning(
                    "No binary files were parsed. Check that uploads contain "
                    ".evtx or registry hive files (SAM/SYSTEM/SOFTWARE/SECURITY)"
                )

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
        # Content-scan any file bytes the collection carries.
        self._scan_zip_with_yara(zf, names, data)
        return data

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
 
        Filtering is delegated entirely to scanner.should_scan(), which knows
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
 
            for name in names:
                if name.endswith("/"):
                    continue
                decoded = unquote(name).replace("\\", "/")
                try:
                    info = zf.getinfo(name)
                except KeyError:
                    continue
                if not is_scannable(decoded, info.file_size):
                    continue
                try:
                    file_bytes = zf.read(name)
                except Exception as e:
                    note_limit(data, decoded, f"content could not be read: {e}")
                    continue
 
                if not scanner.available:
                    note_limit(data, "yara", "YARA rules not available, file content not scanned")
                files_scanned += 1
                beacon_configs.extend(extract_beacon_configs(file_bytes, decoded))
                for hit in scanner.scan_bytes(file_bytes, filename=decoded):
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

    def _parse_binary_artifacts(self, zf: zipfile.ZipFile,
                                 names: list[str], data: dict) -> None:
        """
        Find and parse EVTX event logs and registry hives anywhere in the ZIP,
        merging flat `evtx_<name>` / `registry_<name>` keys into `data`.

        Shared by the standard and Velociraptor parsers so both fully parse
        binary forensic artifacts regardless of folder layout.
        """
        # Collect EVTX + registry-hive candidates by extension/name, anywhere.
        candidates = []
        for name in names:
            if name.endswith("/"):
                continue
            decoded = unquote(name).replace("\\", "/")
            lower = decoded.lower()
            basename = PurePosixPath(decoded).name.upper()
            if lower.endswith(".evtx") or basename in (
                "SAM", "SYSTEM", "SOFTWARE", "SECURITY",
                "DEFAULT", "NTUSER.DAT", "USRCLASS.DAT"):
                candidates.append((name, decoded, lower, basename))

        if not candidates:
            return

        logger.info(f"Found {len(candidates)} binary artifacts (EVTX/registry) to parse")

        evtx_count = 0
        evtx_events = 0
        reg_count = 0
        for name, decoded, lower, basename in candidates:
            try:
                info = zf.getinfo(name)
            except KeyError:
                continue
            if info.file_size == 0:
                continue

            if lower.endswith(".evtx"):
                try:
                    issues: list[str] = []
                    found = _evtx_artifacts(data, decoded, _parse_evtx_bytes(zf.read(name), issues=issues))
                    for issue in issues:
                        note_limit(data, next(iter(found), decoded), issue)
                    evtx_count += bool(found)
                    for key, rows in found.items():
                        evtx_events += len(rows)
                        logger.info(f"  EVTX {decoded} ({info.file_size}B) → {key}: {len(rows)} events")
                    data.update(found)
                except Exception as e:
                    logger.warning(f"  EVTX parse failed for {name}: {e}")
                    note_limit(data, decoded, f"could not be read: {e}")

            elif info.file_size < 500_000_000 and basename in (
                "SAM", "SYSTEM", "SOFTWARE", "SECURITY",
                "DEFAULT", "NTUSER.DAT", "USRCLASS.DAT"):
                hive_name = basename.replace(".", "_")
                try:
                    raw = zf.read(name)
                    issues = []
                    entries = _parse_registry_bytes(raw, hive_name, issues=issues)
                    if entries:
                        key = _unique_key(data, f"registry_{hive_name}", decoded)
                        for issue in issues:
                            note_limit(data, key, issue)
                        data[key] = entries
                        reg_count += 1
                        logger.info(f"  Registry {hive_name} → {len(entries)} entries")
                except Exception as e:
                    logger.warning(f"  Registry parse failed for {name}: {e}")
                    note_limit(data, decoded, f"could not be read: {e}")

        if evtx_count or reg_count:
            logger.info(f"Binary parsing: {evtx_count} EVTX files ({evtx_events} events), "
                        f"{reg_count} registry hives")

    def _extract_targz(self, tar_path: Path) -> dict:
        """Parse tar.gz archives (Linux collector output)."""
        data = {}
        try:
            with tarfile.open(tar_path, 'r:gz') as tf:
                for member in tf.getmembers():
                    if member.isfile() and member.name.endswith(('.json', '.jsonl')):
                        try:
                            f = tf.extractfile(member)
                            if f:
                                content = f.read().decode('utf-8', errors='replace')
                                key = PurePosixPath(member.name).stem
                                if member.name.endswith('.jsonl'):
                                    rows = [
                                        json.loads(l)
                                        for l in content.strip().split('\n')
                                        if l.strip()
                                    ]
                                    if rows:
                                        data[key] = rows
                                else:
                                    data[key] = json.loads(content)
                        except Exception as e:
                            logger.warning(f"Could not parse {member.name}: {e}")
        except Exception as e:
            data["error"] = str(e)
        return data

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

    @staticmethod
    def summarize_for_llm(data: dict, max_chars: int = 15000) -> str:
        """
        Create a compact summary of parsed collection data for LLM analysis.
        Instead of truncating raw JSON, extracts the most important items
        and creates a structured summary that fits in the context window.
        """
        sections = []
        metadata = data.pop("_metadata", {})

        if metadata:
            sections.append(f"=== COLLECTION METADATA ===\n"
                          f"Source: {metadata.get('source', 'unknown')}\n"
                          f"Hostname: {metadata.get('hostname', 'unknown')}\n"
                          f"Artifacts: {metadata.get('artifacts_collected', [])}\n")

        for key, value in data.items():
            if key.startswith("error") or key.startswith("warning"):
                continue

            section = f"\n=== {key.upper()} ===\n"

            if isinstance(value, list):
                section += f"Total items: {len(value)}\n"
                # Take first N items (most recent/important)
                sample = value[:20]
                for item in sample:
                    if isinstance(item, dict):
                        # Create one-line summary per item
                        line_parts = []
                        for k, v in item.items():
                            v_str = str(v)[:100]
                            if v_str and v_str != "" and v_str != "None":
                                line_parts.append(f"{k}={v_str}")
                        if line_parts:
                            section += "  " + " | ".join(line_parts[:6]) + "\n"
                    else:
                        section += f"  {str(item)[:200]}\n"

                if len(value) > 20:
                    section += f"  ... and {len(value) - 20} more items\n"

            elif isinstance(value, dict):
                section += json.dumps(value, indent=2, default=str)[:2000] + "\n"
            elif isinstance(value, str):
                section += value[:2000] + "\n"

            sections.append(section)

            # Check total size
            total = sum(len(s) for s in sections)
            if total > max_chars:
                sections.append(f"\n=== TRUNCATED (total data exceeds {max_chars} chars) ===\n")
                break

        return "\n".join(sections)
