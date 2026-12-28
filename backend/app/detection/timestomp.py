"""
detection/timestomp.py — files whose creation time was set back.

NTFS keeps two sets of times. Programs can rewrite the first ($STANDARD_INFORMATION,
column 0x10); the second ($FILE_NAME, 0x30) is written by the system. A file that
claims to be created long BEFORE the system first recorded it may be backdated.

"The two differ" alone is useless: installers, archives and copies do that all
the time, and the MODIFIED times differ on almost every file. So a file is only
reported when it can run code, the creation time was moved back by more than an
hour, and there is a second sign:
  - the fake time has no fraction of a second (tools set whole seconds), or
  - it lies in a folder any user can write to.
Even both together is a lead, not proof — the evidence tier stays SUSPECTED until
something else supports it.

Input: rows with both time sets, as written by MFTECmd and Velociraptor's
Windows.NTFS.MFT. Idea after TRUDI's af_timestomp_drift; our own rules.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

MIN_DRIFT = timedelta(hours=1)

_RUNS_CODE = re.compile(r"\.(exe|dll|sys|scr|com|cpl|ocx|ps1|vbs|js|jse|wsf|hta|bat|cmd|"
                        r"aspx?|php|jspx?)$", re.I)
_USER_WRITABLE = re.compile(r"\\(temp|tmp|appdata|programdata|public|downloads|perflogs|"
                            r"inetpub|\$recycle\.bin)\\", re.I)
# Set times back as a matter of routine.
_NORMAL = re.compile(r"\\(winsxs|servicing|assembly|softwaredistribution|installer|"
                     r"package cache|driverstore|windowsapps)\\", re.I)
_TIME = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?\s*(Z|[+-]\d\d:?\d\d)?$")


def _parse(value) -> tuple[datetime, bool] | None:
    """(time, has a fraction of a second), or None."""
    m = _TIME.match(str(value or "").strip())
    if not m:
        return None
    day, clock, fraction, zone = m.groups()
    try:
        when = datetime.fromisoformat(f"{day}T{clock}")
        offset = (datetime.fromisoformat(f"{day}T{clock}{zone}").tzinfo
                  if zone and zone != "Z" else timezone.utc)
    except ValueError:
        return None
    return when.replace(tzinfo=offset), bool(fraction and fraction.strip("0"))


def _path(row: dict) -> str:
    full = row.get("OSPath") or row.get("FullPath") or row.get("path")
    if not full:
        full = f"{row.get('ParentPath') or ''}\\{row.get('FileName') or ''}"
    return str(full).replace("/", "\\")


def detect_timestomp(engine, key: str, rows: list[dict]) -> None:
    checked = 0
    for idx, row in enumerate(rows):
        shown, recorded = _parse(row.get("Created0x10")), _parse(row.get("Created0x30"))
        # MFTECmd leaves 0x30 empty when both are equal.
        if not shown or not recorded:
            continue
        checked += 1
        drift = recorded[0] - shown[0]
        if drift < MIN_DRIFT:
            continue
        path = _path(row)
        if not _RUNS_CODE.search(path) or _NORMAL.search(path):
            continue
        whole_seconds = not shown[1]
        writable = bool(_USER_WRITABLE.search(path))
        if not (whole_seconds or writable):
            continue
        both = whole_seconds and writable
        signs = [f"its creation time was moved back by {drift.days} days, {drift.seconds // 3600} h"]
        if whole_seconds:
            signs.append("the time has no fraction of a second")
        if writable:
            signs.append("it is in a folder any user can write to")
        engine._add_finding(
            "timestamp_anomaly", "medium" if both else "low",
            "Possible timestomping: file created earlier than NTFS recorded it",
            f"'{path}' says it was created {shown[0].isoformat()}, but NTFS first "
            f"recorded it {recorded[0].isoformat()}: {'; '.join(signs)}. Installers "
            f"and archives can cause this too, so look for other traces of the file.",
            key,
            {"row_index": idx, "path": path, "created_shown": shown[0].isoformat(),
             "created_recorded": recorded[0].isoformat()},
            score=60 if both else 30, mitre="T1070.006",
        )
    engine.stats[f"{key}_timestamps_compared"] = checked


def detect_mft(engine, key: str, rows: list[dict]) -> None:
    """MFT rows: the usual file checks, plus the timestamp check."""
    from app.detection.file_anomalies import detect_file_anomalies
    detect_file_anomalies(engine, key, rows)
    detect_timestomp(engine, key, rows)
