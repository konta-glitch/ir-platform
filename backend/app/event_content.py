"""
event_content.py — show what a logged event says, not only that it was logged.

An event row starts with a dozen system fields (provider, version, keywords …),
so a cut-off dump of the row never reached the part that matters: the script
that ran, the service that was installed. On a real case the report said
"suspicious PowerShell" twenty times without one command in it, and the reviewer
had to answer UNVERIFIABLE for the same reason.
"""
from __future__ import annotations

import re
from typing import Any

_SYSTEM = re.compile(
    r"^(?:Provider|EventID|Version|Level|Task$|Opcode|Keywords|TimeCreated|EventRecordID|"
    r"Correlation|Execution|Channel|Computer|Security|event_id|timestamp|provider|channel|"
    r"computer|data$|Binary$|_)")
# Most telling fields first; anything else follows in the order of the event.
_FIRST = ("ScriptBlockText", "Payload", "CommandLine", "NewProcessName", "ParentProcessName",
          "Image", "ParentImage", "ServiceName", "ImagePath", "ServiceType", "StartType",
          "AccountName", "TaskName", "Command", "Arguments", "TaskContentNew", "TaskContent",
          "TargetUserName", "IpAddress", "HostApplication", "Path")
_TOTAL = 1600       # characters per finding
_NOISE = {"", "-", "0x0", "None", "(NULL)"}
_TELEGRAM_SECRET = re.compile(r"\b(\d{8,12}:[A-Za-z0-9_-]{4})[A-Za-z0-9_-]{26,46}\b")


def flat_text(value: Any) -> str:
    """Old-style events carry their texts as one list, padded with (NULL)."""
    if isinstance(value, (list, tuple)):
        return " | ".join(str(v) for v in value if str(v) not in _NOISE)
    return str(value)


def event_text(row: dict, limit: int = 100_000) -> str:
    """All of the event's own text, for pattern matching. Not a dump of the row:
    that begins with 500 characters of system header, and detectors that looked
    at a cut-off dump never saw the script, the service path or the IP address."""
    content = _own_fields(row)
    return "\n".join(f"{k}: {v}" for k, v in content)[:limit]


def _own_fields(row: dict) -> list[tuple[str, str]]:
    if not isinstance(row, dict) or not (row.get("event_id") or row.get("EventID")):
        return []
    names = [n for n in _FIRST if n in row]
    names += [n for n in row if n not in _FIRST and not _SYSTEM.match(str(n))]
    return [(n, flat_text(row[n])) for n in names]


def event_content(row: dict, limit: int = _TOTAL) -> dict[str, str]:
    """The event's own fields, without the system header, within `limit`."""
    out: dict[str, str] = {}
    for name, value in _own_fields(row):
        # Whoever has the secret half of a bot token can read what was stolen.
        value = _TELEGRAM_SECRET.sub(r"\1…(hidden)", " ".join(value.split()))
        if value in _NOISE or value in out.values():
            continue
        if limit <= 0 or len(out) >= 12:
            break
        out[name] = value if len(value) <= limit else value[:limit] + "…"
        limit -= len(value)
    return out


def one_line(row: dict, limit: int = 260) -> str:
    content = event_content(row, limit)
    text = ", ".join(f"{k}={v}" for k, v in content.items())
    return f"{str(row.get('timestamp') or '')[:19]}  {text}".strip() if content else ""


def attach_event_content(findings: list[dict], structured_data: dict) -> int:
    """Add `event_content`, and for repeated findings the different examples, to
    the evidence of findings that come from an event log. Returns how many."""
    done = 0
    for f in findings:
        ev = f.get("evidence")
        rows = structured_data.get(f.get("artifact", ""))
        if not isinstance(ev, dict) or not isinstance(rows, list):
            continue
        idx = ev.get("row_index")
        if not isinstance(idx, int) or not 0 <= idx < len(rows):
            continue
        content = event_content(rows[idx])
        if not content:
            continue
        ev["event_content"] = content
        # These were dumps of the same row, cut off inside the system header.
        for old in ("data", "matched_data"):
            if str(ev.get(old, "")).startswith("{'Provider"):
                ev.pop(old)
        lines = [one_line(rows[idx])]
        for locator in f.get("occurrence_locators") or []:
            m = re.search(r"\(row (\d+)\)$", str(locator))
            if m and int(m.group(1)) < len(rows):
                lines.append(one_line(rows[int(m.group(1))]))
        # Same text at another time is not another example.
        different = list({line[21:]: line for line in reversed(lines) if line}.values())[::-1]
        if len(different) > 1:
            ev["examples"] = sorted(different[:10])
        done += 1
    return done
