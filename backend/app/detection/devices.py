"""
detection/devices.py — every device ever installed, and keystroke injectors.

setupapi.dev.log records each device Windows installed. The whole log becomes an
inventory (vendor/device_inventory.py), so a device cannot be missed because a
keyword did not match. A BadUSB (Rubber Ducky, Bash Bunny …) stands out as one
physical device that is a keyboard and storage at once, or by its name.
"""
from __future__ import annotations

import re

from app.vendor import device_inventory

ARTIFACT = "device_install_inventory"

# Current log and its rotated copies: setupapi.dev.log, setupapi.dev.20240101_120000.log
_LOG_RE = re.compile(r"(?:^|[\\/])setupapi\.dev(?:\.\d{8}_\d{6})?\.log$", re.I)


def is_device_log(path: str) -> bool:
    return bool(_LOG_RE.search(path))


def parse_device_logs(texts: list[tuple[str, str]]) -> list[dict]:
    """Rows from one or more (path, content) logs, one per physical device."""
    lines: list[str] = []
    for _, text in texts:
        lines.extend(text.splitlines())
    inventory = device_inventory._inventory_from_lines(lines)
    reasons = {d["identity"]: d.get("flag_reasons", []) for d in inventory.get("flagged", [])}
    source = ", ".join(path for path, _ in texts)
    return [{**d, "flag_reasons": reasons.get(d["identity"], []), "_source_file": source}
            for d in inventory.get("devices", [])]


def detect_devices(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        reasons = row.get("flag_reasons") or []
        if not reasons:
            continue
        vid_pid = f"{row.get('vid')}:{row.get('pid')}" if row.get("vid") else ""
        label = (f"{row.get('vendor', '')} {row.get('product', '')}".strip()
                 or vid_pid or row.get("identity", "?"))
        engine._add_finding(
            "device_install", "high",
            "Possible keystroke-injection device (BadUSB)",
            f"USB device '{label}' matches the profile of a keystroke injector: "
            f"{'; '.join(str(r) for r in reasons)}. First seen {row.get('first_seen')}, "
            f"last seen {row.get('last_seen')} (local time). Compare with accounts, "
            f"tasks and PowerShell activity right after it was plugged in. Some "
            f"legitimate keyboards with built-in storage look the same.",
            key,
            {"row_index": idx, "name": label, "vid_pid": vid_pid,
             "interfaces": ", ".join(row.get("interfaces") or []),
             "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen")},
            score=78, mitre="T1200",
        )
    engine.stats["devices_installed"] = len(rows)
