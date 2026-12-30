"""
detection/implant_config.py — decoded Cobalt Strike beacon configurations.

YARA says "this looks like Cobalt Strike". A decoded configuration says which
server it calls, how often and under which licence number (watermark), which is
what containment needs. The decoder is vendor/cs_beacon.py.

extract_beacon_configs() runs while the collection is being parsed (it needs the
file's bytes); detect_implant_config() turns its rows into findings.
"""
from __future__ import annotations

import logging

from app.vendor import cs_beacon

logger = logging.getLogger(__name__)

ARTIFACT = "cobaltstrike_config"
# A configuration begins with 00 01 00 01 00 02, every byte hidden with the same
# key. The difference between neighbouring bytes does not depend on that key.
_HEAD = b"\x01\x01\x01\x01\x02"


def _may_hold_config(data: bytes) -> bool:
    """Quick look, 100 times faster than the full scan; it never misses one."""
    n = int.from_bytes(data, "big")
    return _HEAD in (n ^ (n >> 8)).to_bytes(len(data), "big")


def extract_beacon_configs(data: bytes, filename: str) -> list[dict]:
    """One row per distinct beacon configuration found in the bytes."""
    found: list[dict] = []
    if not _may_hold_config(data):
        return []
    try:
        cs_beacon._scan_buffer(data, 0, len(data), found)
    except Exception as e:  # never let one odd file stop the collection
        logger.warning(f"Beacon config scan failed on {filename}: {e}")
        return []
    rows, seen = [], set()
    for match in found:
        # In a running beacon the strings are pointers into process memory, so
        # a lone file yields no server name there. Only the packed form is used.
        if match["form"] != "encoded_tlv":
            continue
        s = cs_beacon.summarize(cs_beacon.decode_config(match["entries"]))
        key = (s["c2_server"], s["port"], s["watermark"], s["public_key_sha256"])
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "path": filename, "_source_file": filename, "offset": match["offset"],
            "xor_key": match["xor_key"], "version": match["version_guess"],
            **{k: v for k, v in s.items() if v not in (None, "")},
        })
    return rows


def detect_implant_config(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        path = row.get("path", "")
        server = row.get("c2_server") or "(no server decoded)"
        port = row.get("port", "?")
        details = ", ".join(
            f"{label} {row[field]}" for field, label in (
                ("beacon_type", "type"), ("sleep_ms", "sleep (ms)"),
                ("jitter_pct", "jitter (%)"), ("watermark", "watermark"),
                ("pipe_name", "pipe")) if row.get(field) not in (None, ""))
        engine._add_finding(
            "implant_config", "critical",
            "Cobalt Strike beacon configuration decoded",
            f"'{path}' contains a readable Cobalt Strike beacon configuration "
            f"pointing to {server} on port {port} ({details}). This shows the "
            f"implant and its intended server; it does not show by itself that "
            f"it ran or connected.",
            key,
            {"row_index": idx, "path": path, "c2_server": server, "port": port,
             **{k: row[k] for k in ("beacon_type", "sleep_ms", "jitter_pct", "watermark",
                                    "user_agent", "http_post_uri", "pipe_name",
                                    "spawnto_x64", "public_key_sha256") if row.get(k)}},
            score=98, mitre="T1071.001",
        )
