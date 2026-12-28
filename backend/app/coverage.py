"""
coverage.py — honest accounting of what was, and was not, examined.

The report used to state "100% scanned — no sampling, no caps" as a hard-coded
sentence. That is a claim an IR report must be able to defend, so it now comes
from the data: every parser that stops early, skips a file or fails to read
something calls `note_limit()`, and `build_coverage()` turns those notes into
the Data Coverage section.

Notes travel inside the parsed collection under a private key (LIMITS_KEY).
Keys starting with "_" are ignored by the detection, Sigma and correlation
engines, so the notes never look like evidence.
"""
from __future__ import annotations

LIMITS_KEY = "_parse_limits"

# Keys that describe the collection or the image; they hold no evidence rows.
_DESCRIPTIVE_KEYS = {"image_info", "system_info", "warning", "error"}


def note_limit(data: dict, artifact: str, reason: str,
               kept: int | None = None, total: int | None = None) -> None:
    """Record that `artifact` was not fully examined, and why."""
    entry = {"artifact": artifact, "reason": reason}
    if kept is not None:
        entry["kept"] = kept
    if total is not None:
        entry["total"] = total
    limits = data.setdefault(LIMITS_KEY, [])
    if entry not in limits:
        limits.append(entry)


def limits_of(data: dict) -> list[dict]:
    limits = data.get(LIMITS_KEY)
    return list(limits) if isinstance(limits, list) else []


def build_coverage(data: dict) -> dict:
    """Summarise what the engines saw. `complete` is True only if nothing at
    all was capped, skipped or unreadable."""
    limits = limits_of(data)
    by_artifact: dict[str, list[dict]] = {}
    for item in limits:
        by_artifact.setdefault(item.get("artifact", ""), []).append(item)

    per_artifact, not_scanned, total_rows = [], [], 0
    names = set()
    for key, value in data.items():
        if key.startswith("_") or key in _DESCRIPTIVE_KEYS:
            continue
        names.add(key)
        if isinstance(value, list):
            notes = by_artifact.get(key, [])
            total_rows += len(value)
            row = {"artifact": key, "rows_scanned": len(value),
                   "fully_scanned": not notes}
            if notes:
                row["reason"] = "; ".join(n["reason"] for n in notes)
            per_artifact.append(row)
        elif isinstance(value, dict) and value.get("error"):
            not_scanned.append({"artifact": key, "reason": f"parser error: {value['error']}"})
        elif value not in (None, "", {}, []):
            not_scanned.append({
                "artifact": key,
                "reason": "not a list of rows, so no detection rule was applied",
            })

    # Notes about files or folders that never became an artifact at all.
    for item in limits:
        if item.get("artifact") not in names:
            not_scanned.append({"artifact": item.get("artifact", "?"),
                                "reason": item["reason"]})

    per_artifact.sort(key=lambda a: -a["rows_scanned"])
    return {
        "complete": not limits and not not_scanned,
        "artifacts_scanned": len(per_artifact),
        "artifacts_partial": sum(1 for a in per_artifact if not a["fully_scanned"]),
        "total_rows_scanned": total_rows,
        "per_artifact": per_artifact,
        "not_scanned": not_scanned,
    }


def limits_text(coverage: dict, max_items: int = 12) -> str:
    """Short plain-text list of the gaps, for LLM prompts and verdict caveats."""
    items = [f"{a['artifact']}: {a.get('reason', 'partial')}"
             for a in coverage.get("per_artifact", []) if not a.get("fully_scanned", True)]
    items += [f"{a['artifact']}: {a['reason']}" for a in coverage.get("not_scanned", [])]
    if not items:
        return ""
    shown = "\n".join(f"- {i}" for i in items[:max_items])
    if len(items) > max_items:
        shown += f"\n- ... and {len(items) - max_items} more"
    return shown
