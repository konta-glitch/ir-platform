"""
detection/loki.py — results of Loki-RS (github.com/Neo23x0/Loki-RS, GPL-3.0).

The collectors run it on the examined computer when asked to (--loki / -Loki).
It looks where a copied sample cannot: every file on the disk and the memory of
running programs. Its JSON lines are turned into one row per file or process.
"""
from __future__ import annotations

import re

from app.coverage import note_limit
from app.detection.yara_findings import _is_known_good_vendor_path, _override_severity

ARTIFACT = "loki_matches"
_LEVELS = {"ALERT": "high", "WARNING": "medium", "NOTICE": "low"}
_SCORES = {"critical": 95, "high": 80, "medium": 60, "low": 35}
_ORDER = ("low", "medium", "high", "critical")


def is_loki(rows) -> bool:
    return (isinstance(rows, list) and bool(rows)
            and any(isinstance(r, dict) and "Loki-RS" in str(r.get("message")) and r.get("event_type") for r in rows[:50]))


def normalize_loki(data: dict) -> None:
    """Replace the raw log of the scanner by its matches; what went wrong goes
    into the coverage."""
    for key in [k for k, v in data.items() if not k.startswith("_") and is_loki(v)]:
        raw = [r for r in data.pop(key) if isinstance(r, dict)]
        rows = []
        for r in raw:
            if r.get("event_type") not in ("file_match", "process_match"):
                continue
            reasons = [x for x in r.get("reasons") or [] if isinstance(x, dict)]
            rows.append({
                "timestamp": r.get("timestamp"), "level": r.get("level"), "score": r.get("score"),
                "path": r.get("file_path") or "", "pid": r.get("pid"), "process_name": r.get("process_name") or "",
                "sha256": r.get("sha256") or "", "sha1": r.get("sha1") or "", "md5": r.get("md5") or "", "size": r.get("file_size"),
                "modified": r.get("file_modified") or "", "created": r.get("file_created") or "",
                "reasons": [{k: x.get(k) for k in ("message", "score", "description", "author", "reference") if x.get(k)} for x in reasons],
                "matched_strings": [str(s)[:200] for x in reasons for s in x.get("matched_strings") or []][:10],
            })
        data.setdefault(ARTIFACT, []).extend(rows)
        errors = [str(r.get("message")) for r in raw if r.get("event_type") == "error" or r.get("level") == "ERROR"]
        if errors:
            note_limit(data, ARTIFACT, f"Loki-RS reported {len(errors)} errors, the first: {errors[0][:200]}")
        if not any(r.get("event_type") == "scan_end" for r in raw):
            note_limit(data, ARTIFACT, "the Loki-RS scan did not finish")


def _rule(reason: dict) -> str:
    message = str(reason.get("message") or "")
    m = re.search(r"\brule (\S+)", message)
    return m.group(1) if m else re.sub(r"\s*\b(?:HASH|PATTERN|REMOTE|IP|DOMAIN|TYPE|DESC)\b.*", "", message)[:80] or "match"


def detect_loki(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        reasons = sorted(row.get("reasons") or [], key=lambda x: -(x.get("score") or 0))
        if not reasons:
            continue
        in_memory = not row.get("path")
        # A YARA rule or a known hash is about the content; the rest is a name.
        content = [r for r in reasons if re.search(r"yara|hash", str(r.get("message")), re.I)]
        best = (content or reasons)[0]
        rule, severity, mitre = _rule(best), _LEVELS.get(str(row.get("level")), "medium"), ""
        if content and (family := _override_severity(rule)):
            severity, mitre = max(severity, family[0], key=_ORDER.index), family[1]
        doubt = ""
        if in_memory:
            # Editors, browsers, shells and security tools hold such texts too.
            severity = min(severity, "high", key=_ORDER.index)
            doubt = (" Memory also holds texts a program only read or displayed, so check what the process is before "
                     "calling it malicious.")
        elif not content:
            severity = min(severity, "medium", key=_ORDER.index)
            doubt = " Only the name fits, which proves nothing about the content."
        if _is_known_good_vendor_path(row.get("path") or row.get("process_name") or ""):
            severity, doubt = "low", " Security products contain such patterns themselves."
        where = f"memory of process '{row.get('process_name')}' (PID {row.get('pid')})" if in_memory else f"file '{row['path']}'"
        name = row.get("process_name") if in_memory else re.split(r"[\\/]", row["path"])[-1]
        evidence = {"row_index": idx, "rule": rule, "name": name, "scanner": "Loki-RS", "scanner_score": row.get("score"),
                    "matched_strings": row.get("matched_strings") or []}
        for field in ("path", "pid", "sha256", "modified"):
            if row.get(field):
                evidence[field] = row[field]
        for field in ("author", "reference"):
            if best.get(field):
                evidence[f"rule_{field}"] = best[field]
        others = [_rule(r) for r in reasons if r is not best]
        engine._add_finding(
            "malware_signature" if content else "known_file_name", severity,
            f"Loki-RS: {rule}" + (" (in memory)" if in_memory else ""),
            f"Loki-RS matched the {where}: {best.get('description') or best.get('message')}."
            + (f" Also: {', '.join(others[:4])}." if others else "") + doubt,
            key, evidence, score=_SCORES[severity], mitre=mitre)
