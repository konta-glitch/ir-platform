"""
accuracy.py — measure detection against a case whose answers are known.

Matching is by fields (technique, category, words in the title, values in the
evidence), never by text similarity: TRUDI tried word overlap and it scored
F1 = 0 on a run whose manually checked precision was 100%.

Ground-truth file (JSON):
{
  "case": "name",
  "exhaustive": false,
  "expected": [
    {"id": "E1", "description": "Security log was cleared",
     "match": {"mitre": ["T1070.001"], "evidence": ["1102"]},
     "min_tier": "LIKELY"}
  ],
  "known_benign": [
    {"id": "B1", "description": "IT runs PDQ Deploy", "match": {"evidence": ["pdqdeploy"]}}
  ]
}

`match` keys: mitre (id, or a parent such as T1070), category, title, evidence.
Every key given must match; within one key any listed value is enough.

What the numbers mean:
  recall     share of `expected` found
  missed     the ones that were not — the list worth reading
  precision  only if "exhaustive" is true, i.e. the file lists EVERYTHING there
             is to find; otherwise an unlisted finding may well be correct
  false_alarms  findings that match known_benign at medium severity or above
"""
from __future__ import annotations

import json
from collections import Counter

from app.confidence_tiers import TIERS

_KEYS = {"mitre", "category", "title", "evidence"}
_ALARM = {"critical", "high", "medium"}


def validate(truth: dict) -> None:
    """Refuse a file that would silently match nothing, or everything."""
    for group in ("expected", "known_benign"):
        for item in truth.get(group, []):
            match = item.get("match")
            name = item.get("id", "?")
            if not isinstance(match, dict) or not any(match.values()):
                raise ValueError(f"{group} {name}: 'match' is empty")
            if unknown := set(match) - _KEYS:
                raise ValueError(f"{group} {name}: unknown keys {sorted(unknown)}")
            if any(not isinstance(v, list) for v in match.values()):
                raise ValueError(f"{group} {name}: each match value must be a list")
            if item.get("min_tier") and item["min_tier"] not in TIERS:
                raise ValueError(f"{group} {name}: min_tier must be one of {TIERS}")
    if not truth.get("expected"):
        raise ValueError("'expected' is empty")


def matches(finding: dict, match: dict) -> bool:
    evidence = " ".join([json.dumps(finding.get("evidence", {}), ensure_ascii=False, default=str),
                         str(finding.get("description", ""))]).lower().replace("\\\\", "\\")
    technique = str(finding.get("mitre") or "").upper()
    tests = {
        "mitre": lambda v: technique == v.upper() or technique.startswith(v.upper() + "."),
        "category": lambda v: str(finding.get("category", "")).lower() == v.lower(),
        "title": lambda v: v.lower() in str(finding.get("title", "")).lower(),
        "evidence": lambda v: v.lower() in evidence,
    }
    return all(any(tests[key](str(v)) for v in values)
               for key, values in match.items() if values)


def compare(findings: list[dict], truth: dict) -> dict:
    validate(truth)
    found, missed, too_weak, used = [], [], [], set()
    for item in truth["expected"]:
        hits = [f for f in findings if matches(f, item["match"])]
        used |= {f["id"] for f in hits}
        entry = {"id": item.get("id"), "description": item.get("description", "")}
        if not hits:
            missed.append(entry)
            continue
        best = min((f.get("tier", "SUSPECTED") for f in hits), key=TIERS.index)
        entry.update(findings=[f["id"] for f in hits][:10], best_tier=best)
        found.append(entry)
        wanted = item.get("min_tier")
        if wanted and TIERS.index(best) > TIERS.index(wanted):
            too_weak.append({**entry, "min_tier": wanted})

    alarms = [{"id": f["id"], "title": f.get("title"), "severity": f.get("severity"),
               "matches": item.get("id")}
              for item in truth.get("known_benign", []) for f in findings
              if f.get("severity") in _ALARM and matches(f, item["match"])]

    total = len(truth["expected"])
    result = {
        "case": truth.get("case", ""), "expected": total, "found": len(found),
        "recall": round(len(found) / total, 3),
        "missed": missed, "found_items": found, "weaker_than_expected": too_weak,
        "false_alarms": alarms, "findings_total": len(findings),
        "findings_by_tier": dict(Counter(f.get("tier", "none") for f in findings)),
        "precision": None,
    }
    if truth.get("exhaustive"):
        serious = [f for f in findings if f.get("severity") in _ALARM]
        good = sum(1 for f in serious if f["id"] in used)
        result["precision"] = round(good / len(serious), 3) if serious else None
    return result


def to_markdown(r: dict) -> str:
    lines = [f"# Accuracy: {r['case'] or 'unnamed case'}", "",
             f"- **Recall:** {r['recall']:.0%} ({r['found']} of {r['expected']} expected items)",
             "- **Precision:** " + (f"{r['precision']:.0%}" if r["precision"] is not None else
                                    "not computed — the ground truth is not marked exhaustive"),
             f"- **False alarms on known-benign activity:** {len(r['false_alarms'])}",
             f"- **Findings:** {r['findings_total']} "
             f"({', '.join(f'{k} {v}' for k, v in r['findings_by_tier'].items())})", ""]
    for title, items, extra in (
            ("Missed", r["missed"], None),
            ("Found, but proven less well than expected", r["weaker_than_expected"],
             lambda i: f" — {i['best_tier']}, expected {i['min_tier']}"),
            ("False alarms", r["false_alarms"], lambda i: f" — {i['title']} ({i['severity']})"),
            ("Found", r["found_items"], lambda i: f" — {i['best_tier']}: {', '.join(i['findings'])}")):
        if items:
            lines += [f"## {title} ({len(items)})", ""]
            lines += [f"- **{i['id']}** {i.get('description', '')}{extra(i) if extra else ''}"
                      for i in items] + [""]
    return "\n".join(lines)
