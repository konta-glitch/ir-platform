"""
finding_gates.py — checks, in code, on what the language model claims.

The prompts already ask the model to cite real findings and not to overstate.
That is a request; these gates are the enforcement. A model cannot talk its way
past them, because nothing here reads its reasoning — only whether the ids it
cites exist, whether it looked at the evidence, and how strong that evidence is.

The idea (refuse the unsupported claim, say exactly what is missing, let the
model try again, and downgrade it if it still cannot) comes from TRUDI,
https://github.com/nebulae/trudi (MIT, Copyright (c) 2026 Trinity Harrison).
The implementation is our own.

  check_verdict / finalize_verdict  — the agent's final verdict
  unknown_ids / mark_unknown_ids    — finding ids that do not exist
  gate_narrative                    — the LLM-written attack narrative
  ground_analysis                   — IOCs and techniques from the LLM analysis
"""
from __future__ import annotations

import logging
import re
from typing import Any, Iterable

logger = logging.getLogger(__name__)

# Finding ids: F0001 (detection), S0001 (Sigma), C0001 (timeline),
# P0001 (process tree), FQ0001 (frequency). MITRE ids (T1059) don't match.
_ID_RE = re.compile(r"\b(?:FQ|[FSCP])\d{4,}\b")

# Tools that actually look at evidence (list_artifacts only lists names).
_EVIDENCE_TOOLS = {"search", "get_rows", "get_findings", "inspect_finding",
                   "get_process_tree", "get_timeline", "check_frequency"}

# How confident a "compromised" verdict may be, given its best cited evidence.
_CONFIDENCE_CAP = {"CONFIRMED": 0.95, "LIKELY": 0.8, "SUSPECTED": 0.5, "UNCONFIRMED": 0.2}
_INCOMPLETE_DATA_CAP = 0.6
_UNSUPPORTED_CAP = 0.2


def _text(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(_text(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return " ".join(_text(v) for v in value)
    return "" if value is None else str(value)


def _confidence(value: Any, default: float = 0.0) -> float:
    try:
        return min(1.0, max(0.0, float(value)))
    except (TypeError, ValueError):
        return default


def unknown_ids(text: str, known: Iterable[str]) -> list[str]:
    known = set(known)
    return sorted({i for i in _ID_RE.findall(text or "") if i not in known})


def mark_unknown_ids(text: str, known: Iterable[str]) -> str:
    """Label citations of findings that do not exist, instead of hiding them."""
    known = set(known)
    return _ID_RE.sub(
        lambda m: m.group() if m.group() in known
        else f"{m.group()} (no such finding)", text or "")


# ── Agent verdict ─────────────────────────────────────────────────────────

def _cited_ids(verdict: dict) -> list[str]:
    out = []
    for item in verdict.get("key_evidence") or []:
        fid = item.get("finding_id") if isinstance(item, dict) else item
        if fid:
            out.append(str(fid).strip().strip("[]"))
    return out


def _claim(verdict: dict):
    """The model's claim as True / False / None (local models send strings)."""
    value = verdict.get("compromised")
    if isinstance(value, str):
        return {"true": True, "yes": True, "false": False, "no": False}.get(value.strip().lower())
    return value if isinstance(value, bool) else None


def check_verdict(verdict: dict, findings: list[dict], steps: list[dict]) -> list[str]:
    """Reasons this verdict cannot stand as it is. Empty list = acceptable."""
    known = {f.get("id") for f in findings}
    problems = []
    claim = _claim(verdict)

    invented = [i for i in _cited_ids(verdict) if i not in known]
    invented += [i for i in unknown_ids(_text(verdict), known) if i not in invented]
    if invented:
        problems.append(f"These finding ids do not exist: {', '.join(invented)}. "
                        f"Cite only ids returned by get_findings.")

    used = [s for s in steps if s.get("action") in _EVIDENCE_TOOLS
            and not str(s.get("result_summary", "")).startswith("error")]

    if claim is True and not any(i in known for i in _cited_ids(verdict)):
        problems.append("A 'compromised' verdict needs at least one real finding "
                        "in key_evidence.")

    if claim is False:
        if not used:
            problems.append("You concluded 'not compromised' without querying the "
                            "evidence. Use the tools first.")
        seen = {str((s.get("args") or {}).get("finding_id", "")) for s in used}
        seen |= set(_ID_RE.findall(_text(verdict)))
        open_critical = [f["id"] for f in findings
                         if f.get("severity") == "critical" and f.get("id") not in seen]
        if open_critical:
            problems.append(f"Critical findings you never addressed: "
                            f"{', '.join(open_critical[:10])}. Inspect them and explain "
                            f"why each is benign.")

    if claim is None:
        problems.append("The field 'compromised' must be true or false.")
    return problems


def finalize_verdict(verdict: dict, findings: list[dict], steps: list[dict],
                     data_limits: dict[str, str] | None = None) -> dict:
    """The verdict as we are willing to show it.

    Adds: evidence_status (SUPPORTED / UNSUPPORTED), gate_notes, and
    rejected_evidence. An unsupported claim becomes inconclusive
    (compromised=None); what the model said is kept in model_claim."""
    by_id = {f.get("id"): f for f in findings}
    problems = check_verdict(verdict, findings, steps)
    claim = _claim(verdict)
    out = dict(verdict)
    out["compromised"] = claim
    confidence = _confidence(verdict.get("confidence"))
    notes: list[str] = []

    evidence = [e if isinstance(e, dict) else {"finding_id": str(e), "why": ""}
                for e in verdict.get("key_evidence") or []]
    for e in evidence:
        e["finding_id"] = str(e.get("finding_id", "")).strip().strip("[]")
    out["key_evidence"] = [e for e in evidence if e["finding_id"] in by_id]
    out["rejected_evidence"] = [e for e in evidence if e["finding_id"] not in by_id]
    out["summary"] = mark_unknown_ids(_text(verdict.get("summary")), by_id)
    chain = verdict.get("attack_chain") or []
    out["attack_chain"] = [mark_unknown_ids(_text(s), by_id)
                           for s in (chain if isinstance(chain, list) else [chain])]
    if out["rejected_evidence"]:
        ids = ", ".join(e["finding_id"] or "?" for e in out["rejected_evidence"])
        notes.append(f"Removed evidence that does not exist in this case: {ids}.")

    # Invented ids alone don't sink a verdict that also rests on real evidence.
    supported = not problems or (
        claim is True and bool(out["key_evidence"])
        and all("do not exist" in p for p in problems))

    if not supported:
        out["model_claim"] = claim
        out["compromised"] = None
        confidence = min(confidence, _UNSUPPORTED_CAP)
        notes += [p for p in problems if "do not exist" not in p]
    elif claim is True:
        tiers = [by_id[e["finding_id"]].get("tier") for e in out["key_evidence"]]
        caps = [_CONFIDENCE_CAP[t] for t in tiers if t in _CONFIDENCE_CAP]
        if caps and confidence > max(caps):
            best = max((t for t in tiers if t in _CONFIDENCE_CAP), key=_CONFIDENCE_CAP.get)
            confidence = max(caps)
            notes.append(f"Confidence limited to {confidence:.0%}: the strongest cited "
                         f"evidence is {best}.")
    elif claim is False and data_limits:
        confidence = min(confidence, _INCOMPLETE_DATA_CAP)
        some = "; ".join(f"{k}: {v}" for k, v in list(data_limits.items())[:5])
        notes.append(f"Part of the data was not examined, so absence is not proven. {some}")

    out["confidence"] = round(confidence, 2)
    out["evidence_status"] = "SUPPORTED" if supported else "UNSUPPORTED"
    out["gate_notes"] = notes
    return out


# ── Attack narrative ──────────────────────────────────────────────────────

def gate_narrative(narrative: dict, findings: list[dict]) -> dict:
    """Drop per-finding notes about findings that don't exist and label
    invented ids in the prose."""
    if not narrative:
        return narrative
    known = {f.get("id") for f in findings}
    out = dict(narrative)
    invented = set(unknown_ids(_text([narrative.get("attack_narrative"),
                                      narrative.get("threat_assessment")]), known))
    for field in ("key_findings", "likely_false_positives"):
        kept = []
        for item in narrative.get(field) or []:
            fid = str(item.get("finding_id", "")).strip("[] ") if isinstance(item, dict) else ""
            if fid in known:
                kept.append({**item, "finding_id": fid})
            else:
                invented.add(fid or "?")
        out[field] = kept
    for field in ("attack_narrative", "threat_assessment"):
        if narrative.get(field):
            out[field] = mark_unknown_ids(_text(narrative[field]), known)
    if invented:
        out["invented_ids"] = sorted(invented)
        logger.warning(f"Narrative cited findings that do not exist: {sorted(invented)}")
    return out


# ── LLM analysis (IOCs, techniques) ───────────────────────────────────────

_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def ground_analysis(analysis, evidence_text: str) -> list[str]:
    """Every IOC must literally appear in what the model was shown. One that
    does not is kept, but as unverified: not malicious, low confidence."""
    haystack = evidence_text.lower().replace("\\\\", "\\")
    notes = []
    for ioc in analysis.iocs:
        value = (ioc.value or "").strip().lower().replace("\\\\", "\\")
        # Undo common defanging: hxxp, 1.2.3[.]4
        value = value.replace("[.]", ".").replace("hxxp", "http")
        if value and value in haystack:
            continue
        ioc.malicious = False
        ioc.confidence = min(ioc.confidence, 0.1)
        ioc.confidence_reason = ("Not found in the evidence given to the model — "
                                 "unverified, do not act on it. " + (ioc.confidence_reason or "")).strip()
        notes.append(f"IOC not in evidence: {ioc.value[:80]}")
    kept = []
    for tech in analysis.mitre_techniques:
        if _TECHNIQUE_RE.match((tech.technique_id or "").strip().upper()):
            kept.append(tech)
        else:
            notes.append(f"Invalid ATT&CK id dropped: {tech.technique_id}")
    analysis.mitre_techniques = kept
    if notes:
        logger.warning(f"LLM analysis: {len(notes)} ungrounded item(s): {notes[:5]}")
    return notes
