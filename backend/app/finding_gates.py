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
  overclaims / mark_overclaims      — sentences that say more than the evidence
  check_analysis_text               — the summary of the LLM analysis
  gate_narrative                    — the LLM-written attack narrative
  ground_analysis                   — IOCs and techniques from the LLM analysis
  timeline_from_findings            — event times, taken from the evidence only
"""
from __future__ import annotations

import logging
import re
from typing import Any, Iterable

from app.attack_names import TECHNIQUE_NAMES
from app.confidence_tiers import TIERS, TIER_CONFIDENCE
from app.models import TimelineEntry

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
MAX_KEY_FINDINGS = 12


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


# ── Overstated sentences ──────────────────────────────────────────────────

_SENTENCE = re.compile(r"[^\n]+?(?:[.!?](?=[\s\"')*]|$)|(?=\n|$))")
# Not "exfiltration script" or "intent to exfiltrate": those say what was planned.
_PLAN = r"(?! (?:\w+ )?(?:scripts?|tools?|setup|attempts?|intent|capabilit\w+)\b)"
_DATA_LEFT = (rf"(?:(?<!to )exfiltrat\w*\b{_PLAN}|(?:data|financial|credential) theft\b{_PLAN}|"
              r"stolen|theft of)")
# "logs only confirm that the script was set up to ..." limits the claim.
_SURE = r"(?:(?<!only )confirm(?:s|ing)?|confirmed|(?:well[- ])?prove[ns]?|proven|definitive(?:ly)?|undeniabl[ey])"
# "confirmed data exfiltration", "the exfiltration is well-proven"
_SURE_LEFT = re.compile(rf"\b{_SURE}\b[^.;]{{0,60}}\b{_DATA_LEFT}|\b{_DATA_LEFT}\b[^.;]{{0,60}}\b{_SURE}\b", re.I)
# "exfiltrated", "stole", "sent the data to": told as something that happened
_DID_LEAVE = re.compile(
    r"\b(?:exfiltrated|stole|stolen|(?:active|successful|ongoing)(?:ly)? (?:\w+ )?exfiltrat\w+\b" + _PLAN + r"|"
    r"(?:sent|uploaded|transmitted|leaked)\b[^.;]{0,50}\b(?:data|history|credentials|passwords|records)|"
    r"(?:data|history|credentials|passwords|records)\b[^.;]{0,40}\b(?:was|were|been) "
    r"(?:sent|uploaded|transmitted|leaked)|"
    # "the activity includes exfiltrating ...", but not "a script for exfiltrating ..."
    r"exfiltrates|(?<!for )(?<!of )(?<!at )exfiltrating|"
    r"(?:involv|includ)\w+ (?:\w+ ){0,3}exfiltration\b" + _PLAN + r"|"
    r"(?:result\w* in|le(?:d|ads|ading) to|followed by) (?:\w+ ){0,3}exfiltration\b" + _PLAN + r"|"
    r"exfiltration\b[^.;,]{0,60}\b(?:occurred|took place|succeeded|was successful))\b", re.I)
_SECRETS = re.compile(r"\b(?:credentials?|passwords?|session tokens?)\b", re.I)
_TAKEN = re.compile(rf"\b(?:{_DATA_LEFT}|(?<!to )steal\w*|stole|(?<!to )harvest\w*\b{_PLAN}|"
                    r"(?:credentials?|passwords?) (?:was|were|are|is|been) compromised)\b", re.I)
_CERTAIN = re.compile(rf"\b{_SURE}\b", re.I)
_HEDGED = re.compile(
    r"\b(?:attempt\w*|tr(?:y|ies|ied)|could|may|might|would|likely|possibl[ey]|potential\w*|"
    r"probabl[ey]|suspected|assum\w*|suggest\w*|designed|intended|configured|set up|capable|able to|aim\w*|"
    r"whether|if|unproven|unclear|risk)\b", re.I)
_DENIED = re.compile(
    r"\b(?:not|no|never|cannot|without|lack(?:s|ing)?|unconfirmed|unproven|(?:to|would|could|must|should) "
    r"(?:\w+ )?(?:confirm|prove))\b|n't\b", re.I)
_LEFT_IDS = ("T1041", "T1048", "T1567", "T1020", "T1537")
_SECRET_IDS = ("T1003", "T1110", "T1539", "T1552", "T1555", "T1558")


def _hedges(sentence: str, claim: re.Match) -> bool:
    """A hedge before the claim or in the same clause. One further on is about
    something else: "exfiltrating data to a bot, then running scripts designed to ..."."""
    rest = re.split(r"[,;:]", sentence[claim.end():], maxsplit=1)[0]
    return bool(_HEDGED.search(sentence[:claim.end()] + rest))


def _proved(findings: list[dict], techniques: tuple[str, ...]) -> bool:
    """A CONFIRMED finding of one of these techniques. Not a script finding: its
    text shows what a script was written to do, never that it worked."""
    return any(f.get("tier") == "CONFIRMED" and f.get("category") != "malicious_script"
               and str(f.get("mitre") or "").startswith(techniques) for f in findings)


def overclaims(text: str, findings: list[dict]) -> list[tuple[str, str]]:
    """(sentence, problem) for sentences that claim more than the findings show.

    Looks only for the claims seen on real cases: data that is said to have left,
    credentials said to be taken, and "confirmed" about a finding that is not.
    Findings without tiers (older incidents) are not judged."""
    if not any(f.get("tier") for f in findings):
        return []
    tiers = {f.get("id"): f.get("tier") for f in findings}
    left, secrets = _proved(findings, _LEFT_IDS), _proved(findings, _SECRET_IDS)
    out = []
    for match in _SENTENCE.finditer(text or ""):
        sentence = match.group().strip()
        denied = _DENIED.search(sentence)
        problems = []
        told = _SURE_LEFT.search(sentence) or next(
            (m for m in _DID_LEAVE.finditer(sentence) if not _hedges(sentence, m)), None)
        # "Confirmed exfiltration, but no finding proves it" is still wrong: only
        # a denial before or inside the claim takes it back.
        if not left and told and not _DENIED.search(sentence[:told.end()]):
            problems.append("no finding proves that data left the computer")
        if (not denied and not secrets and _SECRETS.search(sentence)
                and any(_CERTAIN.search(sentence) or not _hedges(sentence, m)
                        for m in _TAKEN.finditer(sentence))):
            problems.append("no finding proves that credentials were taken")
        cited = [i for i in _ID_RE.findall(sentence) if tiers.get(i)]
        if (not denied and not problems and cited and _CERTAIN.search(sentence)
                and all(tiers[i] != "CONFIRMED" for i in cited)):
            best = min((tiers[i] for i in cited if tiers[i] in TIERS), key=TIERS.index,
                       default="UNCONFIRMED")
            problems.append(f"the cited evidence is only {best}")
        if problems:
            out.append((sentence, "; ".join(problems)))
    return out


def mark_overclaims(text: str, findings: list[dict]) -> tuple[str, int]:
    """Label overstated sentences in place. Returns (text, number of labels)."""
    found = dict(overclaims(text, findings))
    for sentence, problem in found.items():
        text = text.replace(sentence, f"{sentence} [Overstated: {problem}.]")
    return text, len(found)


def check_analysis_text(analysis, findings: list[dict]) -> int:
    """Label what the summary of the analysis still overstates."""
    analysis.summary, first = mark_overclaims(analysis.summary, findings)
    analysis.confidence_explanation, second = mark_overclaims(
        analysis.confidence_explanation, findings)
    return first + second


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
    summary, overstated = mark_overclaims(_text(verdict.get("summary")), findings)
    out["summary"] = mark_unknown_ids(summary, by_id)
    chain = verdict.get("attack_chain") or []
    out["attack_chain"] = [mark_unknown_ids(mark_overclaims(_text(s), findings)[0], by_id)
                           for s in (chain if isinstance(chain, list) else [chain])]
    if overstated:
        notes.append(f"{overstated} sentence(s) of the summary claim more than the evidence shows.")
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

_HEADING = re.compile(
    r"^[\s*#]*(?:(?:final|incident|attack) )*(?:narrative|threat assessment)[\s*#:]*(?:\n|$)", re.I)


def gate_narrative(narrative: dict, findings: list[dict]) -> dict:
    """Drop per-finding notes about findings that don't exist and label
    invented ids in the prose."""
    if not narrative:
        return narrative
    known = {f.get("id") for f in findings}
    out = dict(narrative)
    invented = set(unknown_ids(_text([narrative.get("attack_narrative"),
                                      narrative.get("threat_assessment")]), known))
    rank = {f.get("id"): i for i, f in enumerate(sorted(findings, key=lambda f: (
        ("critical", "high", "medium", "low", "info").index(f.get("severity"))
        if f.get("severity") in ("critical", "high", "medium", "low", "info") else 9,
        TIERS.index(f["tier"]) if f.get("tier") in TIERS else 9)))}
    for field in ("key_findings", "likely_false_positives"):
        kept = []
        for item in narrative.get(field) or []:
            fid = str(item.get("finding_id", "")).strip("[] ") if isinstance(item, dict) else ""
            if fid in known:
                kept.append({**item, "finding_id": fid})
            else:
                invented.add(fid or "?")
        if field == "key_findings":
            # A list of everything is not a list of what matters.
            kept = sorted(kept, key=lambda k: rank[k["finding_id"]])[:MAX_KEY_FINDINGS]
        out[field] = kept
    overstated = 0
    for field in ("attack_narrative", "threat_assessment"):
        if narrative.get(field):
            # The report prints its own heading; models often add another one.
            text = _HEADING.sub("", _text(narrative[field])).strip()
            text, count = mark_overclaims(text, findings)
            overstated += count
            out[field] = mark_unknown_ids(text, known)
    if overstated:
        out["overstated_sentences"] = overstated
    if invented:
        out["invented_ids"] = sorted(invented)
        logger.warning(f"Narrative cited findings that do not exist: {sorted(invented)}")
    return out


# ── LLM analysis (IOCs, techniques) ───────────────────────────────────────

_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _best_tier(value: str, findings: list[dict], serious: bool = False) -> str | None:
    """The strongest tier among (serious) findings whose evidence has this value."""
    from app.confidence_tiers import TIERS
    found = [f["tier"] for f in findings if f.get("tier") in TIERS
             and (not serious or f.get("severity") in ("critical", "high"))
             and value in _text([f.get("title"), f.get("evidence")]).lower().replace("\\\\", "\\")]
    return min(found, key=TIERS.index) if found else None


def ground_analysis(analysis, evidence_text: str, findings: list[dict] = ()) -> list[str]:
    """Every IOC must literally appear in what the model was shown. One that
    does not is kept, but as unverified: not malicious, low confidence."""
    from app.report_generator import _tactic_for_technique
    haystack = evidence_text.lower().replace("\\\\", "\\")
    notes = []
    for ioc in analysis.iocs:
        value = (ioc.value or "").strip().lower().replace("\\\\", "\\")
        # Undo common defanging: hxxp, 1.2.3[.]4
        value = value.replace("[.]", ".").replace("hxxp", "http")
        if value and value in haystack:
            # The model may not be surer than the evidence is.
            tier = _best_tier(value, findings)
            cap = TIER_CONFIDENCE.get(tier)
            if cap is not None:
                ioc.confidence = min(ioc.confidence, cap)
                if ioc.malicious and _best_tier(value, findings, serious=True) not in (
                        "CONFIRMED", "LIKELY"):
                    ioc.malicious = False
                    ioc.confidence_reason = ("No serious finding proves this, so not called malicious. "
                                             + (ioc.confidence_reason or "")).strip()
            continue
        ioc.malicious = False
        ioc.confidence = min(ioc.confidence, 0.1)
        ioc.confidence_reason = ("Not found in the evidence given to the model — "
                                 "unverified, do not act on it. " + (ioc.confidence_reason or "")).strip()
        notes.append(f"IOC not in evidence: {ioc.value[:80]}")
    # The same thing listed twice: keep the entry the model was surest of.
    unique: dict = {}
    for ioc in analysis.iocs:
        key = (ioc.type or "", (ioc.value or "").strip().lower())
        if key not in unique or ioc.confidence > unique[key].confidence:
            unique[key] = ioc
    analysis.iocs = list(unique.values())
    kept = []
    for tech in analysis.mitre_techniques:
        tid = (tech.technique_id or "").strip().upper()
        if _TECHNIQUE_RE.match(tid):
            tech.technique_id = tid
            tech.technique_name = TECHNIQUE_NAMES.get(tid, tech.technique_name)
            tactic = _tactic_for_technique(tid)
            tech.tactic = tactic if tactic != "Other" else tech.tactic
            tiers = [f["tier"] for f in findings
                     if f.get("id") in _ID_RE.findall(tech.evidence or "") and f.get("tier") in TIER_CONFIDENCE]
            if tiers:
                tech.confidence = min(tech.confidence, max(TIER_CONFIDENCE[t] for t in tiers))
            kept.append(tech)
        else:
            notes.append(f"Invalid ATT&CK id dropped: {tech.technique_id}")
    analysis.mitre_techniques = kept
    if notes:
        logger.warning(f"LLM analysis: {len(notes)} ungrounded item(s): {notes[:5]}")
    return notes


# ── Timeline ──────────────────────────────────────────────────────────────

_TIME_FIELDS = ("timestamp", "last_run", "last_execution", "first_run", "created",
                "si_created", "start_time", "install_time", "time")
_TIME_RE = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)")


def timeline_from_findings(findings: list[dict], structured_data: dict | None = None,
                           limit: int = 40) -> list[TimelineEntry]:
    """Critical, high and medium findings whose evidence has a time, in order.

    A finding without a time in its evidence (a YARA match on a file, say) is
    left out rather than placed at the time of the collection."""
    order = {"critical": 0, "high": 1, "medium": 2}
    entries = []
    for f in findings:
        if f.get("severity") not in order:
            continue
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        sources = [s for s in ev.get("samples") or [] if isinstance(s, dict)] or [ev]
        rows = (structured_data or {}).get(f.get("artifact", ""))
        idx = ev.get("row_index")
        if isinstance(rows, list) and isinstance(idx, int) and 0 <= idx < len(rows) \
                and isinstance(rows[idx], dict) and rows[idx].get("event_id"):
            sources.append({"timestamp": rows[idx].get("timestamp")})
        times = []
        for source in sources:
            hits = (_TIME_RE.match(str(source.get(field) or "")) for field in _TIME_FIELDS)
            times += [f"{m.group(1)} {m.group(2)}" for m in hits if m][:1]
        if not times:
            continue
        count = ev.get("attempt_count") or f.get("occurrences", 1)
        note = f"[{f.get('id')}] {f.get('severity')}, evidence {f.get('tier', 'not graded')}"
        if count and count > 1:
            note += f"; time of one example, {count} occurrences in total"
        entries.append((order[f["severity"]], TimelineEntry(
            timestamp=min(times), event=str(f.get("title", "")),
            source=str(f.get("artifact", "")), significance=note)))
    entries.sort(key=lambda e: (e[0], e[1].timestamp))
    return sorted((e[1] for e in entries[:limit]), key=lambda e: e.timestamp)
