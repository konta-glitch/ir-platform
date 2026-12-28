"""
investigation_chain.py — the path from evidence to conclusion, as a graph.

Answers "why does the report say that?": which file a finding came from, what
else supports it, what the reviewer said, and what the conclusion rests on.
Built from the stored incident, so it also works for incidents analysed earlier.
Every edge stands for a recorded link. Nothing is inferred here.

The investigation chain view is an idea from TRUDI,
https://github.com/nebulae/trudi (MIT, Copyright (c) 2026 Trinity Harrison).
The implementation is our own.
"""
from __future__ import annotations

from app.confidence_tiers import TIERS
from app.finding_gates import _ID_RE, _text
from app.models import Incident

COLUMNS = ["Evidence", "Sources", "Findings", "Combined", "Review", "Agent", "Conclusion"]
_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _clip(value, size: int) -> str:
    text = " ".join(_text(value).split())
    return text if len(text) <= size else text[:size - 1] + "…"


def build_chain(incident: Incident, show_all: bool = False, target: int = 14) -> dict:
    raw = incident.raw_artifacts
    findings = [f for f in raw.get("detection_findings", []) if f.get("id")]
    by_id = {f["id"]: f for f in findings}
    narrative = raw.get("attack_narrative") or {}
    agent = raw.get("investigation") or {}
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}

    def node(id_: str, column: str, kind: str, title: str, **extra) -> str:
        nodes.setdefault(id_, {"id": id_, "column": column, "kind": kind,
                               "title": title, **{k: v for k, v in extra.items() if v not in (None, "", [])}})
        return id_

    def edge(source: str, target_: str, kind: str) -> None:
        if source in nodes and target_ in nodes and source != target_:
            edges.setdefault((source, target_, kind),
                             {"source": source, "target": target_, "kind": kind})

    # ── Which findings to draw ──
    cited = {str(k.get("finding_id")) for k in narrative.get("key_findings") or []
             if isinstance(k, dict)}
    combined = {f["id"]: [i for i in (f.get("evidence") or {}).get("finding_ids") or [] if i in by_id]
                for f in findings if (f.get("evidence") or {}).get("finding_ids")}
    needed = cited | {i for ids in combined.values() for i in ids}
    needed |= set(_ID_RE.findall(_text((agent.get("verdict") or {}).get("key_evidence"))))
    for step in agent.get("steps") or []:
        needed |= set(_ID_RE.findall(_text(step.get("args"))))
    ranked = sorted(findings, key=lambda f: (
        _SEVERITY.get(f.get("severity"), 5),
        TIERS.index(f["tier"]) if f.get("tier") in TIERS else 9, -(f.get("score") or 0)))
    shown = {f["id"] for f in ranked if f.get("severity") in ("critical", "high") or f["id"] in needed}
    for f in ranked:
        if len(shown) >= (400 if show_all else target):
            break
        shown.add(f["id"])

    # ── Evidence ──
    integrity = incident.evidence_integrity or {}
    root = node("evidence", "Evidence", "evidence",
                integrity.get("original_name") or incident.title,
                detail=(f"SHA-256 {integrity['sha256']}" if integrity.get("sha256")
                        else "No hash was taken when this was received."),
                badge="hashed" if integrity.get("sha256") else "no hash")

    # ── Sources and findings ──
    per_source: dict[str, int] = {}
    for f in findings:
        per_source[f.get("artifact") or "?"] = per_source.get(f.get("artifact") or "?", 0) + 1

    def source(name: str) -> str:
        total = per_source.get(name, 0)
        id_ = node(f"src:{name}", "Sources", "source", name,
                   detail=f"{total} finding(s) come from here." if total
                   else "Used only to support findings from other sources.")
        edge(root, id_, "contains")
        return id_

    for f in ranked:
        if f["id"] not in shown:
            continue
        fid, tier = f["id"], f.get("evidence_tier") or {}
        is_combined = fid in combined
        node(fid, "Combined" if is_combined else "Findings",
             "combined" if is_combined else "finding", _clip(f.get("title"), 160),
             severity=f.get("severity"), tier=f.get("tier"), mitre=f.get("mitre"),
             occurrences=f.get("occurrences"), detail=_clip(f.get("description"), 900),
             claim=tier.get("claim"), lowered_because=tier.get("lowered_because"),
             locator=(f.get("evidence") or {}).get("locator"),
             triage=(incident.finding_triage.get(fid) or {}).get("verdict"))
        if not is_combined:
            edge(source(f.get("artifact") or "?"), fid, "found_in")
            for place in tier.get("corroborated_by") or []:
                if place.get("artifact"):
                    edge(source(place["artifact"]), fid, "corroborates")
    for fid, parts in combined.items():
        for part in parts:
            edge(part, fid, "combines")

    # ── Review ──
    skipped: dict[str, list[str]] = {}
    for fid in shown:
        review = by_id[fid].get("review") or {}
        if review.get("status") == "reviewed":
            id_ = node(f"rev:{fid}", "Review", "review", review.get("verdict", "?"),
                       badge=fid, verdict=review.get("verdict"), detail=review.get("reason"),
                       innocent=review.get("innocent_explanation"),
                       quote=review.get("quote"), check_next=review.get("check_next"))
            edge(fid, id_, "contradicts" if review.get("verdict") == "CONTRADICTED" else "reviewed")
        elif review.get("status") == "not_reviewed":
            skipped.setdefault(review.get("reason") or "no reason recorded", []).append(fid)
    for number, (reason, ids) in enumerate(sorted(skipped.items())):
        id_ = node(f"rev-none:{number}", "Review", "review",
                   f"Not reviewed ({len(ids)})", verdict="NOT_REVIEWED", detail=f"Reason: {reason}.")
        for fid in ids:
            edge(fid, id_, "reviewed")

    # ── The agent's own investigation, if it was run ──
    previous = ""
    for number, step in enumerate(agent.get("steps") or []):
        action = step.get("action") or "note"
        if action == "conclude":
            continue
        refused = action == "conclude_refused"
        id_ = node(f"step:{number}", "Agent", "step",
                   "Verdict refused" if refused else action.replace("_", " "),
                   badge=f"step {number + 1}", refused=refused or None,
                   detail=_clip(step.get("thought") or step.get("error") or step.get("note"), 600),
                   arguments=_clip(", ".join(f"{k}={v}" for k, v in (step.get("args") or {}).items()), 300),
                   result=_clip(step.get("result_summary"), 600))
        for fid in set(_ID_RE.findall(_text(step.get("args")))) & shown:
            edge(fid, id_, "examined")
        edge(previous, id_, "next")
        previous = id_
    verdict = agent.get("verdict") or {}
    if verdict:
        claim = verdict.get("compromised")
        id_ = node("agent-verdict", "Conclusion", "verdict",
                   "Agent: compromised" if claim is True else
                   "Agent: not compromised" if claim is False else "Agent: inconclusive",
                   detail=_clip(verdict.get("summary"), 900),
                   badge=f"{float(verdict.get('confidence') or 0):.0%}",
                   notes=[str(n) for n in verdict.get("gate_notes") or []])
        edge(previous, id_, "next")
        for item in verdict.get("key_evidence") or []:
            edge(str(item.get("finding_id") if isinstance(item, dict) else item), id_, "supports")

    # ── Report conclusion ──
    analysis = incident.analysis
    state = raw.get("analysis_state", "complete")
    end = node("conclusion", "Conclusion", "conclusion",
               f"Report: {incident.severity.value}", severity=incident.severity.value,
               detail=_clip(analysis.summary if analysis else "Analysis pending.", 1200),
               badge={"running": "in progress", "failed": "failed",
                      "interrupted": "interrupted"}.get(state))
    # What the conclusion rests on: findings the narrative cites, and the
    # critical and high ones, which set the severity. Through the review if there is one.
    basis = (cited & shown) | {i for i in shown if by_id[i].get("severity") in ("critical", "high")}
    into_combined = {p for f, parts in combined.items() if f in shown for p in parts}
    for fid in basis:
        if fid in into_combined and fid not in cited:
            continue
        edge(f"rev:{fid}" if f"rev:{fid}" in nodes else fid, end, "supports")
    if "rev-none:0" in nodes:
        for e in [e for e in edges.values() if e["target"].startswith("rev-none:")]:
            edge(e["source"], end, "supports")

    ordered = sorted(nodes.values(), key=lambda n: COLUMNS.index(n["column"]))
    return {
        "columns": [c for c in COLUMNS if any(n["column"] == c for n in ordered)],
        "nodes": ordered, "edges": list(edges.values()),
        "findings_total": len(findings), "findings_shown": len(shown),
        "agent_was_run": bool(agent),
    }
