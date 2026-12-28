"""Claims by the model are checked in code before anyone sees them."""
import json

import pytest

from app.coverage import note_limit
from app.finding_gates import (
    check_verdict, finalize_verdict, gate_narrative, ground_analysis,
    mark_unknown_ids, unknown_ids,
)
from app.investigation_agent import InvestigationAgent, InvestigationTools
from app.models import IOC, AnalysisResult, MITRETechnique, Severity

FINDINGS = [
    {"id": "F0001", "severity": "critical", "tier": "SUSPECTED", "title": "a"},
    {"id": "S0002", "severity": "high", "tier": "CONFIRMED", "title": "b"},
]
LOOKED = [{"action": "search", "args": {}, "result_summary": "0 hits"}]


def _agent(replies, data=None, findings=FINDINGS):
    replies = iter(replies)

    async def llm(history, **_):
        return json.dumps(next(replies))
    tools = InvestigationTools(data or {"a": [{"x": 1}]}, {"findings": findings}, {})
    return InvestigationAgent(llm, tools, use_native_tools=False)


def _conclude(**verdict):
    return {"action": "conclude", "verdict": verdict}


def test_id_check_ignores_mitre_ids():
    assert unknown_ids("F0001 F9999 T1059 FQ0007", {"F0001"}) == ["F9999", "FQ0007"]
    assert mark_unknown_ids("see [F9999]", {"F0001"}) == "see [F9999 (no such finding)]"


@pytest.mark.asyncio
async def test_invented_evidence_never_yields_compromised():
    bad = _conclude(compromised=True, confidence=0.99,
                    key_evidence=[{"finding_id": "F9999", "why": "invented"}])
    v = (await _agent([bad] * 5).investigate("x"))["verdict"]
    assert v["compromised"] is None and v["model_claim"] is True
    assert v["evidence_status"] == "UNSUPPORTED" and v["confidence"] <= 0.2
    assert v["key_evidence"] == [] and v["rejected_evidence"][0]["finding_id"] == "F9999"


@pytest.mark.asyncio
async def test_model_can_correct_itself():
    r = await _agent([
        _conclude(compromised=True, confidence=0.9, key_evidence=[{"finding_id": "F9999"}]),
        _conclude(compromised=True, confidence=0.99, key_evidence=[{"finding_id": "S0002"}]),
    ]).investigate("x")
    assert r["steps"][0]["action"] == "conclude_refused"
    assert r["verdict"]["compromised"] is True and r["verdict"]["confidence"] == 0.95


def test_confidence_is_capped_by_the_evidence():
    v = finalize_verdict({"compromised": True, "confidence": 0.99,
                          "key_evidence": [{"finding_id": "F0001"}]}, FINDINGS, LOOKED)
    assert v["compromised"] is True and v["confidence"] == 0.5


def test_clean_verdict_needs_a_look_and_open_criticals_explained():
    clean = {"compromised": False, "confidence": 0.9, "summary": "fine"}
    assert len(check_verdict(clean, FINDINGS, [])) == 2
    assert any("F0001" in p for p in check_verdict(clean, FINDINGS, LOOKED))
    looked = LOOKED + [{"action": "inspect_finding", "args": {"finding_id": "F0001"},
                        "result_summary": "ok"}]
    assert check_verdict(clean, FINDINGS, looked) == []


@pytest.mark.asyncio
async def test_clean_verdict_on_incomplete_data_carries_the_caveat():
    data = {"a": [{"x": 1}]}
    note_limit(data, "evtx_Security", "could not be read")
    v = (await _agent([{"action": "search", "args": {"query": "evil"}},
                       _conclude(compromised=False, confidence=0.99, summary="clean")],
                      data, findings=[]).investigate("x"))["verdict"]
    assert v["compromised"] is False and v["confidence"] == 0.6
    assert "evtx_Security" in v["gate_notes"][0]


@pytest.mark.parametrize("raw,expected", [("true", True), ("no", False), ("maybe", None), (None, None)])
def test_verdict_as_text(raw, expected):
    v = finalize_verdict({"compromised": raw, "confidence": "0.5",
                          "key_evidence": ["S0002"]}, [FINDINGS[1]], LOOKED)
    assert v["compromised"] is expected


@pytest.mark.asyncio
async def test_chat_answer_with_invented_id_is_marked_and_limits_added():
    data = {"a": [{"x": 1}]}
    note_limit(data, "evtx_System", "could not be read")
    r = await _agent([{"action": "search", "args": {"query": "zzz"}}]
                     + [{"action": "answer", "answer": "Nothing found, see F9999"}] * 5,
                     data).ask("anything?")
    assert "F9999 (no such finding)" in r["answer"]
    assert "absence is not proven" in r["answer"] and "evtx_System" in r["answer"]


def test_narrative_loses_invented_findings():
    out = gate_narrative({"attack_narrative": "First [F0001], then [F0042].",
                          "key_findings": [{"finding_id": "F0001"}, {"finding_id": "F0042"}],
                          "likely_false_positives": []}, FINDINGS)
    assert [k["finding_id"] for k in out["key_findings"]] == ["F0001"]
    assert "F0042 (no such finding)" in out["attack_narrative"]
    assert out["invented_ids"] == ["F0042"]
    assert gate_narrative({}, FINDINGS) == {}


def test_iocs_must_exist_in_the_evidence():
    a = AnalysisResult(summary="", severity=Severity.HIGH, iocs=[
        IOC(type="ip", value="45.77.12.9", malicious=True, confidence=0.9),
        IOC(type="ip", value="45.77[.]12.9", malicious=True, confidence=0.9),
        IOC(type="filename", value=r"C:\\Temp\\a.exe", malicious=True, confidence=0.9),
        IOC(type="domain", value="made-up.example", malicious=True, confidence=0.9),
    ], mitre_techniques=[
        MITRETechnique(technique_id="T1059.001", technique_name="", tactic=""),
        MITRETechnique(technique_id="Txxxx.xxx", technique_name="", tactic="")])
    notes = ground_analysis(a, r"conn to 45.77.12.9 from C:\Temp\a.exe")
    assert [i.malicious for i in a.iocs] == [True, True, True, False]
    assert a.iocs[3].confidence <= 0.1 and len(a.mitre_techniques) == 1 and len(notes) == 2
