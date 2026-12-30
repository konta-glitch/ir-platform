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


# ── Overstated sentences (real answers of a local model) ──────────────────

SCRIPT = [{"id": "F0038", "tier": "LIKELY", "category": "malicious_script", "mitre": "T1567"},
          {"id": "F0025", "tier": "CONFIRMED", "category": "malware_signature", "mitre": "T1219"}]


@pytest.mark.parametrize("text", [
    "This is an incident involving confirmed data exfiltration of financial records.",
    "The script (qbo2026.ps1) exfiltrated QuickBooks history to a Telegram bot (F0038).",
    "Its active exfiltration of QBO credentials to a bot is clear [F0038].",
    "The attacker stole browser passwords.",
    "The browser history was sent to Telegram.",
    "The attack is confirmed by [F0038].",
    "It involved confirmed data exfiltration, but no finding proves that data left.",
    "The other questions are secondary to the confirmed financial theft.",
    # The hedge "designed" is about other scripts, not about the sending.
    "The activity includes exfiltrating browser history, passwords, and cookies to a Telegram "
    "bot, followed by the execution of scripts designed to remove competing tools.",
    "The script exfiltrates browser data to a bot.",
    "The intrusion led to data exfiltration.",
    "Data exfiltration to Telegram occurred.",
])
def test_overstated_sentences_are_found(text):
    from app.finding_gates import overclaims
    assert overclaims(text, SCRIPT)


@pytest.mark.parametrize("text", [
    "The script attempted to exfiltrate this data via a Telegram bot [F0038].",
    "The script is set up to send browser history to Telegram [F0038].",
    "It is not confirmed that data was sent.",
    "Network logs would be needed to confirm exfiltration.",
    "The ScreenConnect client is confirmed [F0025].",
    "Reset all credentials on this host.",
    "Reset the credentials used on the compromised host.",
    "The active exfiltration setup to Telegram shows intent.",
    "While the execution of the exfiltration script is confirmed, nothing shows its result.",
    "The use of Telegram indicates a clear intent to steal credentials.",
    "The attacker established persistence through ScreenConnect [F0038].",
    "Script execution is likely, despite the lack of confirmed network exfiltration.",
    "The attacker ran a script for exfiltrating browser history.",
    "Moderate confidence regarding the success of data exfiltration or credential theft, as logs "
    "only confirm scripts were set up to send data, not that data was successfully transmitted.",
    "Actual data exfiltration and credential theft remain unproven, as the logs only confirm the "
    "scripts were set up to perform these actions.",
    "The script is designed to collect passwords and cookies, exfiltrating them to a bot.",
    "The activity includes a data exfiltration script.",
    "There is no evidence of the script exfiltrating browser history.",
    "The activity likely includes exfiltrating browser history.",
])
def test_careful_sentences_are_left_alone(text):
    from app.finding_gates import overclaims
    assert overclaims(text, SCRIPT) == []


def test_proven_exfiltration_may_be_stated():
    from app.finding_gates import overclaims
    proof = [{"id": "F0001", "tier": "CONFIRMED", "category": "network", "mitre": "T1041"}]
    assert overclaims("Confirmed data exfiltration [F0001].", proof) == []


def test_overstated_sentence_is_labelled_not_removed():
    out = gate_narrative({"attack_narrative": "It ran. The attacker stole data. It ended."}, SCRIPT)
    assert out["attack_narrative"].startswith("It ran. The attacker stole data. [Overstated:")
    assert out["attack_narrative"].endswith("It ended.") and out["overstated_sentences"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("answer, accepted", [
    ("The script is set up to send data to a bot [F0038].", True),
    ("The script exfiltrated the data [F0038].", False),      # still wrong
    ("The script is set up to send data to a bot.", False),   # lost its citation
])
async def test_reworded_sentence_must_pass_the_same_check(answer, accepted):
    import json
    from app.local_analyzer import LocalAnalyzer
    analyzer = LocalAnalyzer.__new__(LocalAnalyzer)

    async def llm(*a, **k):
        return json.dumps({"corrections": [{"number": 1, "sentence": answer}]})
    analyzer._call_llm = llm
    old = "The script exfiltrated data to a bot [F0038]."
    out = await analyzer._correct_overclaims({"attack_narrative": old}, SCRIPT)
    assert out["attack_narrative"] == (answer if accepted else old)


@pytest.mark.asyncio
@pytest.mark.parametrize("answer, expected", [
    ("The script is set up to send browser data to a bot; sending is not proven.", None),
    ("The script exfiltrated browser data.", "[Overstated:"),   # still wrong
    (RuntimeError("model is gone"), "[Overstated:"),
])
async def test_summary_is_corrected_before_it_is_used_further(answer, expected):
    """The next passes, the cloud one included, get the corrected summary."""
    import json
    from app.local_analyzer import LocalAnalyzer
    from app.models import EscalationItem
    from app.services import EscalationService
    local, seen = LocalAnalyzer.__new__(LocalAnalyzer), []

    async def analyze(**_):
        return (AnalysisResult(summary="It ran. The activity includes exfiltrating browser data to a bot.",
                               severity=Severity.HIGH),
                [EscalationItem(question="q", category="general", context="", priority="low")])

    async def llm(*_, **__):
        if isinstance(answer, Exception):
            raise answer
        return json.dumps({"corrections": [{"number": 1, "sentence": answer}]})

    async def gaps(items, summary):
        seen.append(summary)
        return []
    local.analyze, local._call_llm, local.try_answer_gaps = analyze, llm, gaps
    analysis, _ = await EscalationService(None, local, None).run_three_pass(
        "d", "", "mixed", allow_cloud=False, cloud_threshold=0.7, findings=SCRIPT)
    assert analysis.summary.startswith("It ran. ") and seen == [analysis.summary]
    if expected:
        assert expected in analysis.summary
    else:
        assert analysis.summary == "It ran. " + answer
