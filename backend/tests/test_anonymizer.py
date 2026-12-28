"""Nothing identifying leaves the host, and everything can be restored."""
import json
from types import SimpleNamespace

import pytest

import app.anonymizer as mod
from app.anonymizer import AnonymizationIncomplete, Anonymizer
from app.models import AnalysisResult, EscalationItem, Severity
from app.services import EscalationService

NAMES = {"Contoso Finance": "organization", "Contoso": "organization",
         "Petar Petrovic": "person_name"}


class FakeLM:
    def __init__(self, reply=None, fail=0):
        self.reply, self.fail, self.calls = reply, fail, []

    async def chat(self, messages, **kw):
        self.calls.append(kw)
        if len(self.calls) <= self.fail:
            raise RuntimeError("LM Studio down")
        if self.reply is not None:
            return self.reply
        text = messages[0]["content"].split("---", 1)[1]
        return "<think>hm [x]</think>" + json.dumps(
            [{"original": n, "category": c} for n, c in NAMES.items() if n in text])


@pytest.fixture
def lm(monkeypatch):
    def use(client):
        monkeypatch.setattr(mod, "get_lm_client", lambda: client)
        return client
    return use


@pytest.mark.asyncio
@pytest.mark.parametrize("text", [
    "Beacon from 192.168.5.20 (also 10.0.0.1) to 45.77.12.9",
    "Contoso Finance and Contoso, user Petar Petrovic on 10.1.2.3 and 10.1.2.30, net 10.1.2.0/24",
    " ".join(f"45.77.{i // 200}.{i % 200}" for i in range(600)),
    r"C:\Users\petar\a.exe \\FS01\Data\x CONTOSO\petar petar@contoso.com PC-ANA01 dc.contoso.local",
    "S-1-5-21-1234567890-1234567890-1234567890-1001 on 00:1A:2B:3C:4D:5E",
])
async def test_round_trip(lm, text):
    lm(FakeLM())
    an = Anonymizer()
    r = await an.anonymize(text)
    assert r.complete
    for m in r.mappings:
        assert m.original not in r.anonymized_text
    assert len({m.anonymized for m in r.mappings}) == len(r.mappings)
    assert an.deanonymize(r.anonymized_text, r.mappings) == text


@pytest.mark.asyncio
async def test_public_identifiers_survive(lm):
    lm(FakeLM())
    text = "T1059 in F0001 and FQ0003, KB5005565, SHA256"
    assert (await Anonymizer().anonymize(text)).anonymized_text == text


@pytest.mark.asyncio
async def test_whole_text_goes_through_the_llm(lm):
    client = lm(FakeLM())
    r = await Anonymizer().anonymize("x " * 9000 + "Petar Petrovic")
    assert "Petar" not in r.anonymized_text and len(client.calls) > 3
    assert all(c["allow_truncation"] is False for c in client.calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("client", [FakeLM(fail=99), FakeLM(reply=""), FakeLM(reply="Sorry, I can't")])
async def test_failed_llm_pass_is_not_complete(lm, client):
    lm(client)
    r = await Anonymizer().anonymize("Petar Petrovic")
    assert r.complete is False and r.warnings


@pytest.mark.asyncio
async def test_one_failure_is_retried(lm):
    lm(FakeLM(fail=1))
    assert (await Anonymizer().anonymize("Petar Petrovic")).complete


@pytest.mark.asyncio
async def test_regex_only_is_not_complete():
    assert (await Anonymizer().anonymize("x", use_llm=False)).complete is False


def _service(sent):
    async def analyze(**_):
        return (AnalysisResult(summary="Petar Petrovic", severity=Severity.HIGH, overall_confidence=0.1),
                [EscalationItem(question="Who is 192.168.5.20?", context="Contoso", priority="high")])

    async def try_answer(gaps, _):
        return gaps

    async def escalate(items, incident_summary):
        sent.append((incident_summary, [(i.question, i.context) for i in items]))
        for i in items:
            i.cloud_answer, i.resolved_by_cloud = f"About {i.question}", True
        return items
    return EscalationService(Anonymizer(), SimpleNamespace(analyze=analyze, try_answer_gaps=try_answer),
                             SimpleNamespace(escalate=escalate))


async def _run(service):
    return await service.run_three_pass("d", "", "mixed", allow_cloud=True, cloud_threshold=0.7)


@pytest.mark.asyncio
async def test_nothing_is_sent_when_the_local_model_is_down(lm):
    lm(FakeLM(fail=99))
    sent = []
    _, esc = await _run(_service(sent))
    assert sent == [] and esc.sent_to_cloud == 0
    assert esc.blocked_reason and len(esc.items) == 1


@pytest.mark.asyncio
async def test_cloud_sees_placeholders_and_analyst_sees_originals(lm):
    lm(FakeLM())
    sent = []
    analysis, esc = await _run(_service(sent))
    wire = json.dumps(sent)
    assert not any(x in wire for x in ("Petar", "Contoso", "192.168.5.20"))
    assert "192.168.5.20" in analysis.cloud_enrichments[0]
    assert esc.items[0].question == "Who is 192.168.5.20?"


@pytest.mark.asyncio
async def test_mismatched_parts_never_fall_back_to_the_original(lm):
    lm(FakeLM())
    svc = _service([])

    async def lossy(_):
        return SimpleNamespace(complete=True, warnings=[], anonymized_text="one part", mappings=[])
    svc._anon.anonymize = lossy
    with pytest.raises(AnonymizationIncomplete):
        await svc._anonymize_for_cloud([EscalationItem(question="q")], "s")
