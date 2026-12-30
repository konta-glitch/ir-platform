"""The main analysis used to show the model only the first 12,000 characters:
10 of 93 findings of a real case, and none of the medium ones."""
import json

import pytest

from app.config import get_settings
from app.detection import build_llm_context
from app.lm_client import ContextTooLongError
from app.local_analyzer import LocalAnalyzer, fit_text

ANSWER = json.dumps({"summary": "s", "severity": "low", "confidence_explanation": "why"})


def _context(count=90):
    findings = [{"id": f"F{i:04d}", "severity": "high" if i < 10 else "medium", "category": "c",
                 "mitre": "", "title": f"Finding {i}", "description": "d" * 600,
                 "artifact": "mft", "evidence": {"row_index": i}} for i in range(count)]
    return build_llm_context({
        "findings": findings, "total_findings": count, "critical_count": 0, "high_count": 10,
        "medium_count": count - 10, "statistics": {"mft_total_rows": 5},
        "coverage": {"not_scanned": [{"artifact": "amcache", "reason": "unreadable"}]}})


def _analyzer(fits, answers=None):
    """A model that takes at most `fits` characters."""
    analyzer, prompts = LocalAnalyzer(), []
    answers = iter(answers or [])

    async def llm(system, user, **kwargs):
        assert kwargs["allow_truncation"] is False
        prompts.append(user)
        if len(user) > fits:
            raise ContextTooLongError("context length exceeded")
        return next(answers, ANSWER)
    analyzer._call_llm = llm
    return analyzer, prompts


@pytest.mark.asyncio
async def test_model_sees_every_finding():
    analyzer, prompts = _analyzer(fits=10**6)
    result, _ = await analyzer.analyze(_context())
    assert len(prompts) == 1 and "[F0089]" in prompts[0]
    assert "NOT SHOWN" not in prompts[0] and result.confidence_explanation == "why"


@pytest.mark.asyncio
async def test_small_model_gets_whole_findings_and_the_report_says_so():
    analyzer, prompts = _analyzer(fits=20_000)
    result, _ = await analyzer.analyze(_context())
    last = prompts[-1]
    shown = last.count("\n[F0")
    assert 10 <= shown < 90 and last.count("d" * 600) == shown
    assert "amcache" in last                       # what was not examined is never cut
    assert f"{90 - shown} of 90 findings" in last
    assert f"{90 - shown} of 90 findings" in result.confidence_explanation


@pytest.mark.asyncio
async def test_no_room_for_an_answer_is_tried_once_more():
    analyzer, prompts = _analyzer(fits=10**6, answers=["", ANSWER])
    result, _ = await analyzer.analyze(_context())
    assert len(prompts) == 2 and len(prompts[1]) < len(prompts[0]) and result.summary == "s"
    analyzer, prompts = _analyzer(fits=10**6, answers=["", "", ANSWER])
    await analyzer.analyze(_context())
    assert len(prompts) == 2


@pytest.mark.asyncio
async def test_nothing_fits_is_an_error():
    analyzer, prompts = _analyzer(fits=10)
    with pytest.raises(ContextTooLongError):
        await analyzer.analyze(_context())
    assert len(prompts) < 8


def test_fit_text():
    assert fit_text("abc", 3) == ("abc", "")
    text, left_out = fit_text("line one\nline two\nline three", 20)
    assert text == "line one\nline two" and "of 28 characters" in left_out
    assert fit_text("x" * 50, 20)[0] == "x" * 20
    assert get_settings().llm_context_chars >= 100_000


@pytest.mark.asyncio
@pytest.mark.parametrize("streamed", [True, False])
async def test_client_reports_a_context_error(monkeypatch, streamed):
    import httpx
    from app import lm_client
    message = "The number of tokens to keep from the initial prompt is greater than the context length"

    def reply(request):
        if request.method == "GET":
            return httpx.Response(200, json={"data": []})
        if streamed:
            return httpx.Response(200, headers={"content-type": "text/event-stream"},
                                  text=f'data: {json.dumps({"error": {"message": message}})}\n\n')
        return httpx.Response(400, json={"error": {"message": message}})
    real = httpx.AsyncClient
    monkeypatch.setattr(lm_client.httpx, "AsyncClient",
                        lambda **k: real(transport=httpx.MockTransport(reply), **k))
    with pytest.raises(ContextTooLongError):
        await lm_client.LMStudioClient().chat([{"role": "user", "content": "x"}], allow_truncation=False)
