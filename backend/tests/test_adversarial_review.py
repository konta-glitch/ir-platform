"""The reviewer can lower a finding, within limits, and never delete one."""
import json

import pytest

from app.adversarial_review import review_findings

DATA = {"processes": [{"path": r"C:\Users\Public\evil.exe", "Signer": "Contoso IT Department"}]}


def _finding(i=1, sev="critical", tier="LIKELY"):
    return {"id": f"F{i:04d}", "severity": sev, "tier": tier, "title": "t", "description": "d",
            "artifact": "processes", "evidence": {"row_index": 0}, "score": 1}


async def _review(findings, reply, **kw):
    async def ask(system, user):
        if isinstance(reply, Exception):
            raise reply
        return json.dumps(reply(user) if callable(reply) else reply)
    return await review_findings(findings, DATA, ask, json.loads, **kw)


def _one(**item):
    return {"reviews": [{"finding_id": "F0001", **item}]}


@pytest.mark.asyncio
@pytest.mark.parametrize("before,item,after", [
    ("LIKELY", {"verdict": "SUPPORTED"}, "LIKELY"),
    ("SUSPECTED", {"verdict": "SUPPORTED"}, "SUSPECTED"),
    ("CONFIRMED", {"verdict": "UNVERIFIABLE"}, "LIKELY"),
    ("SUSPECTED", {"verdict": "UNVERIFIABLE"}, "SUSPECTED"),
    ("LIKELY", {"verdict": "CONTRADICTED", "quote": "Contoso IT Department"}, "UNCONFIRMED"),
    ("CONFIRMED", {"verdict": "CONTRADICTED", "quote": "Contoso IT Department"}, "SUSPECTED"),
    ("LIKELY", {"verdict": "CONTRADICTED", "quote": "signed by Microsoft"}, "SUSPECTED"),
    ("LIKELY", {"verdict": "CONTRADICTED"}, "SUSPECTED"),
    ("LIKELY", {"verdict": "whatever"}, "LIKELY")])
async def test_effect_on_the_tier(before, item, after):
    f = _finding(tier=before)
    await _review([f], _one(**item))
    assert f["tier"] == after and f["severity"] == "critical"


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [RuntimeError("down"), {}, {"reviews": []}, [1]])
async def test_model_failure_changes_nothing_and_is_reported(reply):
    f = _finding()
    s = await _review([f], reply)
    assert f["tier"] == "LIKELY" and f["review"]["status"] == "not_reviewed"
    assert s["reviewed"] == 0 and s["not_reviewed"] == 1


@pytest.mark.asyncio
async def test_limit_order_and_scope():
    fs = [_finding(1, "high"), _finding(2, "critical"), _finding(3, "medium"), _finding(4, "high")]
    s = await _review(fs, lambda user: {"reviews": [
        {"finding_id": f["id"], "verdict": "SUPPORTED"} for f in fs if f["id"] in user]},
        max_findings=2, batch_size=1)
    assert fs[1]["review"]["status"] == "reviewed" and "review" not in fs[2]
    assert "limit" in fs[3]["review"]["reason"]
    assert (s["eligible"], s["reviewed"], s["not_reviewed"]) == (3, 2, 1)


@pytest.mark.asyncio
async def test_nothing_to_review():
    assert (await _review([_finding(sev="low")], RuntimeError()))["eligible"] == 0
