"""One collection through the real API, with a scripted language model."""
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

BAD = r"C:\Users\Public\evil.exe"
XSS = "<img src=x onerror=alert(1)>"


@pytest.fixture
def client(tmp_path, monkeypatch):
    import app.main as main
    from app.evidence_store import EvidenceStore
    monkeypatch.setattr(main, "evidence_store", EvidenceStore(tmp_path))
    monkeypatch.setattr(main.orchestrator.agent, "_rows_dir", tmp_path)
    # Outside the container /app may not be writable (as in CI).
    monkeypatch.setattr(main.orchestrator.sigma, "rules_dir", tmp_path / "sigma")
    prompts = []

    async def llm(system, user, **_):
        prompts.append((system, user))
        if "skeptical" in system:
            ids = [w for w in user.split() if w[:1] in "FSCP" and w[-4:].isdigit()]
            return json.dumps({"reviews": [{"finding_id": i, "verdict": "SUPPORTED",
                                            "reason": "fits"} for i in ids]})
        if "attack_narrative" in system:
            return json.dumps({"attack_narrative": "See [F0001] and [F9999].",
                               "key_findings": [{"finding_id": "F9999", "why_it_matters": "x"}],
                               "likely_false_positives": [], "confidence": 0.9})
        if "FINAL attack" in system:
            return "See [F0001]."
        return json.dumps({"summary": "s", "severity": "high", "overall_confidence": 0.9,
                           "iocs": [{"type": "domain", "value": "invented.example",
                                     "malicious": True, "confidence": 0.99}]})
    monkeypatch.setattr(main.orchestrator.local, "_call_llm", llm)
    # Without `with`, startup (which looks for LM Studio) does not run.
    c = TestClient(main.app)
    c.prompts = prompts
    return c


def _collection(tmp_path):
    path = tmp_path / "case.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("userassist.json", json.dumps([{"path": BAD, "run_count": 2}]))
        z.writestr("bam_dam.json", json.dumps([{"executable": BAD}]))
        z.writestr("autoruns.json", json.dumps([{"name": XSS, "path": BAD, "value": BAD + " " + XSS}]))
        z.writestr("processes.json", json.dumps([{"name": f"p{i}"} for i in range(5200)]
                                                + [{"name": "needle-5200"}]))
        z.writestr("broken.json", "{")
    return path


def test_upload_to_report(client, tmp_path):
    import app.main as main
    with open(_collection(tmp_path), "rb") as fh:
        r = client.post("/api/collector/upload", files={"file": ("../../case.zip", fh)},
                        data={"allow_cloud": "false"}).json()
    assert r["status"] == "analyzed", r
    inc = r["incident_id"]
    rep = client.get(f"/api/incidents/{inc}/report").json()

    assert rep["evidence_integrity"]["original_name"] == "case.zip"
    assert client.get(f"/api/incidents/{inc}/evidence/verify").json()["status"] == "unchanged"
    assert rep["coverage"]["complete"] is False
    assert any(a["artifact"] == "broken.json" for a in rep["coverage"]["not_scanned"])
    assert all(f["tier"] for f in rep["detection_findings"])
    assert rep["executive_summary"]["evidence_tiers"]["CONFIRMED"] >= 1
    invented = next(i for i in rep["iocs"] if i["value"] == "invented.example")
    assert invented["malicious"] is False and rep["ungrounded_llm_output"]
    assert rep["attack_narrative"]["key_findings"] == []
    assert rep["attack_narrative"]["invented_ids"] == ["F9999"]

    md = client.get(f"/api/incidents/{inc}/report/download").text
    for heading in ("## Evidence Integrity", "Evidence strength", "Not complete"):
        assert heading in md
    assert "no sampling, no caps" not in md
    html = client.get(f"/api/incidents/{inc}/report/html")
    assert f"IR-{inc}-report.html" in html.headers["content-disposition"]
    page = html.text
    assert XSS not in page and "${esc(f.title)}" in page

    source = main.orchestrator.agent._rows(inc, main.orchestrator.agent._data[inc])
    assert source.scan("needle-5200")["total_hits"] == 1
    assert client.delete(f"/api/incidents/{inc}").status_code == 200


def test_incident_is_listed_while_the_model_still_works(client, tmp_path, monkeypatch):
    import app.main as main
    seen = []

    async def llm(system, user, **_):
        seen.append(client.get("/api/incidents").json()["incidents"][0])
        rep = client.get(f"/api/incidents/{seen[-1]['id']}/report").json()
        assert rep["detection_findings"] and rep["analysis_state"] == "running"
        raise ConnectionError("LM Studio is gone")
    monkeypatch.setattr(main.orchestrator.local, "_call_llm", llm)
    with open(_collection(tmp_path), "rb") as fh:
        r = client.post("/api/collector/upload", files={"file": ("case.zip", fh)},
                        data={"allow_cloud": "false"})
    assert seen and seen[0]["analysis_state"] == "running"
    first = client.get("/api/incidents").json()["incidents"][0]
    assert first["id"] == seen[0]["id"] and "raw_artifacts" not in first
    assert first["analysis_state"] in ("failed", "complete")
    assert (r.status_code == 500) == (first["analysis_state"] == "failed")
    md = client.get(f"/api/incidents/{first['id']}/report/download").text
    if first["analysis_state"] == "failed":
        assert "**Not complete.**" in md and "LM Studio is gone" in md
    assert client.get(f"/api/incidents/{first['id']}/chain").json()["nodes"]


def test_image_upload_never_overwrites(client):
    from pathlib import Path
    images = Path("/app/images")
    try:
        images.mkdir(parents=True, exist_ok=True)
        (images / ".probe").touch()
        (images / ".probe").unlink()
    except OSError:
        pytest.skip("/app/images is not writable here")
    target = images / "ir-test-image.dd"
    try:
        first = client.post("/api/images/upload", files={"file": ("../ir-test-image.dd", b"one")})
        assert first.status_code == 200
        assert client.post("/api/images/upload",
                           files={"file": ("ir-test-image.dd", b"two")}).status_code == 409
        assert target.read_bytes() == b"one"
    finally:
        target.unlink(missing_ok=True)
