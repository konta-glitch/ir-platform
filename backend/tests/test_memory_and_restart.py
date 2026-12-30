"""Lower memory use, and what the interface is told after a restart."""
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.collector import CollectorManager
from app.correlation_engine import CorrelationEngine
from app.coverage import limits_of
from app.row_store import SqliteRowSource, keep_only_cited, write_store

ROOT = Path(__file__).resolve().parents[2]


def test_only_cited_rows_stay_and_keep_their_number(tmp_path):
    data = {"a": [{"n": i} for i in range(10)], "b": [{"n": i} for i in range(5)],
            "empty": [], "_metadata": {"x": 1}}
    write_store(tmp_path / "r.sqlite", data)
    keep_only_cited(data, [
        {"artifact": "a", "evidence": {"row_index": 7, "places": [{"artifact": "b", "row_index": 2}]},
         "evidence_tier": {"corroborated_by": [{"artifact": "a", "row_index": 3}]}},
        {"artifact": "a", "evidence": {"row_index": 99}}, {"artifact": "gone", "evidence": "text"},
        {"artifact": "a", "evidence": {"row_index": None}}])
    assert {i: r for i, r in enumerate(data["a"]) if r} == {3: {"n": 3}, 7: {"n": 7}}
    assert [i for i, r in enumerate(data["b"]) if r] == [2] and len(data["b"]) == 5
    assert data["_metadata"] == {"x": 1} and data["empty"] == []
    assert SqliteRowSource(tmp_path / "r.sqlite").names() == {"a": 10, "b": 5, "empty": 0}


def test_the_reviewer_reads_the_same_evidence_afterwards():
    from app.adversarial_review import _evidence_text
    data = {"a": [{"n": i} for i in range(9)], "b": [{"m": i} for i in range(9)]}
    finding = {"id": "F1", "artifact": "a", "evidence": {"row_index": 4}, "evidence_tier": {
        "corroborated_by": [{"artifact": "b", "row_index": 8, "class": "x"}]}}
    before = _evidence_text(finding, data)
    keep_only_cited(data, [finding])
    assert _evidence_text(finding, data) == before and '{"m": 8}' in before


def test_velociraptor_results_are_read_line_by_line(tmp_path):
    path = tmp_path / "c.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("collection_context.json", "{}")
        z.writestr("results/Good.json",
                   "\ufeff" + '{"p": "žaba\u2028x"}\r\n\n[{"p": 2}, {"p": 3}]\nnot json\n{"p": 4}')
        z.writestr("results/Broken.json", b'{"p": "\xff\xfe"}\n')
        z.writestr("results/Empty.json", "\n \n")
    data = CollectorManager()._process_upload_sync(path)["data"]
    assert [r["p"] for r in data["Good"]] == ["žaba\u2028x", 2, 3, 4]
    assert {r["_source_file"] for r in data["Good"]} == {"results/Good.json"}
    assert data["Broken"][0]["p"] == "\ufffd\ufffd" and "Empty" not in data
    assert [(x["artifact"], x["reason"]) for x in limits_of(data)] == [
        ("Good", "1 lines were not valid JSON")]


def test_timeline_burst_around_a_finding():
    at = "2026-01-01T10:0{}:00"
    data = {"Pslist": [{"Name": "svchost.exe", "CreateTime": at.format(0)},
                       {"Name": r"C:\x\evil.exe", "CreateTime": at.format(1)},
                       {"Name": "b.exe", "CreateTime": at.format(2)}],
            "Services": [{"Name": "svc", "CreateTime": at.format(3)}, {"Name": "none"}]}
    out = CorrelationEngine()._build_timeline(data, [{"artifact": "Pslist",
                                                      "evidence": {"row_index": 1}}])
    assert out["timeline_event_count"] == 4
    assert out["timeline"][1] == {"time": "2026-01-01T10:01:00", "artifact": "Pslist",
                                  "description": "Process: evil.exe"}
    (burst,) = out["timeline_clusters"]
    assert burst["event_count"] == 4 and burst["has_finding"]
    assert [(e["description"], e["is_finding"]) for e in burst["events"]] == [
        ("Process: evil.exe", True), ("Process: b.exe", False), ("Service: svc", False)]
    # Nothing suspicious in it: no burst.
    assert CorrelationEngine()._build_timeline(data, [])["timeline_clusters"] == []


def test_a_job_lost_in_a_restart_is_reported_as_over(monkeypatch):
    import app.main as main

    async def now(_):
        return None
    monkeypatch.setattr(main.asyncio, "sleep", now)
    client = TestClient(main.app)
    assert client.get("/api/jobs/gone/status").status_code == 404
    last = [line for line in client.get("/api/jobs/gone/progress").text.splitlines()
            if line.startswith("data: ")][-1]
    message = json.loads(last[6:])
    assert message["done"] and message["lost"] and message["error"]


def test_docker_can_see_the_backend_die():
    if not (ROOT / "docker-compose.yml").exists():
        pytest.skip("only the backend folder is here")
    import yaml
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    assert compose["services"]["backend"]["restart"] == "unless-stopped"
    last = (ROOT / "backend/entrypoint.sh").read_text().strip().splitlines()[-1]
    assert last.startswith("exec uvicorn") and "--reload" not in last
