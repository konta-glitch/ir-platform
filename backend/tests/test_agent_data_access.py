"""The agent must see every row, and must know when it does not."""
import json

import pytest

from app.coverage import note_limit
from app.investigation_agent import InvestigationTools, render_tool_result
from app.row_store import MemoryRowSource, SqliteRowSource, store_path, write_store
from app.services import AgentService


def _data(n=6000, bad=5500):
    rows = [{"cmd": f"svchost {i}", "EventID": 4688} for i in range(n)]
    rows[bad]["cmd"] = r"C:\Users\Public\evil-beacon.exe -enc"
    return {"evtx_Security": rows}


@pytest.fixture(params=["memory", "sqlite"])
def source(request, tmp_path):
    if request.param == "memory":
        return MemoryRowSource(_data())
    return SqliteRowSource(write_store(tmp_path / "x.sqlite", _data()))


def test_finds_row_beyond_the_old_5000_cut(source):
    hit = InvestigationTools(source, {}, {}).search("evil-beacon")
    assert hit["total_hits"] == 1
    assert hit["results"][0]["row_index"] == 5500
    assert hit["rows_searched"] == 6000 and hit["complete"] is True


@pytest.mark.parametrize("query", [r"C:\Users\Public", r"c:\\users\\public", "Public\\evil"])
def test_windows_paths_are_searchable(source, query):
    assert InvestigationTools(source, {}, {}).search(query)["total_hits"] == 1


def test_hit_count_is_exact_when_results_are_limited(source):
    r = InvestigationTools(source, {}, {}).search("svchost", max_results=3)
    assert r["total_hits"] == 5999 and r["returned"] == 3


def test_rows_across_chunk_borders(source):
    rows = source.rows("evtx_Security", 498, 5)
    assert [r["cmd"] for r in rows] == [f"svchost {i}" for i in range(498, 503)]


def test_match_far_into_a_long_row_is_shown():
    src = MemoryRowSource({"a": [{"x": "A" * 5000 + "needle-here"}]})
    assert "needle-here" in src.scan("needle-here")["hits"][0]["data"]


def test_missing_data_is_declared():
    data = _data()
    note_limit(data, "evtx_System", "could not be read")
    tools = InvestigationTools(data, {}, {})
    r = tools.search("nothing-like-this")
    assert r["total_hits"] == 0 and r["complete"] is False and "warning" in r
    assert tools.check_frequency("nothing-like-this")["complete"] is False
    assert "evtx_System: could not be read" in tools.list_artifacts()["missing_data"]


def test_incidents_from_older_versions_say_they_are_cut():
    old = AgentService.cap_structured_data(_data())
    r = InvestigationTools(old, {}, {}).search("evil-beacon")
    assert r["total_hits"] == 0 and r["complete"] is False


def test_finding_count_is_exact():
    det = {"findings": [{"id": f"F{i:04d}", "severity": "high"} for i in range(80)]}
    r = InvestigationTools({}, det, {}).get_findings(severity="high")
    assert (r["total_matching"], r["returned"]) == (80, 20)


def test_timeline_lookup_by_time():
    corr = {"timeline": [{"time": f"2026-06-07T10:{m:02d}:00", "description": str(m)}
                         for m in range(60)], "timeline_event_count": 500}
    r = InvestigationTools({}, {}, corr).get_timeline(around="2026-06-07 10:30", window_events=4)
    assert "30" in [e["description"] for e in r["events"]]
    assert r["complete"] is False   # 60 of 500 events


def test_long_result_stays_valid_json_and_says_so():
    text = render_tool_result({"results": [{"d": "x" * 200} for _ in range(100)]}, 4000)
    r = json.loads(text)
    assert len(text) <= 4000 and 0 < len(r["results"]) < 100
    assert "of 100 results" in r["output_shortened"]
    assert json.loads(render_tool_result({"rows": [{"d": "y" * 9000}]}, 1000))["output_shortened"]


def test_store_path_cannot_escape(tmp_path):
    assert store_path(tmp_path, "../../etc/passwd").parent == tmp_path / "agent_rows"


def test_broken_unicode_does_not_lose_rows(tmp_path):
    src = SqliteRowSource(write_store(tmp_path / "u.sqlite", {"a": [{"n": "\ud800x"}, {"n": "ok"}]}))
    assert src.scan("ok")["total_hits"] == 1 and len(src.rows("a", 0, 9)) == 2


@pytest.mark.asyncio
async def test_service_keeps_all_rows_and_deletes_them(tmp_path):
    class DB:
        def save_agent_data(self, *a): ...
        def get_agent_data(self, *a): return None
    svc = AgentService(None, DB())
    svc._rows_dir = tmp_path
    blob = {"structured_data": await svc.save_rows("inc1", _data())}
    assert blob["structured_data"] == {}
    assert svc._rows("inc1", blob).names() == {"evtx_Security": 6000}
    svc.evict("inc1")
    assert not store_path(tmp_path, "inc1").exists()
