"""Defects found by running the platform on a real collection (2026-12-28)."""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.adversarial_review import read_reviews, review_findings
from app.anonymizer import Anonymizer, _Session
from app.confidence_tiers import evidence_class
from app.detection.event_sources import from_expected_log
from app.detection_engine import DetectionEngine
from app.finding_gates import ground_analysis, timeline_from_findings
from app.lm_client import LMStudioClient, is_looping
from app.local_analyzer import LocalAnalyzer
from app.models import IOC, AnalysisResult, Incident
from app.services import IncidentService


# ── The model gets stuck / breaks its JSON ───────────────────────────────

# The reply that cost a real review: evidence quoted with bare quotation marks.
BROKEN_REPLY = '''{
  "reviews": [
    {
      "finding_id": "F0031",
      "verdict": "CONTRADICTED",
      "innocent_explanation": "Could be user errors.",
      "reason": "Only three samples of Event 4625, not 19.",
      "quote": "samples": [{"row_index": 3146, "event_id": 4625, "data": "..."}]",
      "check_next": "What is the total number of failed logons?"
    },
    {
      "finding_id": "S0025",
      "verdict": "UNVERIFIABLE",
      "innocent_explanation": "Routine maintenance.",
      "reason": "No context.",
      "quote": "",
      "check_next": "Is it tied to a user?"
    }
  ]
}'''


def test_review_with_unescaped_quotes_is_read():
    parse = LocalAnalyzer.__new__(LocalAnalyzer)._parse_json
    items = read_reviews(BROKEN_REPLY, parse)
    assert [(i["finding_id"], i["verdict"]) for i in items] == [
        ("F0031", "CONTRADICTED"), ("S0025", "UNVERIFIABLE")]
    assert items[0]["reason"] == "Only three samples of Event 4625, not 19."
    assert items[0]["quote"].startswith('samples": [{"row_index": 3146')
    assert items[1]["check_next"] == "Is it tied to a user?"
    good = json.dumps({"reviews": [{"finding_id": "F1", "verdict": "SUPPORTED",
                                    "reason": 'says "hi"'}]})
    assert read_reviews("<think>{x}</think>```json\n" + good + "\n```", parse)[0]["reason"] == 'says "hi"'
    assert read_reviews("no idea", parse) == []


@pytest.mark.asyncio
async def test_review_stops_at_the_time_limit():
    findings = [{"id": f"F000{i}", "severity": "high", "title": "t", "tier": "LIKELY",
                 "evidence": {}, "artifact": "x"} for i in range(4)]

    async def ask(system, user):
        await asyncio.sleep(30)

    out = await asyncio.wait_for(review_findings(
        findings, {}, ask, json.loads, batch_size=1, time_limit=0.2), 5)
    assert out["not_reviewed"] == 4
    assert all("time limit" in f["review"]["reason"] for f in findings)
    assert all(f["tier"] == "LIKELY" for f in findings)


def test_loop_detector():
    assert is_looping("reasoning " + "4" * 700)
    assert is_looping("x" * 50 + "I should check again. " * 60)
    assert not is_looping("4" * 300)
    assert not is_looping(" ".join(f"row {i}: value {i * 7}" for i in range(200)))


@pytest.fixture
def lm_server(monkeypatch):
    """A tiny server that streams like LM Studio. Behaviour is set per request."""
    state = {"script": [], "requests": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def do_GET(self):
            self._json(200, {"data": [{"id": "m"}]})

        def _json(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state["requests"].append(body)
            step = state["script"].pop(0)
            if "json" in step:
                return self._json(step.get("code", 200), step["json"])
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                for field, piece in step["stream"]:
                    chunk = {"choices": [{"delta": {field: piece}, "finish_reason": None}]}
                    self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                self.wfile.write(b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n')
                self.wfile.write(b"data: [DONE]\n\n")
            except (BrokenPipeError, ConnectionResetError):
                state["cut"] = True

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    client = LMStudioClient()
    client._host = f"http://127.0.0.1:{server.server_port}"
    yield client, state
    server.shutdown()


ASK = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]


@pytest.mark.asyncio
async def test_stream_is_joined(lm_server):
    client, state = lm_server
    state["script"] = [{"stream": [("reasoning_content", "hm"), ("content", '{"a"'),
                                   ("content", ": \u0161}")]}]
    assert await client.chat(ASK) == '{"a": \u0161}'
    assert state["requests"][0]["stream"] is True


@pytest.mark.asyncio
async def test_stuck_model_is_stopped_and_retried_once(lm_server):
    client, state = lm_server
    stuck = {"stream": [("reasoning_content", "4" * 20)] * 200_000}
    state["script"] = [stuck, {"stream": [("content", "ok")]}]
    assert await client.chat(ASK, temperature=0.1) == "ok"
    assert state["requests"][1]["temperature"] >= 0.4
    state["script"] = [stuck, stuck]
    assert await client.chat(ASK) == ""
    assert not state["script"]


@pytest.mark.asyncio
async def test_server_that_does_not_stream_and_errors(lm_server):
    client, state = lm_server
    plain = {"choices": [{"message": {"content": "plain"}, "finish_reason": "stop"}]}
    state["script"] = [
        {"code": 400, "json": {"error": {"message": "context length exceeded"}}},
        {"json": plain}]
    assert await client.chat(ASK) == "plain"
    assert len(state["requests"]) == 2


# ── Event ids need their log ─────────────────────────────────────────────

def _event(eid, provider, channel, **extra):
    return {"event_id": eid, "EventID": str(eid), "provider": provider, "channel": channel,
            "timestamp": "2026-04-13 12:50:36.574239+00:00", **extra}


def test_event_id_from_another_log_is_not_a_logon_failure():
    other = [_event(4625, "Microsoft-Windows-EventSystem", "Application") for _ in range(19)]
    real = [_event(4625, "Microsoft-Windows-Security-Auditing", "Security") for _ in range(19)]
    titles = lambda key, rows: [f["title"] for f in DetectionEngine().analyze({key: rows})["findings"]]
    assert not any("brute-force" in t for t in titles("evtx_Application", other))
    assert any("brute-force" in t for t in titles("evtx_Security", real))
    assert evidence_class("evtx_Application", other[0]) == "event"
    assert evidence_class("evtx_Security", real[0]) == "logon_event"
    assert from_expected_log(4625, {"event_id": 4625})          # nothing to judge by
    assert not from_expected_log(4688, _event(4688, "Microsoft-Windows-Security-SPP", "Application"))
    assert from_expected_log(7045, _event(7045, "Service Control Manager", "System"))


def test_shared_attribute_objects_are_resolved_per_record():
    from app.collector import _evtx_record_to_dict

    class BxmlSub:
        value = None
        def get(self): return self.value
        def __str__(self): return str(self.value)

    pid = BxmlSub()
    rows = []
    for value in (11, 22):
        pid.value = value
        rows.append(_evtx_record_to_dict({"EventID": 1, "Execution_ProcessID": pid}))
    assert [r["Execution_ProcessID"] for r in rows] == [11, 22]


# ── Other false or misleading output ─────────────────────────────────────

def test_forward_slash_user_paths_are_anonymized():
    source = "uploads/auto/C:/Users/jdoe/AppData/x.exe"
    text = Anonymizer()._regex_pass(source, _Session(source))
    assert "jdoe" not in text and text.endswith("/AppData/x.exe")


def test_folder_is_not_a_rare_executable():
    from app.correlation_engine import CorrelationEngine
    base = "c:\\users\\bob\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\odd"
    rows = [{"Name": "a", "Path": base}, {"Name": "b.exe", "Path": base + "\\b.exe"}]
    out = CorrelationEngine().correlate({"PrefetchBinaries_Executables": rows}, [])
    paths = [f["evidence"]["path"] for f in out["new_findings"] if f["category"] == "frequency_outlier"
             and f["evidence"].get("path")]
    assert paths == [base + "\\b.exe"]


def test_timeline_uses_only_times_from_the_evidence():
    findings = [
        {"id": "F0031", "severity": "high", "title": "Brute force", "artifact": "evtx_Security",
         "evidence": {"attempt_count": 19, "samples": [
             {"timestamp": "2026-04-17 11:50:32+00:00"}, {"timestamp": "2026-04-13 12:50:36+00:00"}]}},
        {"id": "F0018", "severity": "critical", "title": "YARA", "artifact": "yara_matches", "evidence": {}},
        {"id": "S0025", "severity": "high", "title": "Sigma", "artifact": "evtx_PS",
         "evidence": {"row_index": 0}},
        {"id": "F0002", "severity": "low", "title": "x", "evidence": {"timestamp": "2026-01-01 00:00:00"}},
    ]
    got = timeline_from_findings(findings, {"evtx_PS": [_event(4103, "PowerShell", "PS")]})
    assert [(t.timestamp, t.event) for t in got] == [
        ("2026-04-13 12:50:36", "Brute force"), ("2026-04-13 12:50:36", "Sigma")]


def test_llm_ioc_is_not_surer_than_its_evidence():
    findings = [{"id": "F1", "tier": "SUSPECTED", "title": "RMM", "evidence": {"path": r"C:\x\elev_win.exe"}},
                {"id": "F2", "tier": "LIKELY", "title": "YARA", "evidence": {"path": "C:/a/slack.exe"}}]
    ioc = lambda v, c: IOC(type="filename", value=v, confidence=c, malicious=True)
    a = AnalysisResult(summary="", severity="high",
                       iocs=[ioc("elev_win.exe", .6), ioc("slack.exe", .9), ioc("Slack.exe", .5)])
    ground_analysis(a, "elev_win.exe slack.exe", findings)
    assert [(i.value, i.confidence, i.malicious) for i in a.iocs] == [
        ("elev_win.exe", .4, False), ("slack.exe", .75, True)]


def test_several_remote_access_tools_are_one_finding():
    paths = [r"C:\ProgramData\JWrapper-Remote Access\elev_win.exe",
             r"C:\Program Files (x86)\ScreenConnect Client (1)\ScreenConnect.ClientService.exe",
             r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe"]
    run = lambda ps: [f for f in DetectionEngine().analyze(
        {"processes": [{"name": p.rsplit("\\", 1)[-1], "path": p, "cmdline": p, "pid": i + 10}
                       for i, p in enumerate(ps)]})["findings"] if "Several remote" in f["title"]]
    hit, = run(paths)
    assert hit["evidence"]["tools"] == ["AnyDesk", "ScreenConnect", "SimpleHelp"]
    assert "CVE-2024-57727" in hit["description"] and hit["severity"] == "high"
    assert run(paths[:1]) == []


# ── Incident list and early save ─────────────────────────────────────────

class _DB:
    def __init__(self): self.saved = {}
    def list_incidents(self): return list(self.saved.values())
    def save_incident(self, incident_id, incident_json, **_): self.saved[incident_id] = json.loads(json.dumps(incident_json, default=str))


def test_new_incident_is_first_and_interrupted_run_is_marked():
    db = _DB()
    service = IncidentService(db)
    for name in ("old", "new"):
        service.create(Incident(id=name, title="same title", raw_artifacts={"analysis_state": "running"}))
    assert [i.id for i in service.list_all()] == ["new", "old"]
    service.get("new").finding_triage = {"F1": {"verdict": "benign"}}
    service.create(Incident(id="new", title="same title", raw_artifacts={"analysis_state": "complete"}))
    assert service.get("new").finding_triage == {"F1": {"verdict": "benign"}}
    states = {i.id: i.raw_artifacts["analysis_state"] for i in IncidentService(db).list_all()}
    assert states == {"new": "complete", "old": "interrupted"}


# ── Investigation chain ──────────────────────────────────────────────────

def _chain_incident():
    findings = [
        {"id": "F0001", "severity": "high", "title": "Tool", "artifact": "prefetch", "tier": "LIKELY",
         "evidence": {}, "evidence_tier": {"corroborated_by": [{"artifact": "bam", "row_index": 1}]},
         "review": {"status": "reviewed", "verdict": "SUPPORTED", "reason": "ok"}},
        {"id": "F0002", "severity": "high", "title": "Other", "artifact": "yara", "evidence": {},
         "review": {"status": "not_reviewed", "reason": "the time limit was reached"}},
        {"id": "F0003", "severity": "high", "title": "Both", "artifact": "correlated",
         "evidence": {"finding_ids": ["F0001", "F0002", "F9999"]}},
        *[{"id": f"F{i}", "severity": "low", "title": "x", "artifact": "mft", "evidence": {}}
          for i in range(1000, 1060)]]
    return Incident(id="i", title="Case", raw_artifacts={
        "detection_findings": findings,
        "investigation": {"steps": [
            {"action": "inspect_finding", "args": {"finding_id": "F1059"}, "thought": "look"},
            {"action": "conclude_refused", "args": {}, "result_summary": "cite ids"},
            {"action": "conclude"}],
            "verdict": {"compromised": None, "confidence": 0.2, "key_evidence": [{"finding_id": "F0001"}]}}})


def test_chain_links_evidence_to_conclusion():
    from app.investigation_chain import build_chain
    chain = build_chain(_chain_incident())
    ids = {n["id"] for n in chain["nodes"]}
    links = {(e["source"], e["target"], e["kind"]) for e in chain["edges"]}
    assert {("evidence", "src:prefetch", "contains"), ("src:prefetch", "F0001", "found_in"),
            ("src:bam", "F0001", "corroborates"), ("F0002", "F0003", "combines"),
            ("F0001", "rev:F0001", "reviewed"), ("F0002", "rev-none:0", "reviewed"),
            ("F1059", "step:0", "examined"), ("step:0", "step:1", "next"),
            ("F0001", "agent-verdict", "supports")} <= links
    assert all(a in ids and b in ids for a, b, _ in links)
    assert "F9999" not in ids and "src:correlated" not in ids
    assert chain["findings_total"] == 63 and chain["findings_shown"] == 14
    assert build_chain(_chain_incident(), show_all=True)["findings_shown"] == 63
    assert build_chain(Incident(id="e", title="Empty"))["nodes"]
