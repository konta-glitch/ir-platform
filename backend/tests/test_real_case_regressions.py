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
                {"id": "F2", "tier": "LIKELY", "severity": "critical", "title": "YARA", "evidence": {"path": "C:/a/slack.exe"}}]
    ioc = lambda v, c: IOC(type="filename", value=v, confidence=c, malicious=True)
    a = AnalysisResult(summary="", severity="high",
                       iocs=[ioc("elev_win.exe", .6), ioc("slack.exe", .9), ioc("Slack.exe", .5)])
    ground_analysis(a, "elev_win.exe slack.exe", findings)
    assert [(i.value, i.confidence, i.malicious) for i in a.iocs] == [
        ("elev_win.exe", .4, False), ("slack.exe", .75, True)]


def test_remote_access_tools_are_collected_with_what_identifies_them():
    from app.confidence_tiers import assign_tiers
    from app.detection.remote_access import remote_access_finding
    sc = r"C:\Program Files (x86)\ScreenConnect Client (0123456789abcdef)\ScreenConnect.ClientService.exe"
    data = {
        "PrefetchBinaries_Executables": [
            {"AnyName": r"\DEVICE\HARDDISKVOLUME3\WINDOWS\TEMP\RMM\acme%2cllc_rmm_v2.4.0.68_oid1-2_fid3.exe"},
            {"AnyName": r"\DEVICE\HARDDISKVOLUME3\PROGRAMDATA\JWRAPPER-REMOTE ACCESS\elev_win.exe"}],
        "PsList_From_Pslist": [{"CommandLine": f'"{sc}" "?e=Access&y=Guest&h=relay.example&p=8041&s=1"'}],
        "evtx_System": [_event(7045, "Service Control Manager", "System", ServiceName="ScreenConnect",
                               ImagePath=sc)],
        "Uploads": [{"path": r"C:\x\teamviewer.exe"}],      # a file listing is not a program
    }
    f = remote_access_finding(data)
    assert f["title"].endswith("MSP360 RMM, ScreenConnect, SimpleHelp") and f["severity"] == "high"
    screen = next(t for t in f["evidence"]["tools"] if t.startswith("ScreenConnect"))
    assert "relay.example:8041" in screen and "client id 0123456789abcdef" in screen
    assert "installed 2026-04-13 12:50:36" in screen
    assert "acme,llc_rmm" in str(f["evidence"]["tools"]) and "CVE-2024-57727" in f["advice"]
    f["id"] = "F1"
    assign_tiers([f], data)
    assert f["tier"] == "CONFIRMED"
    assert remote_access_finding({"PsList_From_Pslist": data["PsList_From_Pslist"]}) is None


# ── Defects seen in the second real run ──────────────────────────────────

def test_local_answers_are_not_reported_as_sent_to_the_cloud():
    from app.report_generator import generate_markdown
    make = lambda line, by: generate_markdown(Incident(id="i", title="t", analysis=AnalysisResult(
        summary="", severity="high", analyzed_by=by, cloud_enrichments=[line])))
    assert "No data was sent to the cloud" in make("[Local] q: a", "local")
    assert "sent to the cloud, and nothing" in make("[Cloud] q: a", "local+cloud")


def test_event_findings_show_what_was_logged():
    from app.event_content import attach_event_content
    from app.report_generator import generate_markdown
    row = lambda text, t: {"Provider_Name": "PS", "Provider_Guid": "{x}", "Keywords": "0x0",
                           **_event(4104, "PowerShell", "PS"), "timestamp": t, "ScriptBlockText": text}
    rows = [row("iwr http://a/x.msi", "2026-04-27 21:50:48"), row("iwr http://a/x.msi", "2026-04-27 21:50:49"),
            row("whoami ``` x", "2026-04-27 21:51:00")]
    f = {"id": "S0001", "severity": "high", "title": "Sigma", "category": "sigma_detection", "mitre": "",
         "description": "d", "artifact": "evtx_PS", "occurrences": 3,
         "occurrence_locators": ["evtx_PS (row 1)", "evtx_PS (row 2)"],
         "evidence": {"row_index": 0, "matched_data": str(rows[0])[:300]}}
    attach_event_content([f], {"evtx_PS": rows})
    assert f["evidence"]["event_content"] == {"ScriptBlockText": "iwr http://a/x.msi"}
    assert "matched_data" not in f["evidence"] and len(f["evidence"]["examples"]) == 2
    md = generate_markdown(Incident(id="i", title="t", raw_artifacts={"detection_findings": [f]}))
    assert "iwr http://a/x.msi" in md and "whoami ''' x" in md


@pytest.mark.asyncio
async def test_review_asks_again_for_a_forgotten_finding():
    findings = [{"id": i, "severity": "high", "title": "t", "tier": "LIKELY", "artifact": "x",
                 "evidence": {"finding_ids": ["F0009"]} if i == "F0002" else {}} for i in ("F0001", "F0002")]
    findings.append({"id": "F0009", "severity": "low", "title": "The part", "evidence": {"path": "p.exe"}})
    asked = []

    async def ask(system, user):
        asked.append(user)
        fid = "F0001" if len(asked) == 1 else "F0002"
        return json.dumps({"reviews": [{"finding_id": fid, "verdict": "SUPPORTED"}]})

    out = await review_findings(findings, {}, ask, json.loads, batch_size=2)
    assert out["reviewed"] == 2 and len(asked) == 2
    assert "FINDING F0001" not in asked[1] and "The part" in asked[1] and "p.exe" in asked[1]


def test_squirrel_launcher_is_not_called_critical():
    from app.confidence_tiers import assign_tiers
    row = lambda p: {"rule": "CAPE_Hijackloaderstub", "filename": p, "severity": "medium"}
    run = lambda p: DetectionEngine().analyze({"yara_matches": [row(p)]})["findings"][0]
    f = run("uploads/auto/C:/Users/x/AppData/Local/slack/slack.exe")
    assert f["severity"] == "high" and "signature" in f["evidence"]["possible_false_match"]
    assign_tiers([f], {"yara_matches": [row("x")]})
    assert f["tier"] == "SUSPECTED" and f["evidence_tier"]["lowered_because"]
    for other in ("uploads/auto/C:/Users/x/AppData/Local/slack/other.exe", "uploads/auto/C:/ProgramData/slack.exe"):
        assert run(other)["severity"] == "critical"


def test_rule_for_an_rmm_product_does_not_prove_malware():
    from app.confidence_tiers import assign_tiers
    from app.evidence_format import why_it_matters
    f = {"id": "F1", "category": "malware_signature", "mitre": "T1219", "artifact": "yara_matches",
         "evidence": {"row_index": 0}, "title": "x"}
    assign_tiers([f], {"yara_matches": [{"rule": "x"}]})
    assert f["evidence_tier"]["claim"] == "the file existed"
    assert "known-bad" not in why_it_matters(f)


def test_model_names_and_confidence_for_techniques_are_corrected():
    from app.models import MITRETechnique
    a = AnalysisResult(summary="", severity="high", mitre_techniques=[MITRETechnique(
        technique_id="T1059", technique_name="Living off the Land", tactic="persistence",
        confidence=.9, evidence="F0001: x")])
    ground_analysis(a, "", [{"id": "F0001", "tier": "SUSPECTED", "severity": "high", "evidence": {}}])
    t = a.mitre_techniques[0]
    assert (t.technique_name, t.tactic, t.confidence) == ("Command and Scripting Interpreter", "Execution", .4)


@pytest.mark.asyncio
async def test_unknown_is_not_an_answer():
    from app.models import EscalationItem
    analyzer = LocalAnalyzer.__new__(LocalAnalyzer)

    async def llm(*a, **k):
        return json.dumps({"answers": [
            {"question_index": 0, "answer": "UNKNOWN", "still_needs_cloud": False},
            {"question_index": 1, "answer": "Yes.", "still_needs_cloud": False}]})
    analyzer._call_llm = llm
    gaps = [EscalationItem(question=q, category="c") for q in "ab"]
    assert [g.question for g in await analyzer.try_answer_gaps(gaps, "")] == ["a"]
    assert not gaps[0].resolved_locally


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


# ── Defects seen in the third real run ───────────────────────────────────
# The log held a script that searches browser history for a bookkeeping site and
# has a Telegram bot in it. The report called it "medium: web request".

_HEADER = {"Provider_Name": "x" * 60, "Provider_Guid": "{" + "0" * 36 + "}", "Version": 1, "Level": 3,
           "Task": 2, "Opcode": 15, "Keywords": "0x0", "TimeCreated_SystemTime": "2026-05-04 " * 10,
           "Correlation_ActivityID": "{" + "0" * 200 + "}", "Execution_ProcessID": 1}
_PS = "evtx_Microsoft-Windows-PowerShell%4Operational"
_TOKEN = "1234567890:" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345678"


def _script(text, block="b1", number=1, path=""):
    return {**_HEADER, **_event(4104, "Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational"),
            "ScriptBlockText": text, "ScriptBlockId": block, "MessageNumber": number, "Path": path}


def _run(rows, key=_PS):
    return DetectionEngine().analyze({key: rows})["findings"]


def test_script_that_sends_browser_data_out_is_critical():
    from app.confidence_tiers import assign_tiers
    from app.event_content import attach_event_content
    rows = [_script(f'$BOT_TOKEN = "{_TOKEN}" $CHAT_ID = "-1001234567890" $out = "C:\\X" '
                    "(Get-Item $out).Attributes = 'Hidden','System'", number=2),
            _script("# Scan Chrome + Edge history files\n$p = 'https?://qbo\\.intuit\\.com'\n",
                    path=r"C:\Windows\SystemTemp\ScreenConnect\1\abc.ps1")]
    f, = [x for x in _run(rows) if x["category"] == "malicious_script"]
    assert f["severity"] == "critical" and "Telegram" in f["title"] and "abc.ps1" in f["title"]
    found = {(i["type"], i["value"]) for i in f["evidence"]["iocs"]}
    assert {("telegram_bot_id", "1234567890"), ("telegram_chat_id", "-1001234567890"), ("path", "C:\\X")} <= found
    assert any("QuickBooks" in d for d in f["evidence"]["what_it_does"])
    attach_event_content([f], {_PS: rows})
    assert _TOKEN not in json.dumps(f)              # the secret half stays out
    assign_tiers([f], {_PS: rows})
    assert f["tier"] == "LIKELY"
    from app.services import IncidentService as S
    guess = [IOC(type="filename", value="ABC.ps1", confidence=.4)]
    a = S.merge_detection_findings(AnalysisResult(summary="", severity="high", iocs=guess), {"findings": [f]})
    assert {i.type for i in a.iocs} == {"telegram_bot_id", "telegram_chat_id", "path"}
    assert all(i.malicious for i in a.iocs)


@pytest.mark.parametrize("text,severity", [
    ("$b=$env:LOCALAPPDATA+'\\Google\\Chrome\\User Data\\Default\\Login Data'", "high"),
    ("Stop-Process -Name netlock -Force; Remove-Item 'C:\\x' -Recurse -Force", "high"),
    ("$BOT_TOKEN='%s'; Send-Alert 'backup done'" % _TOKEN, "medium"),
    ("Get-Process | Sort-Object CPU", None),
    ("Invoke-WebRequest https://quickbooks.intuit.com/download.exe", None),
    ("Uninstall-RMMAgent; Stop-Process x; Remove-Item y -Force # RMM.Agent # Begin signature block", None)])
def test_single_traits_are_weighed(text, severity):
    got = [f["severity"] for f in _run([_script(text)]) if f["category"] == "malicious_script"]
    assert got == ([severity] if severity else [])


def test_event_checks_see_past_the_system_header():
    svc = {**_HEADER, **_event(7045, "Service Control Manager", "System"), "ServiceName": "Upd",
           "ImagePath": r"C:\Users\x\AppData\Local\Temp\u.exe", "ServiceType": "user mode service"}
    f = _run([svc], "evtx_System")[0]
    assert f["severity"] == "high" and "Upd" in f["description"] and "Provider_Name" not in f["description"]
    drv = {**svc, "ServiceType": "kernel mode driver", "ImagePath": r"C:\WINDOWS\temp\cpuz\cpuz.sys"}
    assert _run([drv], "evtx_System")[0]["severity"] == "medium"
    logons = [{**_HEADER, **_event(4625, "Microsoft-Windows-Security-Auditing", "Security"),
               "TargetUserName": "bob", "IpAddress": "203.0.113.7"} for _ in range(6)]
    assert any("203.0.113.7" in f["title"] for f in _run(logons, "evtx_Security"))
    module = _script("IEX $x; $w.DownloadString($u)", path=r"C:\Program Files\WindowsPowerShell\Modules\A\a.psm1")
    assert _run([module]) == []
    assert [f["severity"] for f in _run([_script("IEX $x")])] == ["medium"]


def test_defender_housekeeping_is_not_evasion():
    key = "evtx_Microsoft-Windows-Windows Defender%4Operational"
    ev = lambda new: {**_event(5007, "Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational"),
                      "New Value": new}
    assert _run([ev(r"HKLM\SOFTWARE\Microsoft\Windows Defender\IsServiceRunning = 0x1")], key) == []
    assert _run([ev(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\H = 0x0")], key)


def test_files_run_through_screenconnect_are_listed():
    ev = lambda text, eid, t: {"event_id": eid, "provider": "ScreenConnect", "channel": "Application",
                               "timestamp": t, "Data": [text]}
    sent = "Transferred files with action 'RunSilentElevated':\r\n%s\r\n\r\nVersion: 25.3\r\nExecutable Path: C:\\x\r\n"
    rows = [ev(sent % "b.ps1", 201, "2026-04-08 10:00:00"), ev(sent % "a_alert.ps1", 201, "2026-04-07 10:00:00"),
            ev("Executed command of length: 243\r\n", 200, "2026-04-07 10:01:00")]
    f, = [x for x in _run(rows, "evtx_Application") if x["category"] == "remote_execution"]
    assert f["severity"] == "high" and f["title"].endswith("a_alert.ps1, b.ps1")
    assert f["evidence"]["transfers"][0] == "2026-04-07 10:00:00  RunSilentElevated  a_alert.ps1"
    assert "1 remote command" in f["description"]


def test_notes_about_known_campaigns_are_not_given_to_the_model():
    from app.adversarial_review import _evidence_text
    from app.detection.remote_access import remote_access_finding
    f = remote_access_finding({"services": [
        {"path": r"C:\Program Files\RMM Agent\RMM.Agent.exe"},
        {"path": r"C:\x\ScreenConnect.ClientService.exe ?e=Access&h=relay.example&p=8041"}]})
    assert "phishing" in f["advice"] and "themselves" in f["advice"]
    assert "phishing" not in f["description"] + _evidence_text(f, {})
    assert f["evidence"]["iocs"] == [{"type": "domain", "value": "relay.example"}]


def test_export_of_scripts(tmp_path):
    from app.export_scripts import export
    from app.row_store import SqliteRowSource, store_path, write_store
    sc = {"event_id": 201, "provider": "ScreenConnect", "timestamp": "2026-04-07 10:00:00",
          "Data": ["Transferred files with action 'RunElevated':\r\na.ps1\r\n"]}
    data = {_PS: [_script(f"part two '{_TOKEN}' telegram", number=2),
                  _script("# chrome history\n"), _script("Get-Date", block="b2")],
            "evtx_Application": [sc]}
    path = write_store(store_path(tmp_path, "x"), data)
    text = export(SqliteRowSource(path))
    assert "a.ps1" in text and "# chrome history\npart two" in text
    assert "Get-Date" not in text and _TOKEN not in text
    assert _TOKEN in export(SqliteRowSource(path), with_secrets=True)


def test_export_finds_traces_on_disk(tmp_path):
    from app.export_scripts import export
    from app.row_store import MemoryRowSource
    sc = {"event_id": 201, "provider": "ScreenConnect", "timestamp": "2026-04-07 10:00:00",
          "Data": ["Transferred files with action 'RunElevated':\r\na.ps1\r\nsetup26.scr\r\n\r\nVersion: 1\r\n"]}
    script = _script("# chrome history\n$t='api.telegram.org'; $d = 'C:\\X'; $u='C:\\Users'")
    text = export(MemoryRowSource({
        _PS: [script], "evtx_Application": [sc],
        "MFT": [{"path": "C:\\X\\History.txt", "size": 9}, {"path": "C:\\Xylo\\one.txt"},
                {"path": "C:\\Users\\u\\two.txt"}, {"path": "D:/up/setup26.scr"}, {"path": "D:/up/za.ps1x"}]}))
    traces = text.split("TRACES")[1]
    assert "History.txt" in traces and "D:/up/setup26.scr" in traces
    assert not any(x in traces for x in ("Xylo", "two.txt", "ps1x"))


def test_common_folders_are_not_indicators():
    f, = [x for x in _run([_script(f"# chrome history\n$t='{_TOKEN}' #telegram\n$a='C:\\Users'; $b='C:\\Windows\\Temp'; "
                                   "$c='C:\\X'")]) if x["category"] == "malicious_script"]
    assert [i["value"] for i in f["evidence"]["iocs"] if i["type"] == "path"] == ["C:\\X"]


@pytest.mark.parametrize("new,kept", [
    (r"CoreService\MdDisableResController = 0x0", False),
    (r"SpyNet\SpyNetReportingLocation = SOAP:https://wdcp.microsoft.com", False),
    (r"SpyNet\SpyNetReporting = 0x0", True), (r"SpyNet\SpyNetReporting = 0x2", False),
    (r"Real-Time Protection\DisableRealtimeMonitoring = 0x1", True),
    (r"Real-Time Protection\DisableRealtimeMonitoring = 0x0", False),
    (r"Features\TamperProtection = 0x5", False), (r"Features\TamperProtection = 0x4", True)])
def test_defender_setting_must_weaken_protection(new, kept):
    ev = {**_event(5007, "Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational"),
          "Old Value": r"Default\Exclusions\Paths\x = 0x1", "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\" + new}
    assert bool(_run([ev], "evtx_Microsoft-Windows-Windows Defender%4Operational")) == kept


@pytest.mark.asyncio
async def test_approved_questions_are_marked_and_shown_as_sent():
    import copy
    from types import SimpleNamespace as NS
    from app.models import AnonymizationMapping, EscalationDecision, EscalationItem
    from app.orchestrator import Orchestrator
    from app.report_generator import generate_markdown
    calls = []

    async def hide(gaps, summary):
        return [copy.copy(g) for g in gaps], "s", [
            AnonymizationMapping(original="Contoso", anonymized="YOURORG", category="company")]

    async def ask(items, incident_summary):
        calls.append([i.question for i in items])
        for i in items:
            i.cloud_answer, i.resolved_by_cloud = "because", True
        return items

    inc = Incident(id="t1", title="t", analysis=AnalysisResult(
        summary="", severity="high", cloud_enrichments=["[Cloud] old?: known"]),
        escalation=EscalationDecision(items=[EscalationItem(question="old?"), EscalationItem(question="new?")]))
    o = Orchestrator.__new__(Orchestrator)
    o.incidents = NS(get=lambda _: inc, update=lambda *a, **k: inc)
    o.cloud = NS(health_check=lambda: True, escalate=ask, last_sent="1. new? YOURORG")
    o.escalation = NS(_anonymize_for_cloud=hide, _deanonymize_gaps=lambda g, m: g)
    await o.escalate_incident_gaps("t1")
    again = await o.escalate_incident_gaps("t1")
    assert calls == [["new?"]] and again["escalated"] == 0     # nothing is sent twice
    md = generate_markdown(inc)
    assert "**1** identifiers were anonymized" in md and "Contoso -> YOURORG" in md
    assert "1. new? YOURORG" in md and "[PENDING]" not in md


@pytest.mark.parametrize("text", ["Incident Narrative**\n\nIt began.", "## **Attack narrative:**\nIt began.", "It began."])
def test_repeated_heading_is_removed(text):
    from app.finding_gates import gate_narrative
    assert gate_narrative({"attack_narrative": text}, [])["attack_narrative"] == "It began."
