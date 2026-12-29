"""Found by running 571 public attack logs (EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-
Attack): rules that were loaded but could never fire."""
import pytest

from app.collector import _evtx_artifacts
from app.sigma_engine import SigmaEngine, SigmaRule

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _hits(rules, rows, key="evtx_DC01-monday"):
    engine = SigmaEngine()
    engine.rules, engine._loaded = [SigmaRule(r) for r in rules], True
    return {f["title"].removeprefix("Sigma: ") for f in engine.analyze({key: rows})}


def _rule(title, category, eid, channel, **sel):
    return {"title": title, "level": "high", "logsource": {"category": category, "product": "windows"},
            "detection": {"base": {"EventID": eid, "Channel": channel}, "sel": sel, "condition": "base and sel"}}


def _event(eid, channel, **fields):
    return {"event_id": eid, "EventID": str(eid), "channel": channel, **fields}


def test_rule_finds_its_log_whatever_the_file_is_called():
    rules = [_rule("sec", "process_creation", 4688, "Security", **{"NewProcessName|endswith": r"\evil.exe"}),
             _rule("reg", "registry_set", 13, SYSMON, **{"TargetObject|contains": r"\Run"})]
    rows = [_event(4688, "Security", NewProcessName=r"C:\evil.exe", CommandLine="evil"),
            _event(13, SYSMON, TargetObject=r"HKLM\Software\Run\x", Details="x")]
    assert _hits(rules, rows) == {"sec", "reg"} == _hits(rules, rows, "evtx_Security")


def test_event_with_the_same_number_in_another_log_does_not_match():
    rules = [_rule("sec", "process_creation", 1, SYSMON, **{"Image|endswith": r"\evil.exe"})]
    assert _hits(rules, [_event(1, "Application", Image=r"C:\evil.exe")]) == set()


def test_optional_branch_is_not_lost():
    rule = {"title": "or", "level": "high", "logsource": {"service": "security"},
            "detection": {"a": {"EventID": 1, "Channel": "Security"}, "b": {"EventID": 2}, "condition": "a or b"}}
    assert _hits([rule], [_event(2, "Security")]) == {"or"}


def test_rule_without_a_log_name_uses_its_category():
    rule = {"title": "raw", "level": "high", "logsource": {"category": "process_creation"},
            "detection": {"sel": {"CommandLine|contains": "mimikatz"}, "condition": "sel"}}
    assert _hits([rule], [_event(4688, "Security", CommandLine="x mimikatz")]) == {"raw"}
    assert _hits([rule], [_event(4104, "Security", CommandLine="x mimikatz")]) == set()


@pytest.mark.parametrize("spec,value,text,expected", [
    ("CommandLine", r"*\evil.exe -t *", r"C:\x\evil.exe -t 5", True),
    ("CommandLine", r"*\evil.exe -t *", r"C:\x\evil.exe -q 5", False),
    ("CommandLine|contains", "whoami*>", "cmd /c whoami /all > x", True),
    ("CommandLine|contains", r"-Filter \*", "Get-X -Filter * y", True),
    ("CommandLine|contains", r"-Filter \*", "Get-X -Filter name y", False),
    ("CommandLine|endswith", r"\a?c.exe", r"C:\abc.exe", True),
    ("CommandLine|startswith", r"\\\\host", r"\\host\c$", True)])
def test_wildcards(spec, value, text, expected):
    rule = SigmaRule({"title": "t", "detection": {"sel": {spec: value}, "condition": "sel"}})
    assert rule.match_row({"CommandLine": text}) == expected


def test_keywords_and_capital_names():
    rule = {"title": "kw", "level": "high", "logsource": {"service": "system"},
            "detection": {"Keywords_A": ["mimikatz", "sekurlsa"], "condition": "1 of Keywords_*"}}
    assert _hits([rule], [_event(9, "System", Data="run SEKURLSA::x")]) == {"kw"}
    assert _hits([rule], [_event(9, "System", Data="hello")]) == set()


def test_exported_log_is_named_after_its_content():
    got = _evtx_artifacts({}, "case/ID4688-13.evtx", [_event(4688, "Security"), _event(13, SYSMON)])
    assert set(got) == {"evtx_Security", "evtx_Microsoft-Windows-Sysmon%4Operational"}
    assert got["evtx_Security"][0]["source_file"] == "case/ID4688-13.evtx"
    again = _evtx_artifacts(got, "other/Security.evtx", [_event(4688, "Security")])
    assert list(again) == ["evtx_Security_other"] and "source_file" not in again["evtx_Security_other"][0]


@pytest.mark.asyncio
async def test_single_unreadable_event_log_is_an_error_not_text(tmp_path):
    from app.collector import CollectorManager
    path = tmp_path / "broken.evtx"
    path.write_bytes(b"not an event log")
    result = await CollectorManager().process_upload(str(path))
    assert result["source_type"] == "evtx" and "could not be read" in result["data"]["error"]


@pytest.mark.parametrize("ip,public", [("10.5.6.7", False), ("172.20.1.1", False), ("8.8.8.8", True),
                                       ("::ffff:192.168.1.9", False), ("-", False)])
def test_private_addresses_are_not_public(ip, public):
    rule = SigmaRule({"title": "t", "detection": {
        "sel": {"LogonType": 3}, "filter_local": {"IpAddress|cidr": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]},
        "filter_empty": {"IpAddress": ["-", ""]}, "condition": "sel and not 1 of filter_*"}})
    assert rule.match_row({"LogonType": 3, "IpAddress": ip}) == public


def test_comparing_two_fields_and_unsupported_modifiers():
    def rule(modifier):
        return SigmaRule({"title": "t", "detection": {
            "sel": {"OriginalFileName|endswith": "cmd.exe"}, "same": {f"Image|{modifier}|endswith": "OriginalFileName"},
            "condition": "sel and not same"}})
    normal = {"Image": r"C:\Windows\System32\cmd.exe", "OriginalFileName": "Cmd.Exe"}
    renamed = {**normal, "Image": r"C:\Temp\update.exe"}
    assert not rule("fieldref").match_row(normal) and rule("fieldref").match_row(renamed)
    assert not rule("somethingnew").match_row(normal)


@pytest.mark.parametrize("condition,expected", [
    ("a and not b", True), ("a and b", False), ("(a or b) and not b", True), ("1 of a*", True), ("all of them", False),
    ("a and missing", False), ("a | count() > 5", False), ("", False)])
def test_conditions(condition, expected):
    rule = SigmaRule({"title": "t", "detection": {"a": {"X": 1}, "b": {"Y": 1}, "condition": condition}})
    assert rule.match_row({"X": "1", "Y": "2"}) == expected


@pytest.mark.parametrize("lead", ["", "a", "ab", "abc"])
def test_base64_at_any_offset(lead):
    import base64
    rule = SigmaRule({"title": "t", "detection": {
        "sel": {"CommandLine|wide|base64offset|contains": "IEX ("}, "condition": "sel"}})
    encode = lambda t: base64.b64encode(lead.encode() + t.encode("utf-16-le")).decode()
    assert rule.match_row({"CommandLine": "powershell -enc " + encode("IEX (New-Object x)")})
    assert not rule.match_row({"CommandLine": "powershell -enc " + encode("Get-Date; exit 0")})


def test_image_event_logs_keep_their_fields(monkeypatch, tmp_path):
    """Logs in a disk image are read whole, like the ones in a ZIP."""
    from types import SimpleNamespace
    import app.collector as collector
    from app.image_analyzer import ImageAnalyzer
    (tmp_path / "Security.evtx").write_bytes(b"x")
    (tmp_path / "notes.txt").write_bytes(b"x")
    monkeypatch.setattr(collector, "_parse_evtx_bytes",
                        lambda data, limit, issues: [_event(4799, "Security", TargetUserName="Admins")])
    target = SimpleNamespace(fs=SimpleNamespace(path=lambda _: tmp_path))
    analyzer = ImageAnalyzer()
    analyzer._notes = {}
    assert analyzer._extract_evtx_files(target)["evtx_Security"][0]["TargetUserName"] == "Admins"
