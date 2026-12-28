"""Tiers follow the kinds of evidence, not severity or wording."""
import pytest

from app.confidence_tiers import (
    TIERS, _rules, assign_tiers, evidence_class, lower_tier, recount,
)
from app.detection_engine import DetectionEngine
from app.forensic_knowledge import KNOWLEDGE_DIR, note_for, sheet

BAD = r"C:\Users\Public\evil.exe"


def _tier(data, title):
    r = DetectionEngine().analyze(data)
    assign_tiers(r["findings"], data)
    hits = [f for f in r["findings"] if title in f["title"]]
    assert hits, [f["title"] for f in r["findings"]]
    return hits[0]


def test_rules_file_is_consistent():
    rules = _rules()
    known = {a["class"] for a in rules["artifacts"]} | {"known_bad_hash"}
    known |= {c for t in rules["events"].values() for c in t}
    for name, members in rules["groups"].items():
        assert set(members) <= known, (name, set(members) - known)
    for act, tiers in rules["acts"].items():
        for tier, alternatives in tiers.items():
            assert tier in TIERS
            for clause in (c for alt in alternatives for c in alt):
                assert clause.get("class") in known or clause.get("group") in {*rules["groups"], "ANY"}


def test_rules_agree_with_the_knowledge_sheets():
    """What a sheet says does not prove execution must not count as such."""
    for cls in ("amcache", "shimcache"):
        assert any("executed" in x.lower() for x in sheet(cls)["does_not_prove"])
        assert cls not in _rules()["groups"]["execution_strong"]


def test_every_sheet_loads():
    files = list((KNOWLEDGE_DIR / "windows").glob("*.yaml"))
    assert len(files) == 15
    assert note_for("prefetch", "execution")["check_next"]
    assert note_for("nonsense", "execution") == {}


@pytest.mark.parametrize("artifact,row,expected", [
    ("Windows_System_Pslist", {}, "process_listing"),
    ("evtx_Security", {"event_id": 4688}, "process_event"),
    ("evtx_Security", {"event_id": 1102}, "log_cleared"),
    ("evtx_Security", {"event_id": 1}, "event"),
    ("evtx_Microsoft-Windows-Sysmon%4Operational", {"event_id": 1}, "process_event"),
    ("evtx_x", {"event_id": 3, "channel": "Microsoft-Windows-Sysmon/Operational"}, "network_event"),
    ("prefetch", {}, "prefetch"), ("bam_dam", {}, "bam"), ("services", {}, "service"),
    ("Windows_NTFS_MFT", {}, "mft"), ("timeline", {}, "")])
def test_evidence_class(artifact, row, expected):
    assert evidence_class(artifact, row) == expected


def test_shimcache_does_not_claim_execution():
    f = _tier({"shimcache": [{"path": BAD}]}, "Shimcache")
    assert f["category"] == "program_presence" and f["evidence_tier"]["act"] == "presence"
    assert "not that it ran" in f["description"] and "Executed" not in f["title"]
    assert f["forensic_note"]["does_not_prove"]


def test_amcache_does_not_claim_execution():
    f = _tier({"amcache": [{"name": "evil.exe", "path": BAD}]}, "Amcache")
    assert "not that it ran" in f["description"] and f["evidence_tier"]["act"] == "presence"


def test_execution_needs_two_kinds_to_be_confirmed():
    ua = {"userassist": [{"path": BAD, "run_count": 1}]}
    assert _tier(ua, "UserAssist")["tier"] == "LIKELY"
    both = {**ua, "prefetch": [{"name": "EVIL.EXE-1A2B3C4D.pf"}]}
    f = _tier(both, "UserAssist")
    assert f["tier"] == "CONFIRMED"
    assert f["evidence_tier"]["corroborated_by"][0]["artifact"] == "prefetch"
    # Amcache is no proof of execution, however many rows there are.
    assert _tier({**ua, "amcache": [{"path": BAD}] * 5}, "UserAssist")["tier"] == "LIKELY"


def test_device_paths_are_the_same_file():
    data = {"userassist": [{"path": BAD}],
            "bam_dam": [{"executable": r"\Device\HarddiskVolume3\Users\Public\evil.exe"}]}
    assert _tier(data, "UserAssist")["tier"] == "CONFIRMED"


def test_same_name_in_another_folder_does_not_corroborate():
    data = {"userassist": [{"path": BAD}],
            "bam_dam": [{"executable": r"\Device\HarddiskVolume3\Program Files\App\evil.exe"}]}
    assert _tier(data, "UserAssist")["tier"] == "LIKELY"


def test_common_system_tools_do_not_corroborate():
    data = {"userassist": [{"path": r"C:\Users\Public\powershell.exe"}],
            "prefetch": [{"name": "POWERSHELL.EXE-1A2B3C4D.pf"}]}
    assert _tier(data, "UserAssist")["tier"] == "LIKELY"


def test_cleared_log_is_confirmed_by_the_event_itself():
    f = _tier({"evtx_Security": [{"event_id": 1102, "channel": "Security"}]}, "")
    assert f["tier"] == "CONFIRMED" and f["evidence_tier"]["act"] == "log_cleared"


def test_rule_matches_are_never_confirmed():
    f = {"id": "S0001", "category": "sigma_detection", "severity": "high",
         "artifact": "evtx_Security", "evidence": {"row_index": 0}}
    data = {"evtx_Security": [{"event_id": 4688, "NewProcessName": BAD}]}
    assign_tiers([f], data)
    assert f["tier"] == "SUSPECTED"
    data |= {"prefetch": [{"name": "EVIL.EXE-1A2B3C4D.pf"}], "bam_dam": [{"executable": BAD}]}
    assign_tiers([f], data)
    assert f["tier"] == "LIKELY"


def test_tier_only_goes_down():
    f = {"tier": "LIKELY", "evidence_tier": {}}
    lower_tier(f, "CONFIRMED", "x")
    assert f["tier"] == "LIKELY"
    lower_tier(f, "SUSPECTED", "x")
    assert f["tier"] == "SUSPECTED" and f["evidence_tier"]["lowered_from"] == "LIKELY"
    assert recount([f])["SUSPECTED"] == 1


def test_odd_findings_do_not_crash():
    odd = [{"id": "X", "artifact": "a", "evidence": None}, {"id": "Y"},
           {"id": "Z", "artifact": "a", "evidence": {"row_index": 99, "path": None}}]
    assign_tiers(odd, {"a": [1, None, {"path": 5}], "_metadata": {}, "b": "text"})
    assert {f["tier"] for f in odd} == {"SUSPECTED"}
