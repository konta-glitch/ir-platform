"""Cumulative risk: different serious reasons add up, repetition and trifles do not."""
from app.detection.risk_scoring import aggregate_process_risk
from app.detection_engine import DetectionEngine


def _summary(*findings):
    engine = DetectionEngine()
    for category, severity, title, score, name in findings:
        engine._add_finding(category, severity, title, "d", "a", {"name": name}, score=score)
    aggregate_process_risk(engine)
    return [f for f in engine.findings if f["category"] == "correlated_risk"]


def test_repeated_and_low_findings_do_not_add_up():
    many = [("execution", "low", "file in Temp", 15, "setup.exe")] * 180
    assert not _summary(*many, ("process_anomaly", "medium", "runs from Temp", 55, "setup.exe"))
    same = [("process_anomaly", "medium", "runs from Temp", 55, "setup.exe")] * 50
    assert not _summary(*same, ("persistence", "medium", "starts at logon", 55, "setup.exe"))


def test_different_reasons_add_up_but_do_not_raise_the_severity():
    found = _summary(("execution", "medium", "a", 45, "x.exe"), ("persistence", "medium", "b", 55, "x.exe"),
                     ("process_anomaly", "medium", "c", 55, "x.exe"))
    assert [f["severity"] for f in found] == ["medium"]
    assert found[0]["evidence"]["combined_score"] == 155 and len(found[0]["evidence"]["finding_ids"]) == 3


def test_a_serious_finding_keeps_its_severity():
    found = _summary(("credential_access", "critical", "lsass", 90, "x.exe"), ("execution", "medium", "a", 45, "x.exe"))
    assert [f["severity"] for f in found] == ["critical"]
    assert "process 'x.exe'" in found[0]["title"]
