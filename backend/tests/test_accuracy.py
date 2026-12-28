import json
from pathlib import Path

import pytest

from app.accuracy import compare, to_markdown, validate

FINDINGS = [
    {"id": "F0001", "severity": "high", "tier": "SUSPECTED", "mitre": "T1070.001",
     "category": "defense_evasion", "title": "Log cleared", "evidence": {"event_id": 1102}},
    {"id": "F0002", "severity": "medium", "tier": "LIKELY", "mitre": "T1036",
     "title": "Tool", "evidence": {"path": r"C:\ProgramData\PDQ\pdqdeployrunner.exe"}},
]
TRUTH = {"case": "t", "expected": [
    {"id": "E1", "match": {"mitre": ["T1070"], "evidence": ["1102"]}, "min_tier": "CONFIRMED"},
    {"id": "E2", "match": {"evidence": ["never-there"]}}],
    "known_benign": [{"id": "B1", "match": {"evidence": [r"PDQ\pdqdeployrunner"]}}]}


def test_compare():
    r = compare(FINDINGS, TRUTH)
    assert r["recall"] == 0.5 and [m["id"] for m in r["missed"]] == ["E2"]
    assert r["weaker_than_expected"][0]["best_tier"] == "SUSPECTED"
    assert r["false_alarms"][0]["id"] == "F0002" and r["precision"] is None
    assert compare(FINDINGS, {**TRUTH, "exhaustive": True})["precision"] == 0.5
    assert "50%" in to_markdown(r) and "Missed (1)" in to_markdown(r)


@pytest.mark.parametrize("bad", [
    {}, {"expected": [{"match": {}}]}, {"expected": [{"match": {"mitre": "T1"}}]},
    {"expected": [{"match": {"mitr": ["T1"]}}]},
    {"expected": [{"match": {"title": ["x"]}, "min_tier": "SURE"}]}])
def test_bad_ground_truth_is_refused(bad):
    with pytest.raises(ValueError):
        validate(bad)


def test_example_file_is_valid():
    p = Path(__file__).resolve().parents[2] / "docs" / "ground-truth.example.json"
    validate(json.loads(p.read_text(encoding="utf-8")))
