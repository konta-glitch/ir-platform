"""Nothing is lost silently: gaps are either fixed or shown."""
import io
import json
import zipfile

import app.collector as collector_mod
from app.collector import CollectorManager, _unique_key
from app.coverage import LIMITS_KEY, build_coverage, note_limit
from app.detection_engine import DetectionEngine
from app.report_generator import _bottom_line, coverage_sentence
from test_new_detectors import beacon_config


def _zip(tmp_path, files, name="c.zip"):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as z:
        for n, body in files.items():
            z.writestr(n, body)
    return path


def _parse(path):
    return CollectorManager()._process_upload_sync(path)["data"]


def test_powershell_files_with_bom_and_single_objects(tmp_path):
    data = _parse(_zip(tmp_path, {
        "processes.json": "\ufeff" + json.dumps([{"Name": "a.exe"}]),
        "autoruns.json": "\ufeff" + json.dumps({"name": "x", "value": "y"}),
        "amcache.json": json.dumps({"exists": True, "note": "raw hive"})}))
    assert data["processes"] == [{"Name": "a.exe"}]
    assert data["autoruns"] == [{"name": "x", "value": "y"}]
    cov = build_coverage(data)
    assert [a["artifact"] for a in cov["not_scanned"]] == ["amcache"] and not cov["complete"]


def test_missing_yara_rules_are_noted_only_when_there_is_content(tmp_path, monkeypatch):
    import app.yara_scanner as ys
    monkeypatch.setattr(ys.YaraScanner, "_compile_rules", lambda self: None)
    for files, noted in (({"processes.json": "[]"}, False),
                         ({"a.ps1": "x", "b.ps1": "y"}, True)):
        cov = build_coverage(_parse(_zip(tmp_path, files, f"{noted}.zip")))
        assert ("yara" in [a["artifact"] for a in cov["not_scanned"]]) == noted


def test_csv_in_a_zip_is_scanned(tmp_path):
    data = _parse(_zip(tmp_path, {"x_MFTECmd.csv": "FileName,Created0x10\na.exe,2020\n"}))
    assert data["x_MFTECmd"] == [{"FileName": "a.exe", "Created0x10": "2020"}]


def test_same_named_files_do_not_overwrite_each_other(tmp_path, monkeypatch):
    monkeypatch.setattr(collector_mod, "_parse_evtx_bytes",
                        lambda raw, issues=None: [{"event_id": 1, "who": raw.decode()}])
    for prefix in ("", "uploads/"):      # standard and Velociraptor layout
        data = _parse(_zip(tmp_path, {f"{prefix}A/Security.evtx": "a", f"{prefix}B/Security.evtx": "b",
                                      f"{prefix}C/B/Security.evtx": "c"}, f"{len(prefix)}.zip"))
        rows = [v[0]["who"] for k, v in data.items() if k.startswith("evtx_")]
        assert sorted(rows) == ["a", "b", "c"], data.keys()


def test_unique_key_always_ends():
    data = {}
    for _ in range(5):
        data[_unique_key(data, "k", "a/b/f.evtx")] = 1
    assert len(data) == 5


def test_unreadable_files_are_reported(tmp_path):
    data = _parse(_zip(tmp_path, {"bad.json": "{not json", "Security.evtx": "garbage",
                                  "lines.jsonl": '{"a":1}\nbroken\n'}))
    cov = build_coverage(data)
    names = {a["artifact"] for a in cov["not_scanned"]}
    assert "bad.json" in names and "Security.evtx" in names
    assert "1 lines" in next(a for a in cov["per_artifact"] if a["artifact"] == "lines")["reason"]


def test_beacon_and_device_log_in_a_collection(tmp_path):
    log = (r">>>  [Device Install - USBSTOR\Disk&Ven_ATMEL&Prod_Ducky_Storage\1]" + "\n"
           ">>>  Section start 2026/06/07 10:00:00.000\n")
    data = _parse(_zip(tmp_path, {"files/x.bin": b"MZ" + beacon_config(), "setupapi.dev.log": log}))
    assert data["cobaltstrike_config"][0]["port"] == 443
    assert data["device_install_inventory"][0]["flag_reasons"]


def test_folder_mode_says_what_it_skipped(tmp_path):
    import asyncio
    (tmp_path / "p.json").write_text('[{"a": 1}]')
    (tmp_path / "Security.evtx").write_text("x")
    r = asyncio.run(CollectorManager().process_upload_dir(str(tmp_path)))
    assert "1 raw files" in r["data"][LIMITS_KEY][0]["reason"]
    assert LIMITS_KEY not in r["data_types"]


def test_engine_reports_real_coverage():
    data = {"a": [{"x": 1}], "_metadata": {}}
    cov = DetectionEngine().analyze(data)["coverage"]
    assert cov["complete"] and "Nothing in the collection was skipped" in coverage_sentence(cov)
    note_limit(data, "a", "stopped at 1 row")
    cov = DetectionEngine().analyze(data)["coverage"]
    assert not cov["complete"] and "Not complete" in coverage_sentence(cov)


def test_host_is_not_called_clean_on_partial_data():
    assert "cannot be called clean" in _bottom_line("low", 0, 0, {}, [], {"complete": False})
    assert "appears clean" in _bottom_line("low", 0, 0, {}, [], {"complete": True})


def test_unproven_criticals_are_not_called_active_compromise():
    f = {"severity": "critical", "tier": "SUSPECTED"}
    assert "none of the critical ones is proven" in _bottom_line("critical", 1, 0, {}, [f])
    f["tier"] = "LIKELY"
    assert "indicators of compromise" in _bottom_line("critical", 1, 0, {}, [f])


def test_image_limits_are_reported():
    from types import SimpleNamespace as NS
    from app.image_analyzer import ImageAnalyzer
    ia = ImageAnalyzer()
    ia.max_rows = 3
    users = ia._extract_users(NS(users=lambda: (NS(user=str(i)) for i in range(9))))
    assert len(users) == 3
    ia._extract_tasks(NS(tasks=lambda: 1 / 0))
    reasons = {n["artifact"]: n["reason"] for n in ia._notes[LIMITS_KEY]}
    assert "limit of 3" in reasons["users"] and "ZeroDivisionError" in reasons["tasks"]
