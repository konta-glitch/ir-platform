"""Faster code must give the same answers; indicator lists of signature-base."""
import io
import random
import zipfile
from datetime import datetime, timezone

import pytest

from app import collector
from app.correlation_engine import _parse_timestamp
from app.detection import file_name_iocs, hash_reputation
from app.detection.implant_config import _may_hold_config
from app.vendor import cs_beacon


@pytest.mark.parametrize("value", [
    "2026-05-04T15:49:01.123456+00:00", "2026-05-04 15:49:01.123456", "2026-05-04T15:49:01.123456Z",
    datetime(2026, 5, 4, 15, 49, 1, 123456), datetime(2026, 5, 4, 15, 49, 1, 123456, tzinfo=timezone.utc)])
def test_timestamps(value):
    assert _parse_timestamp(value) == datetime(2026, 5, 4, 15, 49, 1, 123456)


def test_other_timestamps():
    assert _parse_timestamp("05/04/2026 15:49:01") == datetime(2026, 5, 4, 15, 49, 1)
    assert _parse_timestamp("yesterday") is None and _parse_timestamp("") is None


def test_quick_look_never_misses_a_beacon():
    rnd = random.Random(1)
    head = bytes([0, 1, 0, 1, 0, 2, 0, 8, 0, 2, 0, 1, 0, 2, 1, 187, 0, 3, 0, 2, 0, 4, 0, 0, 0, 60])
    for key in range(256):
        data = rnd.randbytes(rnd.randrange(50)) + bytes(b ^ key for b in head) + rnd.randbytes(9)
        assert any(cs_beacon._key_ok(data, o) is not None for o in range(len(data)))
        assert _may_hold_config(data)
    assert not _may_hold_config(b"") and not _may_hold_config(bytes(1000))


def _zip(names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in names:
            z.writestr(n, n)
    return zipfile.ZipFile(buf)


def test_logs_read_in_parallel_keep_their_order(monkeypatch):
    monkeypatch.setattr(collector, "PARALLEL_EVTX_BYTES", 1)
    monkeypatch.setattr(collector, "WORKERS", 2)
    names = [f"{i}.evtx" for i in range(7)]
    got = list(collector.CollectorManager._read_evtx_in_parallel(_zip(names), names))
    assert len(got) == 7                        # not real logs: no events, but the problem is told
    assert all(records == [] and issues for records, issues in got)


def test_a_dead_pool_does_not_lose_a_log():
    class Dead:
        def submit(self, *a):
            raise RuntimeError("gone")
    got = list(collector._in_order(Dead(), None, [("a", b""), ("b", b"")], 3))
    assert [n for n, _ in got] == ["a", "b"] and all(f.exception() for _, f in got)
    with pytest.raises(ValueError):
        collector._parse_evtx_job(None)


class _Engine:
    def __init__(self):
        self.found = []

    def _add_finding(self, *args, **kw):
        self.found.append((args[1:3] if args else (kw["severity"], kw["title"])))


@pytest.fixture
def lists(tmp_path, monkeypatch):
    (tmp_path / "iocs").mkdir()
    (tmp_path / "iocs" / "filename-iocs.txt").write_text(
        "# Tool A\n\\\\badtool\\.exe$;80\n\n# Tool B\n(?i)\\\\Temp\\\\x{1,3}\\.dll;65;(?i)Good\\\\\n"
        "\\\\often\\.exe;40\n(\\\\one\\.exe$|\\\\two\\.exe$);80\nbroken(;80\n")
    (tmp_path / "iocs" / "hash-iocs.txt").write_text(f"{'a' * 64};Some malware\n{hash_reputation._EMPTY and 'd41d8cd98f00b204e9800998ecf8427e'};x\n")
    monkeypatch.setenv("YARA_RULES_DIR", str(tmp_path))
    monkeypatch.setenv("IOC_HASH_FILE", str(tmp_path / "none"))
    hash_reputation._load_ioc_hashes.cache_clear()
    yield
    hash_reputation._load_ioc_hashes.cache_clear()


@pytest.mark.parametrize("path,severity", [
    (r"C:\a\badtool.exe", "medium"), (r"C:\a\badtool.exe.txt", None), (r"C:\a\BADTOOL.exe", None),
    (r"C:\TEMP\xx.dll", "low"), (r"C:\Good\Temp\xx.dll", None), (r"C:\a\often.exe", None),
    (r"C:\a\one.exe", "medium"), (r"C:\a\two.exe", "medium"), ("badtool.exe", None)])
def test_file_names(lists, path, severity):
    engine = _Engine()
    file_name_iocs.detect_file_name_iocs(engine, "any", [{"p": r"C:\Windows\explorer.exe"}, {"p": path}, {"p": path}])
    assert [f[0] for f in engine.found] == ([severity] if severity else [])


def test_hashes_of_sysmon_and_the_public_list(lists):
    engine = _Engine()
    hash_reputation.detect_hash_reputation(engine, "sysmon", [
        {"Hashes": "MD5=D41D8CD98F00B204E9800998ECF8427E"}, {"Hashes": f"MD5={'b' * 32},SHA256={'A' * 64}"}])
    assert [f[0] for f in engine.found] == ["critical"]


def test_no_lists_no_findings(tmp_path, monkeypatch):
    monkeypatch.setenv("YARA_RULES_DIR", str(tmp_path))
    engine = _Engine()
    file_name_iocs.detect_file_name_iocs(engine, "any", [{"p": r"C:\a\badtool.exe"}])
    assert engine.found == []


def test_shared_rows_are_the_same_rows():
    import json
    text = '{"a": "x", "b": {"a": "", "c": [1, null, "x"]}, "a": "y", "t": "%s"}' % ("z" * 90)
    loads = collector._shared_loads()
    assert loads(text) == loads(text) == json.loads(text)
    with pytest.raises(json.JSONDecodeError):
        loads("{broken")


def test_an_old_setting_does_not_stop_the_start(tmp_path, monkeypatch):
    from app.config import Settings
    (tmp_path / ".env").write_text("EXPORT_DIR=/app/exports\n")
    monkeypatch.chdir(tmp_path)
    Settings()


def test_events_can_be_sent_between_processes():
    import pickle

    class uint8(int):               # like the parser's types: pickle cannot find it
        pass
    class wchar(str):
        pass
    row = {wchar("a"): uint8(3), "w": wchar("text"), "b": [uint8(4), {"c": uint8(5)}], "t": datetime(2026, 1, 1), "n": None}
    assert pickle.loads(pickle.dumps(collector._plain([row]))) == [row]
