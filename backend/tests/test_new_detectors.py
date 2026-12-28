"""Cobalt Strike configuration, BadUSB, timestomping."""
import random
import struct

import pytest

from app.detection.devices import detect_devices, is_device_log, parse_device_logs
from app.detection.implant_config import extract_beacon_configs
from app.detection_engine import DetectionEngine


def beacon_config(key=0x2E, server=b"192.0.2.57,/pixel.gif"):
    """A synthetic settings table in the documented format; not a real beacon."""
    def item(sid, typ, val):
        return struct.pack(">HHH", sid, typ, len(val)) + val
    raw = (item(1, 1, struct.pack(">H", 8)) + item(2, 1, struct.pack(">H", 443))
           + item(3, 2, struct.pack(">I", 60000)) + item(5, 1, struct.pack(">H", 20))
           + item(8, 3, server.ljust(256, b"\0")) + item(37, 2, struct.pack(">I", 305419896))
           + b"\0" * 6)
    return bytes(b ^ key for b in raw)


@pytest.mark.parametrize("key", [0x2E, 0x69])
def test_beacon_config_is_decoded(key):
    noise = random.Random(1).randbytes(5000)
    rows = extract_beacon_configs(noise + beacon_config(key) + noise + beacon_config(key), "a.bin")
    assert len(rows) == 1      # two copies, one configuration
    assert rows[0]["c2_server"].startswith("192.0.2.57") and rows[0]["port"] == 443
    r = DetectionEngine().analyze({"cobaltstrike_config": rows})
    assert r["critical_count"] == 1 and "192.0.2.57" in r["findings"][0]["description"]


def test_no_beacon_in_noise_or_empty():
    assert extract_beacon_configs(random.Random(2).randbytes(300_000), "a") == []
    assert extract_beacon_configs(b"", "a") == [] == extract_beacon_configs(b"\0" * 9999, "a")


def _log(*devices):
    return "\n".join(f">>>  [Device Install (Hardware initiated) - {d}]\n"
                     f">>>  Section start 2026/06/07 10:0{i}:00.000" for i, d in enumerate(devices))


def test_badusb_is_flagged_and_normal_devices_are_not():
    rows = parse_device_logs([("setupapi.dev.log", _log(
        r"USB\VID_03EB&PID_2403&MI_00\1", r"HID\VID_03EB&PID_2403&MI_00\1",
        r"USBSTOR\Disk&Ven_ATMEL&Prod_Ducky_Storage\1",
        r"USB\VID_046D&PID_C31C\2", r"USBSTOR\Disk&Ven_Kingston&Prod_DataTraveler\3"))])
    r = DetectionEngine().analyze({"device_install_inventory": rows})
    text = " ".join(f["description"] for f in r["findings"])
    assert "Ducky" in text and "Kingston" not in text and "046d" not in text


@pytest.mark.parametrize("path,yes", [
    ("setupapi.dev.log", True), ("uploads/auto/C:/Windows/INF/setupapi.dev.20240101_120000.log", True),
    ("setupapi.app.log", False), ("notsetupapi.dev.log", False)])
def test_device_log_names(path, yes):
    assert is_device_log(path) is yes


def _mft(path, shown, recorded):
    return {"Windows_NTFS_MFT": [{"OSPath": path, "Created0x10": shown, "Created0x30": recorded}]}


@pytest.mark.parametrize("path,shown,recorded,severity", [
    # both signs: whole second + writable folder
    (r"C:\Users\Public\a.exe", "2019-01-01T00:00:00Z", "2026-06-07T10:00:00.1234567Z", "medium"),
    (r"C:\Tools\a.exe", "2019-01-01 00:00:00", "2026-06-07 10:00:00.1234567", "low"),
    # normal: copied file, document, Windows servicing, created after, unreadable
    (r"C:\Tools\a.exe", "2019-01-01T00:00:00.5Z", "2026-06-07T10:00:00.1Z", None),
    (r"C:\Users\Public\a.txt", "2019-01-01T00:00:00Z", "2026-06-07T10:00:00.1Z", None),
    (r"C:\Windows\WinSxS\a.dll", "2019-01-01T00:00:00Z", "2026-06-07T10:00:00.1Z", None),
    (r"C:\Tools\a.exe", "2026-06-07T10:00:00Z", "2019-01-01T00:00:00.1Z", None),
    (r"C:\Tools\a.exe", "", None, None)])
def test_timestomping(path, shown, recorded, severity):
    found = [f for f in DetectionEngine().analyze(_mft(path, shown, recorded))["findings"]
             if f["category"] == "timestamp_anomaly"]
    assert [f["severity"] for f in found] == ([severity] if severity else [])
