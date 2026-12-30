"""False alarms seen on 784,000 events of clean Windows computers (evtx-baseline),
each next to the attack the same check must still find."""
import re

import pytest

from app.detection.base import SUSPICIOUS_CMDLINE
from app.detection_engine import DetectionEngine

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYS = "C:\\Windows\\System32\\"
# Not C:\\a.exe: the signature-base list, where installed, reports short names in the drive root.
APP = "C:\\Program Files\\Example\\example.exe"


def _found(event_id, channel=SYSMON, **fields):
    row = {"event_id": event_id, "EventID": str(event_id), "channel": channel, "timestamp": "2026-01-01 10:00:00",
           "provider": "Microsoft-Windows-Sysmon" if channel == SYSMON else "Microsoft-Windows-Security-Auditing", **fields}
    key = "evtx_" + channel.replace("/", "%4")
    findings = DetectionEngine().analyze({key: [row]})["findings"]
    order = ["info", "low", "medium", "high", "critical"]
    return max((f["severity"] for f in findings), key=order.index, default=None)


@pytest.mark.parametrize("pipe,severity", [
    (r"\PSHost.134237628015309157.8500.DefaultAppDomain.powershell", None),
    (r"\mojo.5120.4408.1234567890", None), (r"\TSVCPIPE-a4099802-e26e-465f", None), (r"\eventlog", None),
    (r"\48213", "high"), (r"\MSSE-1234-server", "high"), (r"\msagent_7f", "high"), (r"\PSEXESVC", "high"),
    (r"\svc-HOST-8116-stdin", "high"), (r"\x\pipe\spoolss", "high")])
def test_pipes(pipe, severity):
    assert _found(17, Image=APP, PipeName=pipe) == severity


@pytest.mark.parametrize("key,value,severity", [
    (r"HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-18\x", "Binary Data", None),
    (r"HKLM\System\CurrentControlSet\Services\X\Start", "DWORD (0x00000002)", None),
    (r"HKLM\System\CurrentControlSet\Services\X\ImagePath", r"C:\Windows\system32\svchost.exe -k netsvcs", None),
    (r"HKLM\System\CurrentControlSet\Services\X\ImagePath", r"%COMSPEC% /Q /c echo cd", "medium"),
    (r"HKLM\System\CurrentControlSet\Services\X\Parameters\ServiceDll", r"%%SystemRoot%%\System32\x.dll", None),
    (r"HKLM\System\CurrentControlSet\Services\TermService\Parameters\ServiceDll",
     r"%%ProgramFiles%%\RDP Wrapper\rdpwrap.dll", "medium"),
    (r"HKLM\System\CurrentControlSet\Services\X\Parameters\ServiceDll",
     r"C:\Windows\System32\..\Temp\x.dll", "medium"),
    (r"HKLM\System\CurrentControlSet\Services\WinDefend\Start", "DWORD (0x00000004)", "high"),
    (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\A", r'"C:\Program Files\A\a.exe" /tray', "low"),
    (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\A", r"C:\Users\Public\a.exe", "medium"),
    (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\A", r'C:\Windows\System32\cmd.exe /c x', "medium"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell", "explorer.exe", None),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell", "explorer.exe, C:\\x.exe", "high"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\a.exe\MitigationOptions", "x", None),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger", "cmd.exe", "high")])
def test_registry(key, value, severity):
    assert _found(13, Image=APP, TargetObject=key, Details=value) == severity


@pytest.mark.parametrize("source,rights,trace,severity", [
    (SYS + "svchost.exe", "0x1410", "ntdll.dll", None), ("C:\\Temp\\svchost.exe", "0x1010", "ntdll.dll", "high"),
    ("C:\\Program Files\\Dropbox\\DropboxUpdate.exe", "0x1410", "ntdll.dll", "low"),
    ("C:\\x\\tool.exe", "0x1000", "ntdll.dll", None), ("C:\\x\\tool.exe", "0x1410", "ntdll.dll", "medium"),
    # No right to read, but a handle can be taken over (0x40) or the process copied (0x80).
    ("C:\\Temp\\x.exe", "0x40", "ntdll.dll", "high"), ("C:\\Temp\\x.exe", "0x80", "ntdll.dll", "high"),
    ("C:\\Temp\\x.exe", "0x10c0", "ntdll.dll", "high"), (SYS + "rundll32.exe", "0x80", "ntdll.dll", "high"),
    ("C:\\Program Files\\A\\a.exe", "0x40", "ntdll.dll", None), (SYS + "svchost.exe", "0x40", "ntdll.dll", None),
    (SYS + "taskmgr.exe", "0x1fffff", "ntdll.dll|dbgcore.DLL", "critical"),
    (SYS + "services.exe", "0x1fffff", "dbghelp.dll", "critical"),
    (SYS + "WindowsPowerShell\\v1.0\\powershell.exe", "0x1010", "ntdll.dll|UNKNOWN(0001)", "critical")])
def test_lsass(source, rights, trace, severity):
    assert _found(10, SourceImage=source, TargetImage=SYS + "lsass.exe", GrantedAccess=rights, CallTrace=trace) == severity


@pytest.mark.parametrize("image,path,severity", [
    ("C:\\setup.exe", r"C:\Users\u\AppData\Local\Temp\is-1.tmp\a.exe", "low"),
    (SYS + "powershell.exe", r"C:\Users\u\AppData\Local\Temp\__PSScriptPolicyTest_a.b.ps1", None),
    (SYS + "certutil.exe", r"C:\Users\u\AppData\Local\Temp\a.exe", "medium"),
    ("C:\\setup.exe", r"C:\Users\Public\a.exe", "medium"),
    ("C:\\x.exe", r"C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk", "medium")])
def test_dropped_files(image, path, severity):
    assert _found(11, Image=image, TargetFilename=path) == severity


def test_threads_and_installer():
    lsass = SYS + "lsass.exe"
    assert _found(8, SourceImage=SYS + "csrss.exe", TargetImage=SYS + "svchost.exe") is None
    assert _found(8, SourceImage="C:\\Temp\\csrss.exe", TargetImage=SYS + "svchost.exe") == "high"
    assert _found(8, SourceImage=SYS + "csrss.exe", TargetImage=lsass) == "high"
    assert _found(3, Image=SYS + "msiexec.exe", DestinationIp="8.8.8.8", DestinationPort="443") == "low"
    assert _found(3, Image=SYS + "mshta.exe", DestinationIp="8.8.8.8", DestinationPort="443") == "high"


@pytest.mark.parametrize("name,sid,severity", [
    ("Users", "S-1-5-32-545", None), ("None", "S-1-5-21-1-2-3-513", None), ("Sales", "S-1-5-21-1-2-3-1134", "low"),
    ("Administratori", "S-1-5-32-544", "high"), ("Domain Admins", "S-1-5-21-1-2-3-512", "high"),
    ("DnsAdmins", "S-1-5-21-1-2-3-1101", "high"), ("", "", "high")])
def test_groups(name, sid, severity):
    assert _found(4732, "Security", TargetUserName=name, TargetSid=sid) == severity


@pytest.mark.parametrize("command,expected", [
    ("wevtutil.exe cl Security", "Event log clearing"), ('"wevtutil" clear-log System', "Event log clearing"),
    ("wevtutil.exe gl Microsoft-Client/Operational", None),
    ("net.exe user bob Pass1 /add", "Account/group manipulation"), ("dism /enable-feature /online", None),
    ("Set-MpPreference -PUAProtection disable", "Windows Defender tampering"),
    ("tool.exe --lateral", None), ("C:\\N-able\\agent.exe", "Remote access / RMM tool present"),
    ("AteraAgent.exe", "Remote access / RMM tool present"), ("cat \\\\server\\x.txt", None),
    (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe --dir=C:\Users\u\AppData\Local\Microsoft\Edge\User Data", None),
    (r"C:\x.exe C:\Users\u\AppData\Local\Microsoft\Edge\User Data", "Browser profile credential access")])
def test_commands(command, expected):
    got = next((d for p, d, _ in SUSPICIOUS_CMDLINE if re.search(p, command, re.I)), None)
    assert got == expected


def test_sigma_web_address_is_not_a_network_path():
    from app.sigma_engine import SigmaRule
    rule = SigmaRule({"title": "t", "detection": {"sel": {"Data|contains": r"\\\\"}, "condition": "sel"}})
    assert not rule.match_row({"Data": "https://dl.example.com/a.msi"})
    assert rule.match_row({"Data": "\\\\server\\share\\a.msi"})


def test_sigma_rule_that_only_says_it_happened_is_low():
    from app.sigma_engine import SigmaEngine, SigmaRule
    def rule(title, eid, channel):
        return SigmaRule({"title": title, "level": "medium", "logsource": {"product": "windows"}, "detection": {
            "sel": {"EventID": eid, "Channel": channel}, "condition": "sel"}})
    engine = SigmaEngine()
    engine.rules, engine._loaded = [rule("thread", 8, SYSMON), rule("cleared", 1102, "Security")], True
    got = engine.analyze({"evtx_x": [{"event_id": 8, "EventID": "8", "channel": SYSMON},
                                     {"event_id": 1102, "EventID": "1102", "channel": "Security"}]})
    assert {f["title"]: f["severity"] for f in got} == {"Sigma: thread": "low", "Sigma: cleared": "medium"}
