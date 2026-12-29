"""
detection/event_rules.py — single events that say something by themselves.

Runs next to the general event-log and Sysmon detectors. Each rule names the
log it belongs to, because an event id means nothing without it. The rules come
from a review of public attack logs that produced no finding; severity follows
how often ordinary computers do the same:
  high    ordinary computers do not do this
  medium  suspicious, but there are ordinary explanations, or the event was not
          present in the clean logs the rules were measured on
  low     administrators do the same every day; useful only next to other findings
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime

from app.detection.attack_scripts import _examine
from app.detection.base import SUSPICIOUS_CMDLINE
from app.detection.server_rules import RULES as _SERVER_RULES
from app.event_content import flat_text

_I = re.I
_INSTALLED = re.compile(r'^"?(?:\\\?\?\\)?[a-z]:\\(?:windows|program files(?: \(x86\))?)\\(?!temp\\)', _I)
_BROWSER = re.compile(r"(?:^|\\)(?:chrome|msedge|firefox|opera|brave|vivaldi|iexplore)\.exe$", _I)
_SHELL = re.compile(r"(?:^|\\)(?:cmd|powershell|pwsh|wscript|cscript|mshta)\.exe$", _I)
_SHELL_NAMES = "(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32)"
_STARTS_SHELL = re.compile(rf'^"?(?:(?:[^"]*\\)?{_SHELL_NAMES}\.exe\b|{_SHELL_NAMES}(?=["\s]|$))', _I)
# Names only: renaming the file defeats this, but many attackers do not bother.
_TOOLS = re.compile(
    r'(?:^|[\\/\s"])((?:mimikatz|kekeo|rubeus|certify|certipy|sharphound|sharpview|sharpup|sharpdump|sharpwmi|'
    r"sharpexec|sharprdp|seatbelt|safetykatz|lazagne|nanodump|ppldump|pplkiller|dumpert|spoolfool|spoolsample|"
    r"petitpotam|juicypotato(?:ng)?|rottenpotato|sweetpotato|roguepotato|efspotato|printspoofer|godpotato|"
    r"remcom(?:svc)?|akagi(?:_?(?:64|32))?|winpeas(?:x64|x86|any)?|inveigh|krbrelayup|kerbrute|crackmapexec|"
    r"gsecdump|pwdump\d?|fgdump|proc_doppel(?:64|32)?)\.exe)\b", _I)
_SPLIT_TEXT = re.compile(r"'\s*\)?\s*\+\s*\(?\s*'")      # ('ne'+'w-'+'item')
_SPLIT_LIMIT = 15
# Mimikatz gives its printers and libraries these names.
_TOOL_MARKS = re.compile(r"kiwi legit printer|gentilkiwi|mimi(?:spool|drv|lib|lsa)\b", _I)
# A command written as a list of character codes: 91,78,101,116,46 …
_CODES = re.compile(r"(?:\d{1,3}\s*,\s*){60,}\d{1,3}")
_LOOPBACK = ("127.0.0.1", "::1", "::%16777216")
_ADMIN_PIPES = {"svcctl": "service control", "atsvc": "scheduled tasks", "winreg": "the registry",
                "samr": "the list of accounts and groups"}
GUESSING_THRESHOLD = 5          # accounts or attempts …
GUESSING_WINDOW = 600           # … within this many seconds
ONE_ACCOUNT_THRESHOLD = 10      # one account: a service with an old password also fails
RDP_CONNECTIONS = 30            # connections from one address in the same window
# Looking around: each is ordinary, several different ones in ten minutes are not.
_LOOKING = {name: re.compile(pattern, _I) for name, pattern in {
    "whoami": r"\bwhoami(?:\.exe)?\b", "net user/group": r"\bnet1?(?:\.exe)?[\"']?\s+(?:user|group|localgroup|accounts)\b(?!.*/add)",
    "net view/share": r"\bnet1?(?:\.exe)?[\"']?\s+(?:view|share|use|session)\s*$", "nltest": r"\bnltest(?:\.exe)?\b",
    "systeminfo": r"\bsysteminfo(?:\.exe)?\b", "ipconfig /all": r"\bipconfig(?:\.exe)?[\"']?\s+/all",
    "tasklist": r"\btasklist(?:\.exe)?\b", "query user": r"\b(?:quser|query(?:\.exe)?[\"']?\s+(?:user|session))\b",
    "arp/route": r"\b(?:arp(?:\.exe)?[\"']?\s+-a|route(?:\.exe)?[\"']?\s+print)\b", "netstat": r"\bnetstat(?:\.exe)?\b",
    "dsquery/adfind": r"\b(?:dsquery|adfind)(?:\.exe)?\b", "cmdkey/klist": r"\b(?:cmdkey(?:\.exe)?[\"']?\s+/list|klist)\b",
}.items()}
LOOKING_THRESHOLD = 4


def _g(row: dict, *names: str) -> str:
    for name in names:
        if row.get(name) not in (None, ""):
            return str(row[name])
    return ""


def _base(path: str) -> str:
    return path.strip('"').split("\\")[-1].lower()


# Every rule yields (severity, score, category, MITRE, title, explanation).

def _tools(row):
    for field in ("Image", "ParentImage", "SourceImage", "OriginalFileName", "TargetFilename", "NewProcessName",
                  "ParentProcessName", "ProcessName", "RelativeTargetName", "ImagePath", "CommandLine"):
        found = _TOOLS.search(_g(row, field))
        if found:
            yield ("high", 80, "malware", "T1588.002", f"Known attack tool by name: {found.group(1).lower()}",
                   f"{field} = '{_g(row, field)[:200]}'. The name alone is not proof; check the file.")
            return


def _tool_marks(row):
    text = " ".join(str(v) for k, v in row.items() if isinstance(v, str) and k not in ("source_file", "_source_file"))
    found = _TOOL_MARKS.search(text)
    if found:
        yield ("high", 85, "malware", "T1588.002", "Trace of mimikatz", f"The event contains '{found.group(0)}'.")


def _process(row):
    image, parent = _g(row, "Image", "NewProcessName"), _g(row, "ParentImage", "ParentProcessName")
    command, parent_command = _g(row, "CommandLine"), _g(row, "ParentCommandLine")
    # Browser extensions talk to installed programs through cmd.exe.
    if _BROWSER.search(parent) and _SHELL.search(image) and not re.search(
            r"chrome-extension://|nativemessaging|\\\\\.\\pipe\\", command, _I):
        yield ("high", 78, "execution", "T1189", f"Browser started {_base(image)}",
               f"'{_base(parent)}' started '{command[:200] or image}'. A browser does this after an exploit.")
    if re.search(r"/i:\s*[\"']?https?://", command, _I):
        yield ("high", 82, "defense_evasion", "T1218.010", "Script from the internet run the regsvr32 way",
               f"'{command[:200]}' — regsvr32 options, whatever the program is called.")
    if (_base(parent) == "svchost.exe" and _base(image) in ("cmd.exe", "powershell.exe") and parent_command
            and not re.search(r"-s\s+Schedule|-k\s+netsvcs", parent_command, _I)
            and re.fullmatch(r'"?[^"]*?(?:cmd|powershell)(?:\.exe)?"?\s*', command, _I)):
        yield ("high", 78, "execution", "T1059.003", f"Windows service host opened an empty {_base(image)}",
               f"'{parent_command[:150]}' started '{command[:100]}' with nothing to run — typical of a remote shell.")
    if _base(image) == "werfault.exe" and re.search(r"-s\s+EventLog\b", parent_command, _I):
        yield ("medium", 55, "defense_evasion", "T1562.002", "The Event Log service crashed",
               "Windows Error Reporting was started for the Event Log service. Events may be missing after this.")


def _file(row):
    path, image = _g(row, "TargetFilename"), _g(row, "Image")
    if re.search(r"\\drivers\\etc\\hosts$", path, _I):
        yield ("medium", 52, "impact", "T1565.001", "The hosts file was changed",
               f"'{_base(image)}' wrote '{path}'. It decides where names lead; VPN and Docker change it too.")


def _library(row):
    image, library = _g(row, "Image"), _g(row, "ImageLoaded")
    if (_base(image) in ("wuauclt.exe", "spoolsv.exe", "lsass.exe", "services.exe", "winlogon.exe")
            and _INSTALLED.match(image) and _g(row, "Signed").lower() == "false"):
        printer = _base(image) == "spoolsv.exe"      # some printer drivers are unsigned
        yield ("medium" if printer else "high", 58 if printer else 80, "defense_evasion", "T1574.002",
               f"Unsigned library loaded into {_base(image)}", f"'{library}' has no signature.")


def _registry(row):
    key, value, image = _g(row, "TargetObject"), _g(row, "Details").strip(), _g(row, "Image")
    deleted = "delete" in _g(row, "EventType").lower()
    where = f"'{_base(image)}' {'deleted' if deleted else 'set'} '{key}'" + (f" = {value[:200]}" if value else "")
    if re.search(r"\\__PSLockdownPolicy$", key, _I) and deleted:
        yield ("medium", 60, "defense_evasion", "T1562.001", "PowerShell restrictions removed", where)
    if _g(row, "EventID", "event_id") != "13" or not value:
        return
    if (re.search(r"\\Microsoft\.PowerShell\\ExecutionPolicy$", key, _I)
            and re.fullmatch(r"unrestricted|bypass", value, _I)):
        yield ("medium", 50, "defense_evasion", "T1059.001", "PowerShell allowed to run any script", where)
    if (re.search(r"^HKU\\.+_Classes\\.+\\shell\\[^\\]+\\command(?:\\|$)", key, _I) and _STARTS_SHELL.match(value)):
        yield ("high", 80, "privilege_escalation", "T1548.002",
               "Windows command redirected to a shell for one user", where + " — used to get administrator rights "
               "without the usual question.")
    if re.search(r"\\IEAK\\GroupPolicy\\PendingGPOs\\Path", key, _I):
        yield ("high", 75, "persistence", "T1547", "Program start through a pending group policy", where)
    if re.search(r"\\Orchestrator\\UScheduler\\.+\\cmdLine$", key, _I) and _STARTS_SHELL.match(value):
        yield ("high", 80, "privilege_escalation", "T1068", "Shell scheduled through Windows Update", where)
    if re.search(r"\\Print\\Printers\\.+\\CopyFiles\\", key, _I) and re.search(r"\\[^\\]+\.dll$", value, _I):
        yield ("high", 78, "privilege_escalation", "T1547.012", "Library loaded through a printer setting", where)
    if re.search(r"\\SymbolicLinkValue$", key, _I) and image and not _INSTALLED.match(image):
        yield ("medium", 58, "privilege_escalation", "T1112", "Registry link made by a program outside the usual folders",
               where)
    account = re.search(r"\\SAM\\Domains\\Account\\Users\\Names\\([^\\]+)", key, _I)
    if account:
        hidden = account.group(1).endswith("$")
        yield ("high" if hidden else "medium", 75 if hidden else 55, "persistence", "T1136.001",
               "Hidden local account created" if hidden else "Local account created (registry)",
               f"Account '{account.group(1)}'.")
    if re.search(r"\\SAM\\Domains\\Builtin\\Aliases\\00000220\\C$", key, _I):
        yield ("medium", 55, "persistence", "T1098", "Members of the local Administrators group changed", where)
    if re.search(r"\\SAM\\Domains\\Account\\Users\\000001F4\\ForcePasswordReset$", key, _I):
        yield ("medium", 50, "persistence", "T1098", "Password of the built-in administrator changed", where)


def _connection(row):
    if _base(_g(row, "Image")) in ("explorer.exe", "mmc.exe") and _g(row, "Initiated").lower() in ("false", "0"):
        other = _g(row, "DestinationIp")
        if other not in _LOOPBACK:
            yield ("medium", 60, "lateral_movement", "T1021.003",
                   f"Another computer connected to {_base(_g(row, 'Image'))}",
                   f"Incoming connection, other side {other}. These programs are controlled remotely through DCOM.")


def _account_change(row):
    if _g(row, "SubjectUserSid") == "S-1-5-7" or _g(row, "SubjectUserName").upper() == "ANONYMOUS LOGON":
        yield ("high", 90, "privilege_escalation", "T1210", "Computer account changed by an anonymous user",
               f"Account '{_g(row, 'TargetUserName')}' was changed without a logon. Zerologon (CVE-2020-1472) leaves this trace.")


def _password_reset(row):
    if _g(row, "TargetUserName").endswith("$"):
        yield ("medium", 60, "credential_access", "T1098", "Password of a computer account reset by hand",
               f"'{_g(row, 'SubjectUserName')}' reset '{_g(row, 'TargetUserName')}'. Computers change these "
               f"passwords themselves.")


def _user_folder_rights(row):
    program = _g(row, "ProcessName")
    if "SeDebugPrivilege" in _g(row, "EnabledPrivilegeList") and program and not _INSTALLED.match(program):
        yield ("low", 35, "privilege_escalation", "T1134", "Debug rights taken by a program outside the usual folders",
               f"'{program}' can now read the memory of other programs. Installers do this too.")


def _file_transaction(row):
    program = _g(row, "ProcessName")
    if program and not _INSTALLED.match(program):
        yield ("low", 30, "defense_evasion", "T1055.013", "File transaction by a program outside the usual folders",
               f"'{program}'. Process Doppelganging uses this, and so do some installers.")


def _other_credentials(row):
    if re.search(r"\\(?:w3wp|httpd|nginx|tomcat\d*|sqlservr)\.exe$", _g(row, "ProcessName"), _I):
        yield ("medium", 60, "privilege_escalation", "T1078", "Web or database server logged on as another user",
               f"'{_base(_g(row, 'ProcessName'))}' used the password of '{_g(row, 'TargetUserName')}'.")


def _boot_options(row):
    if _g(row, "TestSigning") == "%%1842":
        yield ("medium", 60, "defense_evasion", "T1553.006", "Windows accepts test-signed drivers",
               "Windows started with test signing on.")
    if _g(row, "KernelDebug") == "%%1842":
        yield ("low", 30, "defense_evasion", "T1553.006", "Windows started with kernel debugging on",
               "Normal only on the computer of a driver developer.")


def _share(row):
    if re.match(r"^[a-z]:\\(?:windows(?:\\.*)?)?$", _g(row, "ShareLocalPath"), _I):
        yield ("medium", 58, "lateral_movement", "T1021.002", "System folder shared on the network",
               f"'{_g(row, 'SubjectUserName')}' shared '{_g(row, 'ShareLocalPath')}' as '{_g(row, 'ShareName')}'.")


def _browser_files(row):
    program = _g(row, "ProcessName")
    if (re.search(r"\\(?:Login Data|logins\.json|key[34]\.db|Local State)$", _g(row, "ObjectName"), _I)
            and program and not _BROWSER.search(program)):
        usual = bool(_INSTALLED.match(program))       # antivirus and backup read everything
        yield ("low" if usual else "medium", 30 if usual else 65, "credential_access", "T1555.003",
               "Saved browser passwords opened by another program",
               f"'{program}' opened '{_g(row, 'ObjectName')}'.")


def _network_share(row):
    user, ip = _g(row, "SubjectUserName"), _g(row, "IpAddress")
    target = _g(row, "RelativeTargetName")
    if user.endswith("$"):
        return
    who = f"'{user}' from {ip or 'an unknown address'}"
    if re.search(r"\\(?:ADMIN|[A-Z])\$$", _g(row, "ShareName"), _I) and re.search(r"\.(?:exe|dll|bat|ps1)$", target, _I):
        yield ("low", 35, "remote_administration", "T1021.002", "Program opened through an administrative share",
               f"{who} opened '{target}'. Administrators do this too.")
    if ip in _LOOPBACK:
        return
    if target.lower() == "eventlog":
        yield ("medium", 55, "defense_evasion", "T1562.002", "Event Log service reached from another computer",
               f"{who}. Log collection does this too; it is also how the service is crashed remotely.")
    elif target.lower() in _ADMIN_PIPES:
        yield ("low", 30, "remote_administration", "T1021.002",
               f"Remote access to {_ADMIN_PIPES[target.lower()]}", f"{who}, pipe '{target}'.")


def _group_listing(row):
    if _base(_g(row, "CallerProcessName")) in ("net.exe", "net1.exe"):
        yield ("low", 25, "discovery", "T1069.001", "Accounts or groups listed with the net command",
               f"'{_g(row, 'SubjectUserName')}' listed '{_g(row, 'TargetUserName')}'.")


def _exit_monitor(row):
    if _base(_g(row, "param1")) == "lsass.exe":
        yield ("medium", 68, "credential_access", "T1003.001", "Windows was asked to write out the memory of lsass.exe",
               f"Silent process exit for lsass.exe, requested by '{_g(row, 'param2')}'. It holds passwords.")


def _sql_command(row):
    if "xp_cmdshell" in flat_text(row.get("Data") or ""):
        yield ("medium", 60, "execution", "T1505.001", "Attempt to run commands through SQL Server",
               "xp_cmdshell was called and blocked, because it is switched off.")


def _command_of(row) -> str:
    """Event 800: the command itself; the rest is a description of the host."""
    parts = row.get("Data")
    parts = parts if isinstance(parts, (list, tuple)) else [parts]
    return "\n".join(str(p) for p in parts if p and "DetailSequence=" not in str(p))


def _powershell(row):
    text = flat_text(row.get("ScriptBlockText") or row.get("Data") or row.get("Payload") or "").replace("\\'", "'")
    pieces = len(_SPLIT_TEXT.findall(text))
    if pieces >= _SPLIT_LIMIT:
        yield ("high", 80, "malicious_script", "T1027", "PowerShell text cut into pieces to hide it",
               f"{pieces} joined pieces of text, beginning: {text[:200]}")
    host = re.search(r"HostApplication=(.*)", text)
    if host and _CODES.search(host.group(1)):
        yield ("high", 82, "malicious_script", "T1027", "PowerShell command written as character codes",
               f"PowerShell was started with: {host.group(1)[:200]}")
    if _g(row, "event_id", "EventID") == "800":         # 4104 is examined elsewhere
        command = _command_of(row)
        result = _examine(command)
        if result:
            severity, title, mitre, score = result["verdict"]
            yield (severity, score, "malicious_script", mitre, title, "The command " + "; ".join(result["does"]) + ".")
        for pattern, what, level in SUSPICIOUS_CMDLINE:
            if level in ("critical", "high") and re.search(pattern, command, _I):
                yield ("medium", 55, "execution", "T1059.001", f"Suspicious PowerShell command: {what}",
                       f"'{command.strip()[:200]}'")
                break


def _bits(row):
    url = _g(row, "url")
    if re.match(r"^(?:file:/+)?[a-z]:[\\/]", url, _I) and _SHELL.search(url.replace("/", "\\")):
        yield ("high", 75, "persistence", "T1197", "Download job that copies a shell from this computer",
               f"Job '{_g(row, 'name')}' takes '{url}' — such a job exists only to start a program when it ends.")
    tool = _base(_g(row, "processPath"))
    if tool in ("desktopimgdownldr.exe", "bitsadmin.exe"):
        yield ("medium", 55, "execution", "T1197", f"Download job made by {tool}",
               f"Job '{_g(row, 'jobTitle')}' for '{_g(row, 'jobOwner')}'.")


def _control_panel(row):
    path = _g(row, "ResolverFiredEvent_ExePath")
    if re.search(r"\\(?:Downloads|Temp|Desktop)\\.*\.cpl$", path, _I):
        yield ("medium", 65, "execution", "T1218.002", "Control Panel file run from a user folder", f"'{path}'.")


def _login_tool_fix(row):
    path = _g(row, "CompatibilityFixEvent_ExePath")
    if _base(path) in ("osk.exe", "sethc.exe", "utilman.exe", "magnify.exe", "narrator.exe"):
        yield ("medium", 60, "persistence", "T1546.011", "Compatibility fix applied to a logon-screen tool",
               f"'{path}', fix '{_g(row, 'CompatibilityFixEvent_FixName')}'. These tools run before logon.")


def _rdp_channel(row):
    if "ms_t120" in " ".join(str(v) for v in row.values() if isinstance(v, str)).lower():
        yield ("medium", 65, "lateral_movement", "T1210", "Remote Desktop probed for BlueKeep",
               "A client asked for the internal channel MS_T120 (CVE-2019-0708).")


def _rdp_tunnel(row):
    if _g(row, "EventXML_Param3", "Param3", "param3") in _LOOPBACK:
        yield ("medium", 68, "command_and_control", "T1572", "Remote Desktop logon from this same computer",
               f"User '{_g(row, 'EventXML_Param1', 'Param1', 'param1')}' came through a tunnel: the source "
               f"address is the computer itself.")


def _dcom_denied(row):
    if _g(row, "param2").lower() == "remote":
        yield ("medium", 55, "lateral_movement", "T1021.003", "Another computer was refused a DCOM start",
               f"'{_g(row, 'param7')}' from {_g(row, 'param9')} asked for {_g(row, 'param4')}.")


# (log, rules). The log is a word of the channel; "security" must match exactly,
# so that Microsoft-Windows-Security-SPP is not taken for the Security log.
_OWN_RULES = (
        ("sysmon", (1,), (_tools, _process)), ("sysmon", (10, 11, 17), (_tools,)), ("sysmon", (3,), (_connection,)),
        ("sysmon", (7,), (_library,)), ("sysmon", (12, 13), (_registry,)),
        ("security", (4688,), (_tools, _process)), ("security", (4742,), (_account_change,)),
        ("security", (4724,), (_password_reset,)), ("security", (4703,), (_tools, _user_folder_rights)),
        ("security", (4985,), (_tools, _file_transaction)), ("security", (4648,), (_other_credentials,)),
        ("security", (4826,), (_boot_options,)), ("security", (5142,), (_share,)),
        ("security", (4663,), (_tools, _browser_files)), ("security", (5145,), (_tools, _network_share)),
        ("security", (4798, 4799), (_group_listing,)),
        ("system", (7045,), (_tools,)), ("system", (10016,), (_dcom_denied,)),
        ("application", (3001,), (_exit_monitor,)), ("application", (15281,), (_sql_command,)),
        ("powershell", (400, 600, 800, 4103, 4104), (_powershell,)), ("bits-client", (3, 59), (_bits,)),
        ("application-experience", (17,), (_control_panel,)), ("application-experience", (500,), (_login_tool_fix,)),
        ("rdpcorets", (148,), (_rdp_channel,)), ("remoteconnectionmanager", (1149,), (_rdp_tunnel,)),
        ("sysmon", (11,), (_file,)), ("security", (4674, 5142, 5143, 5145, 6416), (_tool_marks,)),
        ("printservice", (307, 316, 808), (_tool_marks,)))
_RULES: dict[int, list] = defaultdict(list)
for _log, _ids, _checks in _OWN_RULES + _SERVER_RULES:
    for _id in _ids:
        _RULES[_id].append((_log, _checks))
_EXACT = {"security", "system", "application"}


def _in_log(log: str, channel: str) -> bool:
    return channel == log if log in _EXACT else log in channel


def _seconds(row: dict) -> float | None:
    try:
        return datetime.fromisoformat(_g(row, "timestamp").replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _repeated(eid: int, channel: str, row: dict) -> tuple | None:
    """(kind, source, account or what was done) of an event that matters only in numbers."""
    if channel == "security" and eid in (4768, 4771) and _g(row, "Status").lower() in ("0x6", "0x18"):
        user = _g(row, "TargetUserName").lower()
        return ("kerberos", _g(row, "IpAddress"), user) if user and not user.endswith("$") else None
    if channel == "application" and eid == 18456:
        client = re.search(r"CLIENT: ([^\]]+)", flat_text(row.get("Data") or ""))
        return "SQL Server", client.group(1) if client else "unknown", ""
    if channel == "application" and eid == 33205:
        text = flat_text(row.get("Data") or "")
        if "action_id:LGIF" in text:
            client = re.search(r"CLIENT: ([^\]\n]+)|client_ip:([^\n]+)", text)
            return "SQL Server", (client.group(1) or client.group(2)).strip() if client else "unknown", ""
    if "openssh" in channel and eid == 4:
        failed = re.search(r"Failed \w+ for (?:invalid user )?(\S*) from (\S+)", _g(row, "payload"))
        return ("SSH", failed.group(2), "") if failed else None
    if "rdpcorets" in channel and eid == 131:
        return "RDP", re.sub(r":\d+$", "", _g(row, "ClientIP")).strip("[]"), ""
    if eid == 4688 and channel == "security" or eid == 1 and "sysmon" in channel:
        command = _g(row, "CommandLine")
        for name, pattern in _LOOKING.items():
            if pattern.search(command):
                return "looking", _g(row, "SubjectUserName", "User"), name
    return None


_REPEATED_IDS = {1, 4, 131, 4688, 4768, 4771, 18456, 33205}


def _busiest(tries: list[tuple], distinct: bool) -> list[tuple]:
    """The tries of the ten minutes with most accounts (or attempts)."""
    tries = sorted(tries, key=lambda t: t[0])
    best, start = [], 0
    size = (lambda part: len({t[1] for t in part})) if distinct else len
    for end in range(len(tries)):
        while tries[end][0] - tries[start][0] > GUESSING_WINDOW:
            start += 1
        if size(tries[start:end + 1]) > size(best):
            best = tries[start:end + 1]
    return best


def _report_repeated(engine, key: str, tries: dict[tuple, list]) -> None:
    def add(severity, score, category, mitre, title, text, source, best):
        engine._add_finding(category, severity, title, text, key,
                            {"row_index": best[0][2], "source": source, "attempt_count": len(best)},
                            score=score, mitre=mitre)

    for (kind, source), items in tries.items():
        best = _busiest(items, distinct=kind in ("kerberos", "looking"))
        names = sorted({t[1] for t in best})
        if kind == "looking":
            if len(names) >= LOOKING_THRESHOLD:
                add("medium", 58, "discovery", "T1087", "Many questions about the computer in a short time",
                    f"'{source}' ran {', '.join(names)} within ten minutes. Attackers begin this way; support staff "
                    f"and management tools can do the same.", source, best)
        elif kind == "RDP":
            if len(best) >= RDP_CONNECTIONS:
                add("medium", 58, "credential_access", "T1110", f"Many Remote Desktop connections from {source}",
                    f"{len(best)} connections within ten minutes.", source, best)
        elif kind == "kerberos":
            if len(names) >= GUESSING_THRESHOLD:
                add("medium", 68, "credential_access", "T1110.003", f"One address tried many accounts: {source}",
                    f"{len(names)} accounts failed to log on from {source} within ten minutes: "
                    f"{', '.join(names[:15])}. One password tried on many accounts looks like this.", source, best)
                continue
            for user in {t[1] for t in items}:
                mine = _busiest([t for t in items if t[1] == user], distinct=False)
                if len(mine) >= ONE_ACCOUNT_THRESHOLD:
                    add("medium", 60, "credential_access", "T1110.001", f"Password of '{user}' guessed from {source}",
                        f"{len(mine)} failed Kerberos logons within ten minutes. A program with an old saved "
                        f"password does this too.", source, mine)
        elif len(best) >= GUESSING_THRESHOLD:
            add("medium", 62, "credential_access", "T1110.001", f"{kind} passwords guessed from {source}",
                f"{len(best)} failed {kind} logons from {source} within ten minutes.", source, best)


def detect_event_rules(engine, key: str, rows: list[dict]) -> None:
    fallback = re.sub(r"^evtx_", "", key.lower()).replace("%4", "/")
    tries: dict[tuple, list] = defaultdict(list)
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        try:
            eid = int(row.get("event_id") or row.get("EventID") or 0)
        except (TypeError, ValueError):
            continue
        if eid not in _RULES and eid not in _REPEATED_IDS:
            continue
        channel = _g(row, "channel", "Channel", "LogName").lower() or fallback
        if eid in _REPEATED_IDS:
            found = _repeated(eid, channel, row)
            when = _seconds(row) if found else None
            if when is not None:
                tries[found[:2]].append((when, found[2], idx))
        for log, checks in _RULES.get(eid, ()):
            if not _in_log(log, channel):
                continue
            for check in checks:
                for severity, score, category, mitre, title, text in check(row):
                    path = _g(row, "Image", "SourceImage", "NewProcessName", "ProcessName")
                    evidence = {"row_index": idx, "event_id": eid, "timestamp": _g(row, "timestamp")[:19]}
                    if path:
                        evidence.update(name=_base(path), path=path)
                    engine._add_finding(category, severity, title,
                                        f"Event {eid} at {evidence['timestamp']} — {text}",
                                        key, evidence, score=score, mitre=mitre)
    _report_repeated(engine, key, tries)
