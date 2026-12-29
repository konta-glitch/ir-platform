"""
detection/sysmon.py — Sysmon (Microsoft-Windows-Sysmon/Operational) detection.

Sysmon is the single highest-value optional Windows telemetry source: when
present it provides process creation with full command lines (Event 1),
network connections (3), image loads (7), CreateRemoteThread (8), process
access (10), file creation (11), registry ops (12/13), named pipes (17/18),
and process tampering (25). EVTX-ATTACK-SAMPLES is ~60% Sysmon-based, and
Sysmon Event 1 alone appears in 145 of 278 samples — so handling Sysmon
roughly doubles how many real attack techniques we can see.

Design principle — REUSE, don't duplicate: Sysmon Event 1 carries the same
"a process ran with this command line and this parent" information as
Windows Event 4688 / the live process listing, so it runs through the SAME
SUSPICIOUS_CMDLINE / suspicious-path / parent-child signatures the
processes.py detector already uses. We do NOT write per-sample rules (that
would be training on the test set and would false-positive on clean
systems); we apply the existing technique signatures to Sysmon's richer
data. Only genuinely Sysmon-specific signals (in-memory injection via
Event 8/10, named-pipe lateral movement via 17/18, process tampering via
25) get new dedicated logic, because those have no equivalent in the
built-in Windows logs at all.
"""

from __future__ import annotations
import re

from app.detection.base import SUSPICIOUS_CMDLINE, LOLBINS, location_of

# Office / browser / server processes whose child processes are suspicious —
# same set processes.py uses, kept here so the Sysmon path applies identical
# parent-child logic to Sysmon's ParentImage→Image data.
SUSPICIOUS_PARENTS = {
    "winword.exe": ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"],
    "excel.exe": ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"],
    "outlook.exe": ["powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"],
    "powerpnt.exe": ["powershell.exe", "cmd.exe", "wscript.exe"],
    "w3wp.exe": ["cmd.exe", "powershell.exe", "net.exe", "whoami.exe"],
    "sqlservr.exe": ["cmd.exe", "powershell.exe"],
    "mshta.exe": ["powershell.exe", "cmd.exe", "rundll32.exe"],
    "wmiprvse.exe": ["cmd.exe", "powershell.exe", "wscript.exe"],  # WMI lateral exec
    "services.exe": ["cmd.exe", "powershell.exe"],
}

# Processes whose access to lsass.exe is a credential-dumping signal
# (Sysmon Event 10). Legitimate accessors (AV, the OS itself) are
# allowlisted to cut false positives.
LSASS_ACCESS_ALLOWLIST = {
    "wininit.exe", "services.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
    "svchost.exe", "msmpeng.exe", "msascuil.exe", "nissrv.exe",
    "sentinelagent.exe", "csfalconservice.exe", "cb.exe", "cbcomms.exe",
}


# ── What is normal on every Windows ──────────────────────────────────────
# Checked against 784,000 events of clean computers (evtx-baseline). A name
# alone proves nothing (malware is called svchost.exe too), so these look at
# the full path.
_SYSTEM_PATH = re.compile(
    r"^(?:\\\?\?\\)?(?:[a-z]:\\(?:windows\\(?:system32|syswow64|winsxs|servicing|microsoft\.net)|program files(?: \(x86\))?"
    r"|programdata\\microsoft\\windows defender)|%+(?:systemroot|windir)%+\\(?:system32|syswow64)"
    r"|%+programfiles(?:\(x86\))?%+|\\?systemroot\\(?:system32|syswow64)|system32|syswow64)\\", re.I)
_WINDOWS_LIBRARY = re.compile(
    r"^\"?(?:[a-z]:\\windows|%+(?:systemroot|windir)%+|\\?systemroot)\\(?:system32|syswow64)\\(?!.*\.\.)", re.I)
_INTERPRETER = re.compile(
    r"\b(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?\b"
    r"|comspec|https?://", re.I)


def _in_system_path(path: str) -> bool:
    return bool(_SYSTEM_PATH.match(path.strip().strip('"')))


def _ordinary_program(command: str) -> bool:
    """Starts a program installed in the usual place, not through a script host."""
    return _in_system_path(command) and not _INTERPRETER.search(command)


def _get(row, keys, default=""):
    for k in keys:
        if k in row and row[k] not in (None, ""):
            return str(row[k])
    return default


def detect_sysmon(engine, key: str, rows: list[dict]) -> None:
    # Build a PID→image map for context on later events
    pid_image = {}
    for r in rows:
        if _get(r, ["EventID"]) == "1":
            pid_image[_get(r, ["ProcessId"])] = _get(r, ["Image"]).split("\\")[-1].lower()

    for idx, row in enumerate(rows):
        eid = _get(row, ["EventID"])

        if eid == "1":
            _sysmon_process_create(engine, key, idx, row)
        elif eid == "3":
            _sysmon_network(engine, key, idx, row, pid_image)
        elif eid == "8":
            _sysmon_remote_thread(engine, key, idx, row)
        elif eid == "10":
            _sysmon_process_access(engine, key, idx, row)
        elif eid == "11":
            _sysmon_file_create(engine, key, idx, row)
        elif eid in ("17", "18"):
            _sysmon_named_pipe(engine, key, idx, row)
        elif eid == "25":
            _sysmon_process_tampering(engine, key, idx, row)
        elif eid == "13":
            _sysmon_registry(engine, key, idx, row)
        elif eid == "6":
            _sysmon_driver_load(engine, key, idx, row)


def _sysmon_process_create(engine, key, idx, row):
    """Event 1 — reuse the full SUSPICIOUS_CMDLINE / path / parent-child stack."""
    image = _get(row, ["Image"])
    cmdline = _get(row, ["CommandLine"])
    parent_image = _get(row, ["ParentImage"])
    parent_cmd = _get(row, ["ParentCommandLine"])
    pid = _get(row, ["ProcessId"])
    name = image.split("\\")[-1].lower()
    parent_name = parent_image.split("\\")[-1].lower()
    hashes = _get(row, ["Hashes"])

    evidence = {
        "row_index": idx, "pid": pid, "name": name, "path": image,
        "cmdline": cmdline[:300], "parent": parent_name,
        "hashes": hashes[:200],
    }

    # 1) Suspicious command-line patterns (the big one — ~70 signatures)
    full_text = f"{image} {cmdline}"
    for pattern, desc, sev in SUSPICIOUS_CMDLINE:
        if re.search(pattern, full_text, re.IGNORECASE):
            engine._add_finding(
                "process_anomaly", sev,
                f"Sysmon: suspicious process command ({desc})",
                f"Process '{name}' (PID {pid}) command line exhibits {desc}. "
                f"Command: {cmdline[:200]}",
                key, evidence,
                score=80 if sev in ("critical", "high") else 50, mitre="T1059",
            )
            break  # one cmdline finding per process is enough

    # 2) Suspicious execution path
    for pattern, desc, sev in engine._check_suspicious_paths(image, proc_name=name):
        engine._add_finding(
            "process_anomaly", sev,
            f"Sysmon: process from suspicious location ({desc})",
            f"Process '{name}' (PID {pid}) ran from: {image}",
            key, evidence,
            score=60, mitre="T1036",
        )
        break

    # 3) Suspicious parent-child (Office macro, WMI exec, etc.)
    if parent_name in SUSPICIOUS_PARENTS and name in SUSPICIOUS_PARENTS[parent_name]:
        engine._add_finding(
            "process_anomaly", "high",
            f"Sysmon: suspicious parent-child ({parent_name} → {name})",
            f"'{parent_name}' spawned '{name}' (PID {pid}) — common "
            f"macro/exploit/lateral-execution pattern. Parent cmd: {parent_cmd[:150]}",
            key, evidence,
            score=80, mitre="T1566.001",
        )

    # 4) LOLBin with network/download indicators in the command
    if name in LOLBINS:
        engine.evidence_index["lolbins"].append(evidence)


def _sysmon_network(engine, key, idx, row, pid_image):
    """Event 3 — network connection. Flag suspicious ports / LOLBin-initiated conns."""
    from app.detection.network import SUSPICIOUS_PORTS
    image = _get(row, ["Image"])
    name = image.split("\\")[-1].lower()
    dport = _get(row, ["DestinationPort"])
    dip = _get(row, ["DestinationIp"])
    try:
        dport_i = int(dport) if dport else None
    except ValueError:
        dport_i = None

    evidence = {"row_index": idx, "name": name, "path": image,
                "remote": f"{dip}:{dport}", "pid": _get(row, ["ProcessId"])}

    if dport_i in SUSPICIOUS_PORTS:
        engine._add_finding(
            "network_anomaly", "high",
            f"Sysmon: connection to suspicious port {dport_i}",
            f"'{name}' connected to {dip}:{dport_i} — {SUSPICIOUS_PORTS[dport_i]}",
            key, evidence, score=70, mitre="T1571",
        )
    # LOLBin making an external network connection is inherently suspicious
    elif name == "msiexec.exe" and dip and _in_system_path(image):
        # Windows Installer downloads packages itself; attackers use that too.
        engine._add_finding(
            "network_anomaly", "low",
            "Sysmon: Windows Installer made a network connection",
            f"msiexec.exe connected to {dip}:{dport} — normal for many installers; "
            f"check which package was installed at that time.",
            key, evidence, score=25, mitre="T1218.007",
        )
    elif name in LOLBINS and dip and not dip.startswith(("127.", "::1", "0.0", "169.254", "fe80")):
        engine._add_finding(
            "network_anomaly", "high",
            f"Sysmon: LOLBin '{name}' made a network connection",
            f"Living-off-the-land binary '{name}' connected to {dip}:{dport} — "
            f"LOLBins rarely make outbound connections in normal use; common in "
            f"download-and-execute / C2 patterns.",
            key, evidence, score=70, mitre="T1105",
        )


def _sysmon_remote_thread(engine, key, idx, row):
    """Event 8 — CreateRemoteThread = classic process injection."""
    source = _get(row, ["SourceImage"]).split("\\")[-1].lower()
    target = _get(row, ["TargetImage"]).split("\\")[-1].lower()
    source_path = _get(row, ["SourceImage"])
    if source in ("csrss.exe", "msmpeng.exe") and _in_system_path(source_path) and target != "lsass.exe":
        return      # Ctrl+C handling in consoles, and Defender scanning a process
    evidence = {"row_index": idx, "name": source, "source": source, "target": target}
    # Injection INTO lsass or a system process, or FROM an unusual source
    engine._add_finding(
        "defense_evasion", "high",
        f"Sysmon: remote thread injection ({source} → {target})",
        f"'{source}' created a remote thread in '{target}' (Event 8) — "
        f"CreateRemoteThread is a core process-injection primitive used to run "
        f"code inside another process's address space.",
        key, evidence, score=80, mitre="T1055",  # Process Injection
    )


def _sysmon_process_access(engine, key, idx, row):
    """Event 10 — process access. Access to lsass.exe = credential dumping."""
    source = _get(row, ["SourceImage"]).split("\\")[-1].lower()
    target = _get(row, ["TargetImage"]).split("\\")[-1].lower()
    access = _get(row, ["GrantedAccess"])
    call_trace = _get(row, ["CallTrace"])

    if target != "lsass.exe":
        return
    source_path = _get(row, ["SourceImage"])
    trace = call_trace.lower()
    dumping = any(lib in trace for lib in ("dbghelp", "dbgcore", "comsvcs"))
    unknown = "unknown" in trace        # code that belongs to no file on disk
    installed = _in_system_path(source_path)
    try:
        rights = int(access, 16)
    except ValueError:
        rights = 0x10                   # not recorded: assume it could read
    ordinary = installed and source not in LOLBINS - {"msiexec.exe"}
    can_read = bool(rights & 0x10)
    if not can_read:
        # Two ways round the read right: take over a handle that another program
        # already has (0x40), or copy the process and read the copy (0x80).
        if not rights & 0xC0 or (ordinary and not dumping and not unknown):
            return
    if source in LSASS_ACCESS_ALLOWLIST and installed and not dumping:
        return

    # 0x1410 is what every "list the running processes" call asks for.
    only_listing = rights in (0x1410, 0x410) and not unknown
    if dumping or unknown:
        severity, score = "critical", 90
    elif ordinary:
        severity, score = "low", 30
    elif only_listing:
        severity, score = "medium", 55
    else:
        severity, score = "high", 78
    why = ("The call came through a memory-dump library." if dumping else
           "The call came from code that is not in any file on disk." if unknown else
           "The program is installed in the usual place and nothing points to a dump."
           if severity == "low" else
           "The requested rights are also used to list running processes." if only_listing else
           "Verify that the program is a legitimate security tool.")
    engine._add_finding(
        "credential_access", severity,
        f"Sysmon: lsass.exe memory access by '{source}'",
        f"'{source_path or source}' opened lsass.exe with rights "
        + ("to read its memory" if can_read else
           "to copy it or take over its open handles, which can be used to read its memory indirectly")
        + f" (Event 10, access {access}); that is how passwords are dumped. {why}",
        key, {"row_index": idx, "name": source, "source": source, "path": source_path,
              "target": target, "granted_access": access, "call_trace": call_trace[:200]},
        score=score, mitre="T1003.001",  # LSASS Memory
    )


def _sysmon_file_create(engine, key, idx, row):
    """Event 11 — file creation. Flag executables/scripts dropped in suspicious paths."""
    target = _get(row, ["TargetFilename"])
    image = _get(row, ["Image"]).split("\\")[-1].lower()
    if not target:
        return
    if not re.search(r"\.(exe|dll|ps1|vbs|js|bat|cmd|scr|hta|jar|lnk)$", target, re.IGNORECASE):
        return
    name = target.split("\\")[-1]
    if re.match(r"__PSScriptPolicyTest_", name, re.I):
        return      # PowerShell writes and deletes this file at every start
    evidence = {"row_index": idx, "name": name, "path": target, "creator": image}

    if re.search(r"\\Start Menu\\Programs\\Startup\\", target, re.I):
        engine._add_finding(
            "persistence", "medium", "Sysmon: file placed in the Startup folder",
            f"'{image}' created '{target}' — it will start at every logon.",
            key, evidence, score=60, mitre="T1547.001")
        return
    place = next((d for _, d, sev in engine._check_suspicious_paths(target, proc_name=name)
                  if sev in ("critical", "high", "medium")), None)
    if place is None:
        return
    # Every installer unpacks programs into Temp and every browser saves them
    # into Downloads. What matters is who wrote the file, or an odd place.
    compiled = re.search(r"\\([a-z0-9_]{8})\\\1\.dll$", target, re.I)       # PowerShell Add-Type
    by_dropper = not compiled and (
        image in (LOLBINS - {"msiexec.exe"}) or image in SUSPICIOUS_PARENTS
        or image in ("system", "mstsc.exe"))    # "System" = written over the network
    odd_place = any(x in place for x in ("Public", "Recycle", "PerfLogs", "Windows root"))
    if by_dropper or odd_place:
        engine._add_finding(
            "execution", "medium",
            "Sysmon: executable/script dropped in suspicious location",
            f"'{image}' created '{target}' ({location_of(place)}).",
            key, evidence, score=45, mitre="T1105")
    else:
        engine._add_finding(
            "execution", "low",
            "Sysmon: program or script written to a temporary or download folder",
            f"'{image}' created '{target}' — usual for installers and downloads.",
            key, evidence, score=15, mitre="T1105")


def _sysmon_named_pipe(engine, key, idx, row):
    """Events 17/18 — named pipe create/connect. Known C2/lateral-tool pipe names."""
    pipe = _get(row, ["PipeName"])
    image = _get(row, ["Image"]).split("\\")[-1].lower()
    if not pipe:
        return
    # Named pipes used by known offensive tools (Cobalt Strike default patterns,
    # PsExec, Metasploit). These are high-signal because legit software rarely
    # uses these specific names.
    # Each pattern describes the whole name: a loose r"\\d{4,}" matched every pipe
    # with a process id or a time in it, PowerShell's own included.
    KNOWN_BAD_PIPES = [
        (r"^\\?msagent_[0-9a-f]+", "Cobalt Strike default pipe"),
        (r"^\\?MSSE-\d+-server", "Cobalt Strike named pipe"),
        (r"^\\?postex_", "Cobalt Strike post-exploitation pipe"),
        (r"^\\?status_[0-9a-f]+$", "Cobalt Strike pipe pattern"),
        (r"^\\?psexesvc", "PsExec service pipe"),
        (r"-\d+-(?:stdin|stdout|stderr)$", "PsExec-style pipe under another name"),
        (r"^\\?paexec", "PAExec pipe"),
        (r"^\\?remcom_", "RemCom lateral tool pipe"),
        (r"^\\?csexecsvc", "CSExec pipe"),
        (r"^\\?\d{4,}$", "Metasploit-style numeric pipe"),
        (r"^\\?[^\\]+\\pipe\\", "fake path to a system pipe, used to steal the SYSTEM token"),
    ]
    for pattern, desc in KNOWN_BAD_PIPES:
        if re.search(pattern, pipe, re.IGNORECASE):
            engine._add_finding(
                "lateral_movement", "high",
                f"Sysmon: suspicious named pipe ({desc})",
                f"'{image}' used named pipe '{pipe}' — matches {desc}. Named pipes "
                f"are used by lateral-movement and C2 frameworks for inter-process "
                f"and remote communication.",
                key, {"row_index": idx, "name": image, "pipe": pipe},
                score=72, mitre="T1021.002",
            )
            break


def _sysmon_process_tampering(engine, key, idx, row):
    """Event 25 — process tampering (process hollowing / herpaderping)."""
    image = _get(row, ["Image"])
    name = image.split("\\")[-1].lower()
    ttype = _get(row, ["Type"])
    engine._add_finding(
        "defense_evasion", "high",
        f"Sysmon: process tampering detected ({ttype})",
        f"Process '{name}' was tampered with (Event 25, type '{ttype}') — "
        f"indicates process hollowing or herpaderping, where a legitimate "
        f"process image is replaced in memory to disguise malicious code.",
        key, {"row_index": idx, "name": name, "path": image, "tamper_type": ttype},
        score=82, mitre="T1055.012",  # Process Hollowing
    )


def _autostart_entry(target: str, value: str) -> tuple | None:
    """(what it is, severity, technique) for a registry value that starts
    something, or None. Judged by the value name and by what it starts: under
    \\Services\\ alone Windows writes thousands of harmless values."""
    t, v = target.lower(), value.strip()
    if not v:
        return None
    severity = "low" if _ordinary_program(v) else "medium"
    if re.search(r"\\currentversion\\(?:policies\\explorer\\)?run(?:once|onceex|services|servicesonce)?\\", t):
        return "program that starts at logon", severity, "T1547.001"
    if re.search(r"\\services\\[^\\]+\\(?:parameters\\)?servicedll$", t):
        # The System log never shows this one, and Windows' own service libraries
        # are all in the Windows folder: RDP Wrapper replaces the Remote Desktop
        # library with one in Program Files.
        return None if _WINDOWS_LIBRARY.match(v) else ("service library", "medium", "T1543.003")
    if re.search(r"\\services\\[^\\]+\\imagepath$", t):
        # An ordinary service is already reported from the System log.
        return ("service program", "medium", "T1543.003") if severity == "medium" else None
    if re.search(r"\\winlogon\\(?:shell|userinit)$", t):
        normal = re.fullmatch(r'(?:explorer\.exe|(?:[a-z]:\\windows\\system32\\)?userinit\.exe,?)', v, re.I)
        return None if normal else ("changed Windows logon program", "high", "T1547.004")
    found = re.search(r"\\image file execution options\\([^\\]+)\\(debugger|globalflag|verifierdlls)$", t)
    if found:
        login_tool = found.group(1) in ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe",
                                        "displayswitch.exe", "atbroker.exe")
        return ("program replaced by another one", "high" if login_tool else "medium",
                "T1546.008" if login_tool else "T1546.012")
    if re.search(r"\\silentprocessexit\\[^\\]+\\monitorprocess$", t):
        return "program started when another one closes", "medium", "T1546.012"
    if t.endswith("\\appinit_dlls") or (t.endswith("\\loadappinit_dlls") and "1)" in v):
        return "library loaded into every program", "medium", "T1546.010"
    if "\\services\\portproxy\\" in t:
        return "port forwarding", "medium", "T1090.001"
    if t.endswith("\\services\\ntds\\directoryserviceextpt"):
        return "library loaded into LSASS", "high", "T1547.008"
    found = re.search(r"\\services\\(windefend|wdfilter|wdnisdrv|wdnissvc|sense|mpssvc|wscsvc|eventlog|sysmon(?:64|drv)?)"
                      r"\\start$", t)
    if found and re.search(r"0x0*4\)", v):
        return "security service disabled", "high", "T1562.001"
    if "\\lanmanserver\\shares\\" in t and "\\shares\\security\\" not in t:
        return "new shared folder", "medium", "T1135"
    if t.endswith("\\lanmanserver\\parameters\\nullsessionpipes"):
        return "pipes open without a password", "medium", "T1112"
    return None


def _sysmon_registry(engine, key, idx, row):
    """Event 13 — a registry value was set. Autostart and persistence values."""
    target = _get(row, ["TargetObject"])
    image = _get(row, ["Image"]).split("\\")[-1].lower()
    details = _get(row, ["Details"])
    found = _autostart_entry(target, details) if target else None
    if not found:
        return
    what, severity, technique = found
    engine._add_finding(
        "persistence", severity,
        f"Sysmon: autorun/persistence registry modification ({what})",
        f"'{image}' set registry value '{target}' = {details[:200]}",
        key, {"row_index": idx, "name": image, "key": target, "value": details[:200]},
        score={"high": 75, "medium": 55}.get(severity, 25), mitre=technique,
    )


def _sysmon_driver_load(engine, key, idx, row):
    """Event 6 — driver load. Flag unsigned drivers (BYOVD attacks)."""
    image = _get(row, ["ImageLoaded"])
    signed = _get(row, ["Signed"]).lower()
    signature = _get(row, ["Signature"])
    name = image.split("\\")[-1].lower() if image else ""
    if signed == "false":
        engine._add_finding(
            "privilege_escalation", "high",
            f"Sysmon: unsigned driver loaded ({name})",
            f"Unsigned driver '{image}' was loaded (Event 6) — unsigned/untrusted "
            f"drivers are the core of Bring-Your-Own-Vulnerable-Driver (BYOVD) "
            f"attacks used to disable security tools or gain kernel execution.",
            key, {"row_index": idx, "name": name, "path": image, "signature": signature},
            score=75, mitre="T1068",
        )
