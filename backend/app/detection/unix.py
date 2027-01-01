"""
detection/unix.py - Linux and macOS: what starts by itself, what runs, what was
typed, and what changed on disk.

Reads the artifacts of collectors/ir_collect.sh. The signatures in base.py are
about Windows; on these systems they would match ordinary commands (wget,
"arp -a") and miss a reverse shell in a cron job.
"""
from __future__ import annotations

import re

from app.detection.base import SUSPICIOUS_CMDLINE
from app.detection.generic import detect_generic

_TEMP = r"(?:/private)?/(?:tmp|var/tmp|dev/shm|run/shm)/"
_SHELL = r"(?:ba|z|da|k|c)?sh"
_FETCH = r"\b(?:curl|wget|fetch)\b"

# (pattern, what it is, severity, ATT&CK)
COMMANDS = [(re.compile(p, re.I), d, s, m) for p, d, s, m in [
    (r"/dev/(?:tcp|udp)/[\w.$-]+/\d|\b(?:nc|ncat|netcat)\b.{0,60}\s-(?:e|c)\s*\S*sh\b|mkfifo\b.{0,120}\b(?:nc|ncat|openssl)\b|"
     r"\bsocat\b.{0,80}\bexec:|socket\.socket.{0,200}(?:dup2|pty\.spawn|subprocess)",
     "Reverse shell", "critical", "T1059.004"),
    (r"display dialog.{0,300}hidden answer", "Fake password prompt (macOS infostealer)", "critical", "T1056.002"),
    (r"\bxmrig\b|stratum\+(?:tcp|ssl)://|\bminerd\b|\bkinsing\b|\bkdevtmpfsi\b", "Cryptocurrency miner", "high", "T1496"),
    (rf"{_FETCH}[^|;]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:{_SHELL}\b|(?:python[\d.]*|perl)\b(?!\s+-(?:m|c|\w*e)\b))|"
     rf"\b{_SHELL}\s+-c\s+[\"']?\$\({_FETCH}|\b{_SHELL}\s+<\({_FETCH}",
     "Downloaded script run directly", "high", "T1105"),
    (rf"base64\s+(?:-d|-D|--decode)\b[^;]*\|\s*(?:\S*/)?(?:{_SHELL}|python[\d.]*|perl)\b|"
     r"\b(?:exec|eval)\b.{0,40}b64decode", "Hidden (Base64) command run", "high", "T1027"),
    (rf"{_FETCH}[^|;&]*(?:-o|-O|--output)\s*{_TEMP}", "Download into a temporary folder", "high", "T1105"),
    (r"\bLD_PRELOAD=|/etc/ld\.so\.preload|\bDYLD_INSERT_LIBRARIES=", "Library injected into other programs", "high", "T1574.006"),
    (r"\bsecurity\s+(?:dump-keychain|find-(?:generic|internet)-password\b.*\s-\w*[wg])|login\.keychain(?:-db)?\b.{0,80}\b(?:zip|curl|tar|cp)\b",
     "Passwords read from the macOS keychain", "high", "T1555.001"),
    (r"(?:cat|cp|scp|tar|curl)\b[^;|]*(?:/etc/shadow\b|/\.ssh/id_[a-z0-9]+(?!\.pub)\b|/\.aws/credentials)",
     "Stored credentials read", "high", "T1552.001"),
    (r"history\s+-c\b|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0\b|ln\s+-s\w*\s+/dev/null\s+\S*_history|"
     r"(?:rm|shred|truncate)\b[^;|]*(?:_history\b|/var/log/)|>\s*/var/log/(?:auth|secure|wtmp|syslog)",
     "Traces removed", "high", "T1070"),
    (r"spctl\s+--(?:master|global)-disable|csrutil\s+disable|setenforce\s+0\b|"
     r"systemctl\s+(?:stop|disable)\s+(?:--now\s+)?(?:auditd|falcon|crowdstrike|osquery|wazuh|apparmor|clamav)|ufw\s+disable",
     "Protection switched off", "high", "T1562.001"),
    (r"chmod\s+(?:[ugoa]*\+\w*s|[2467][0-7]{3})\s", "File made to run as its owner (SUID)", "high", "T1548.001"),
    (r"(?:useradd|adduser)\b.*\s-u\s*0\b|echo\b.*NOPASSWD.*sudoers", "Hidden administrator access", "high", "T1136.001"),
    (rf"chmod\s+(?:\S*\+\S*x|[0-7]*[1357][0-7]*)\s+{_TEMP}", "Program prepared in a temporary folder", "medium", "T1222.002"),
    (r"xattr\s+(?:-\w+\s+)*-\w*[dc]\w*\s+(?:com\.apple\.quarantine)?", "macOS download warning removed", "medium", "T1553.001"),
    (r"chattr\s+\+i\b", "File made undeletable", "medium", "T1222.002"),
    (r"\b(?:ngrok|cloudflared|frpc|chisel|gsocket|gs-netcat)\b", "Tunnel to the outside", "medium", "T1572"),
]] + [(re.compile(p, re.I), d, s, "T1219") for p, d, s in SUSPICIOUS_CMDLINE if d.startswith("Remote access")]

_FROM_TEMP = re.compile(rf"(?:^|[\s\"'=;&|]){_TEMP}[^\s\"';&|]*[^\s\"';&|/](?![^\s\"';&|])", re.I)   # not a folder given as an option
_HIDDEN = re.compile(r"/\.(?!config/|local/|cargo/|nvm/|npm|rbenv/|pyenv/|rustup/|vscode|cursor|docker/|bun/|deno/|"
                     r"oh-my-zsh|asdf/|sdkman/|build-id/|antigravity|orbstack|lmstudio|claude|dotnet)[\w-]+/[^\s\"']*$")
_ROOTKITS = re.compile(r"^(?:diamorphine|reptile|suterusu|adore|knark|azazel|jynx|kbeast|puma|syslogk)", re.I)
# Tools that hand out a root shell when they are SUID.
_SHELL_LIKE = re.compile(r"/(?:(?:ba|z|da|k|c|a|fi)?sh|python[\d.]*|perl[\d.]*|ruby|php[\d.]*|node|lua|find|vim?|nano|less|more|awk|gawk|mawk|"
                         r"nmap|env|cp|tar|dd|xxd|socat|nc|docker)$")
_SUID_ODD = re.compile(rf"^(?:{_TEMP}|/home/|/root/|/Users/|/var/www/|/srv/|/etc/)")
_SYSTEM = re.compile(r"^/(?:usr/|s?bin/|lib|System/|Applications/|Library/|opt/|snap/)")

UNIX_PATH = re.compile(r"^(?:/|memfd:)")


def is_unix(rows: list[dict]) -> bool:
    """Is this list from Linux or macOS? By what most paths look like: a single
    file with an odd name must not change how the whole list is read."""
    paths = [str(r.get("path") or "") for r in rows if isinstance(r, dict)]
    unix = sum(bool(UNIX_PATH.match(p)) for p in paths)
    return unix > sum(bool(p) for p in paths) - unix


def _score(severity: str) -> int:
    return {"critical": 90, "high": 75, "medium": 50}.get(severity, 25)


def _add(engine, key, idx, row, category, severity, title, description, mitre, **extra):
    evidence = {"row_index": idx, **{k: str(v)[:400] for k, v in row.items() if v not in (None, "")}, **extra}
    engine._add_finding(category, severity, title, description[:600], key, evidence,
                        score=_score(severity), mitre=mitre)


def match(text: str):
    """(what it is, severity, ATT&CK) of the first, most serious, match or None."""
    return next(((d, s, m) for p, d, s, m in COMMANDS if p.search(text)), None)


# ── What starts by itself ──

_PLACES = {"cron": ("Cron job", "T1053.003"), "systemd": ("systemd unit", "T1543.002"),
           "launch": ("macOS launch item", "T1543.004"), "background": ("macOS background item", "T1547.015"),
           "shell_profiles": ("Shell startup file", "T1546.004")}


def detect_startup(engine, key: str, rows: list[dict]) -> None:
    kind, mitre = next((v for k, v in _PLACES.items() if k in key.lower()), ("Startup entry", "T1547"))
    profile = "shell_profiles" in key.lower()
    for idx, row in enumerate(rows):
        path, command = str(row.get("path") or ""), str(row.get("command") or "")
        name = row.get("name") or path
        if path == "/etc/ld.so.preload":
            _add(engine, key, idx, row, "persistence", "high", "Library loaded into every program (ld.so.preload)",
                 f"/etc/ld.so.preload loads {command}. This is rare on a healthy system and typical of rootkits.", "T1574.006")
            continue
        hit = match(command)
        if hit:
            _add(engine, key, idx, row, "persistence", hit[1], f"{kind}: {hit[0]}",
                 f"{kind} '{name}' ({path}) runs: {command[:300]}", mitre)
            continue
        program = str(row.get("program") or "") or command
        if _FROM_TEMP.search(program) and not profile:
            _add(engine, key, idx, row, "persistence", "high", f"{kind} starts a program from a temporary folder",
                 f"'{name}' ({path}) runs: {command[:300]}", mitre)
        elif _HIDDEN.search(program.split(" ")[0]) and not profile:
            _add(engine, key, idx, row, "persistence", "medium", f"{kind} starts a program from a hidden folder",
                 f"'{name}' ({path}) runs: {command[:300]}", mitre)
        elif row.get("signed_by") in ("unsigned", "ad hoc (no identity)") and not program.startswith("/opt/homebrew/"):
            _add(engine, key, idx, row, "persistence", "medium", f"{kind} starts an unsigned program",
                 f"'{name}' ({path}) runs {program[:300]}, which nobody signed.", mitre)


# ── What runs ──

def detect_unix_processes(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        path, command = str(row.get("path") or ""), str(row.get("cmdline") or "")
        who = f"Process '{row.get('name')}' (PID {row.get('pid')}, user {row.get('user')})"

        def add(severity, title, text, mitre):
            _add(engine, key, idx, row, "process_anomaly", severity, title, f"{who} {text}", mitre)
        hit = match(command)
        if hit:
            add(hit[1], f"Suspicious process: {hit[0]}", f"command: {command[:300]}", hit[2])
        gone = path.endswith(" (deleted)")
        if "memfd:" in path:
            add("high", "Program running from memory only", f"has no file on disk: {path}", "T1620")
        elif re.match(_TEMP, path):
            add("high", "Program running from a temporary folder", f"runs {path}", "T1036.005")
        elif gone and not _SYSTEM.match(path):
            add("high", "Running program was deleted from disk", f"runs {path}", "T1070.004")
        elif gone:
            add("low", "Running program was replaced on disk", f"runs {path}. Usual after an update.", "T1070.004")
        elif _HIDDEN.search(path):
            add("medium", "Program running from a hidden folder", f"runs {path}", "T1564.001")
        if re.match(r"\[[\w:/.-]+\]\s*$", command) and path:
            add("high", "Program pretends to be a kernel thread", f"calls itself {command} but runs {path}", "T1036.004")
        if row.get("ld_preload"):
            odd = re.search(_TEMP, row["ld_preload"]) or "/." in row["ld_preload"]
            add("high" if odd else "low", "Library injected into a process (LD_PRELOAD)",
                f"loads {row['ld_preload']}", "T1574.006")


# ── What was typed ──

def detect_shell_history(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        command = str(row.get("command") or "")
        hit = match(command)
        if hit:
            # Installers of ordinary tools are run with "curl ... | sh" too.
            severity = "medium" if hit[0] == "Downloaded script run directly" and hit[1] == "high" else hit[1]
            _add(engine, key, idx, row, "execution", severity, f"Command history: {hit[0]}",
                 f"User {row.get('user')} typed: {command[:300]}", hit[2])


# ── Accounts and files ──

def detect_accounts(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        name, shell = row.get("name"), str(row.get("shell") or "")
        if str(row.get("uid")) == "0" and name not in ("root", "toor"):
            _add(engine, key, idx, row, "persistence", "critical", "Second account with full (root) rights",
                 f"Account '{name}' has user id 0, the same as root.", "T1136.001")
        if row.get("password") == "EMPTY" and not shell.endswith(("nologin", "false")):
            _add(engine, key, idx, row, "persistence", "high", "Account without a password",
                 f"Account '{name}' can log in with an empty password.", "T1078.003")


def detect_sudo_rules(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        if re.search(r"NOPASSWD:\s*ALL\b", str(row.get("line") or "")):
            _add(engine, key, idx, row, "persistence", "medium", "Full rights without a password (sudo)",
                 f"{row.get('path')}: {row.get('line')}. Normal on cloud machines, otherwise check who added it.", "T1548.003")


def detect_kernel_modules(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        if _ROOTKITS.match(str(row.get("name") or "")):
            _add(engine, key, idx, row, "malware", "critical", "Kernel module named like a known rootkit",
                 f"Module '{row.get('name')}' is loaded.", "T1014")


def detect_suid(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        path = str(row.get("path") or "")
        if _SUID_ODD.match(path) or _SHELL_LIKE.search(path):
            _add(engine, key, idx, row, "suspicious_file", "high", "SUID program that gives away its owner's rights",
                 f"{path} ({row.get('mode')}, owner {row.get('owner')}) runs with the rights of its owner.", "T1548.001")


def detect_recent_files(engine, key: str, rows: list[dict]) -> None:
    if not is_unix(rows):
        detect_generic(engine, key, rows)
        return
    for idx, row in enumerate(rows):
        path, mode = str(row.get("path") or ""), str(row.get("mode") or "")
        if "x" in mode and re.match(_TEMP, path):
            _add(engine, key, idx, row, "suspicious_file", "medium", "Program file in a temporary folder",
                 f"{path} ({mode}, owner {row.get('owner')}), modified {row.get('modified')}", "T1036.005")


def detect_changed_system_files(engine, key: str, rows: list[dict]) -> None:
    for idx, row in enumerate(rows):
        path = str(row.get("path") or "")
        program = bool(re.search(r"/s?bin/|/lib(?:64|exec)?/.*\.so|/security/pam_", path))
        _add(engine, key, idx, row, "suspicious_file", "high" if program else "low",
             "System program differs from its package" if program else "System file differs from its package",
             f"{path} is not what the package installed ({row.get('flags')}).", "T1554")
