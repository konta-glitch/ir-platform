"""
detection/attack_scripts.py — what scripts on this host were written to do.

Single keywords in PowerShell logs are noise: every module contains some. A
script that reads browser data AND looks for a bank or bookkeeping site AND has
a Telegram bot in it is not. On a real case exactly that script was in the log
and the report called it "medium: web request", so this module looks at whole
scripts and at combinations.

It also lists what was sent to the host through ScreenConnect: the program logs
the name of every file it transfers and runs.
"""
from __future__ import annotations

import re
from collections import defaultdict

from app.event_content import flat_text

_TELEGRAM_TOKEN = re.compile(r"\b(\d{8,12}):[A-Za-z0-9_-]{30,50}\b")
_TELEGRAM = re.compile(r"api\.telegram\.org|BOT_?TOKEN|sendMessage|sendDocument|telegram", re.I)
_CHAT_ID = re.compile(r"chat_?id\"?\s*[=:]\s*[\"']?(-?\d{6,16})", re.I)
_DISCORD = re.compile(r"discord(?:app)?\.com/api/webhooks/(\d+)", re.I)
_BROWSER = re.compile(r"user data\\|local state|\\history\b|history db|places\.sqlite|"
                      r"(?:chrome|edge|brave|firefox)[^\n]{0,40}(?:history|profile)", re.I)
_BROWSER_SECRETS = re.compile(r"login data\b|logins\.json|key4\.db|network\\cookies|"
                              r"cookies\.sqlite|\\web data\b", re.I)
_TARGETS = {
    "QuickBooks / Intuit": r"qbo\\?\.intuit|quickbooks|intuit\\?\.com",
    "Coinbase": r"coinbase", "Kraken": r"kraken\\?\.com", "Gemini (crypto)": r"gemini\\?\.com",
    "Binance": r"binance", "MetaMask": r"metamask", "PayPal": r"paypal\\?\.com",
    "Stripe": r"dashboard\\?\.stripe", "Xero": r"xero\\?\.com",
    "banks": r"chase\\?\.com|wellsfargo|bankofamerica|capitalone|citi(?:bank)?\\?\.com",
}
_TARGETS = {name: re.compile(p, re.I) for name, p in _TARGETS.items()}
_HIDES = re.compile(r"attributes\s*=\s*['\"]?hidden|attrib(?:\.exe)?\s+\+[hs]", re.I)
_KILLS = re.compile(r"stop-process|taskkill|stop-service", re.I)
_DELETES = re.compile(r"remove-item[^\n]{0,120}-(?:recurse|force)|sc(?:\.exe)?\s+delete|takeown", re.I)
_RMM_REMOVER = re.compile(r"rmm[^\n]{0,30}remov(?:er|al)|remove-rmm", re.I)
_RMM_NAMES = re.compile(r"netlock|rmm\.agent|screenconnect|anydesk|simplehelp|teamviewer|"
                        r"atera|splashtop|action1|centrastage|rustdesk", re.I)
_LOCAL_PATH = re.compile(r"[\"']([A-Za-z]:\\[^\"'\r\n$*%]{1,120})[\"']")
# Every computer has these. As "malicious" indicators they would only do harm.
_COMMON_FOLDER = re.compile(
    r"^[A-Za-z]:\\(?:users|windows(?:\\(?:system32|syswow64|temp|systemtemp))?|program files"
    r"(?: \(x86\))?|programdata|temp|users\\public)?\\*$", re.I)
_TRANSFER = re.compile(r"Transferred files with action '(\w+)':\s*(.*?)\s*(?:Version:|$)", re.S)


def _event_id(row: dict) -> int:
    try:
        return int(row.get("event_id") or row.get("EventID") or 0)
    except (TypeError, ValueError):
        return 0


def _scripts(rows: list[dict]) -> list[dict]:
    """Whole scripts. Windows logs a long one in several events."""
    parts: dict[str, list] = defaultdict(list)
    for idx, row in enumerate(rows):
        if not isinstance(row, dict) or _event_id(row) != 4104 or not row.get("ScriptBlockText"):
            continue
        try:
            number = int(row.get("MessageNumber") or 1)
        except (TypeError, ValueError):
            number = 1
        parts[str(row.get("ScriptBlockId") or f"row {idx}")].append((number, idx, row))
    out = []
    for items in parts.values():
        items.sort(key=lambda i: i[:2])
        _, idx, first = items[0]
        out.append({"row_index": idx, "row": first,
                    "text": "".join(str(r["ScriptBlockText"]) for _, _, r in items)})
    return out


def _examine(text: str) -> dict | None:
    does, iocs = [], []
    token = _TELEGRAM_TOKEN.search(text) if _TELEGRAM.search(text) else None
    webhook = _DISCORD.search(text)
    channel = ""
    if token or "api.telegram.org" in text.lower():
        channel = "Telegram"
        does.append("contains a Telegram bot, a way to send data out")
        if token:
            # The number identifies the bot. The secret half stays out of the
            # report: whoever has it can read what was stolen.
            iocs.append(("telegram_bot_id", token.group(1)))
        chat = _CHAT_ID.search(text)
        if chat:
            iocs.append(("telegram_chat_id", chat.group(1)))
    elif webhook:
        channel = "Discord"
        does.append("contains a Discord webhook, a way to send data out")
        iocs.append(("discord_webhook_id", webhook.group(1)))
    secrets = bool(_BROWSER_SECRETS.search(text))
    browser = secrets or bool(_BROWSER.search(text))
    if secrets:
        does.append("opens the browser files that hold saved passwords or cookies")
    elif browser:
        does.append("reads browser history or profiles")
    targets = [name for name, pattern in _TARGETS.items() if pattern.search(text)]
    if targets:
        does.append("looks for: " + ", ".join(targets))
    if _HIDES.search(text):
        does.append("hides a file or folder")
    remover = bool(_RMM_REMOVER.search(text)
                   or (_KILLS.search(text) and _DELETES.search(text) and _RMM_NAMES.search(text)
                       and "Begin signature block" not in text))
    if remover:
        does.append("force-removes remote-access tools")

    if channel and browser:
        verdict = ("critical", f"Script takes browser data and is set up to send it to {channel}",
                   "T1567", 95)
    elif secrets:
        verdict = ("high", "Script opens stored browser passwords or cookies", "T1555.003", 80)
    elif browser and targets:
        verdict = ("high", "Script searches browser data for financial sites", "T1217", 80)
    elif remover:
        verdict = ("high", "Script force-removes remote-access tools", "T1562.001", 70)
    elif channel:
        verdict = ("medium", f"Script contains a {channel} channel", "T1567", 50)
    else:
        return None
    if verdict[0] != "medium" and not remover:
        iocs += [("path", p) for p in dict.fromkeys(_LOCAL_PATH.findall(text))
                 if not _COMMON_FOLDER.match(p)][:6]
    return {"verdict": verdict, "does": does, "iocs": iocs}


def detect_attack_scripts(engine, key: str, rows: list[dict]) -> None:
    if "powershell" in key.lower() or not key.lower().startswith("evtx"):
        for script in _scripts(rows):
            result = _examine(script["text"])
            if not result:
                continue
            severity, title, mitre, score = result["verdict"]
            row = script["row"]
            path = str(row.get("Path") or "")
            name = re.split(r"[\\/]", path)[-1]
            when = str(row.get("timestamp") or "")[:19]
            iocs = result["iocs"] + ([("path", path)] if path else [])
            engine._add_finding(
                "malicious_script", severity, title + (f" ({name})" if name else ""),
                f"A PowerShell script logged at {when} " + "; ".join(result["does"]) + ". "
                "The log proves that PowerShell processed this script, not that every step in "
                "it succeeded.",
                key,
                {"row_index": script["row_index"], "event_id": 4104, "timestamp": when,
                 "script_path": path, "what_it_does": result["does"],
                 "iocs": [{"type": t, "value": v} for t, v in dict.fromkeys(iocs)]},
                score=score, mitre=mitre,
            )
    _detect_transfers(engine, key, rows)


def read_transfer(row: dict):
    """(action, file names) of a ScreenConnect transfer event, or None."""
    text = flat_text(row.get("Data") or row.get("EventData_Data") or row.get("data") or "")
    found = _TRANSFER.search(text.replace("\\r", "\r").replace("\\n", "\n"))
    return found and (found.group(1), [f.strip() for f in found.group(2).splitlines() if f.strip()])


def _detect_transfers(engine, key: str, rows: list[dict]) -> None:
    runs, commands = [], []
    for idx, row in enumerate(rows):
        if not isinstance(row, dict) or not str(row.get("provider") or "").lower().startswith("screenconnect"):
            continue
        text = flat_text(row.get("Data") or row.get("EventData_Data") or row.get("data") or "")
        when = str(row.get("timestamp") or "")[:19]
        sent = read_transfer(row)
        if sent:
            runs.append((when, idx, *sent))
        elif "Executed command" in text:
            commands.append(when)
    if not runs:
        return
    runs.sort()
    names = list(dict.fromkeys(f for _, _, _, files in runs for f in files))
    executed = [r for r in runs if r[2].lower().startswith("run")]
    code = [n for n in names if re.search(r"\.(?:ps1|bat|cmd|vbs|js|exe|msi|hta|scr)$", n, re.I)]
    severity = "high" if executed and code else "medium"
    engine._add_finding(
        "remote_execution", severity,
        ("Programs sent and run through ScreenConnect: " if executed else
         "Files sent through ScreenConnect: ") + ", ".join(names[:6]) + (" …" if len(names) > 6 else ""),
        f"Between {runs[0][0]} and {runs[-1][0]}, {len(runs)} transfer(s) of {len(names)} different "
        f"file(s) arrived over ScreenConnect, {len(executed)} of them with an instruction to run. "
        f"{len(commands)} remote command(s) were also run; ScreenConnect logs only their length. "
        f"An IT provider works the same way, so ask who runs this ScreenConnect server and "
        f"read the files.",
        key,
        {"row_index": runs[0][1], "event_id": _event_id(rows[runs[0][1]]), "timestamp": runs[0][0],
         "transfers": [f"{when}  {action}  {', '.join(files)}" for when, _, action, files in runs][:60],
         "iocs": [{"type": "filename", "value": n} for n in code[:20]]},
        score=78 if severity == "high" else 50, mitre="T1105",
    )
