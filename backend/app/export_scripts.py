"""
export_scripts.py — write out what was run on a host, in full and in order.

  docker compose exec -T backend python -m app.export_scripts <incident id> > scripts.txt

Reads the rows stored with the incident, so nothing has to be analysed again.
Contains: files and commands sent over ScreenConnect, installed services and
packages, and the full text of every script that attack_scripts.py recognises
or that was started from a ScreenConnect folder. Then every other record (file
system, Prefetch, Amcache, registry...) that names one of those files. The secret
half of a Telegram bot token is hidden; --with-secrets keeps it (for the police
or Telegram only).
"""
from __future__ import annotations

import argparse
import json
import re
import sys

from app.config import get_settings
from app.detection.attack_scripts import _event_id, _examine, _scripts, read_transfer
from app.event_content import _TELEGRAM_SECRET, one_line
from app.row_store import SqliteRowSource, store_path


def _traces(source, files: set[str], folders: set[str]) -> list[str]:
    """Records outside the event logs that name these files or folders."""
    parts = [re.escape(f) + r"(?![\w.])" for f in sorted(files)]
    # Records write a folder as C:\\H, .\\H or /H, so the drive is optional.
    parts += [r"(?:[a-z]:|[\".])[\\/]+" + r"[\\/]+".join(map(re.escape, f.split("\\")[1:]))
              + r"(?=[\\/\"])" for f in sorted(folders)]
    if not parts:
        return []
    wanted, out = re.compile("|".join(parts), re.I), []
    for artifact in source.names():
        if artifact.lower().startswith("evtx"):
            continue
        total = source.names()[artifact]
        found = 0
        for start in range(0, total, 5000):
            for offset, row in enumerate(source.rows(artifact, start, 5000)):
                line = json.dumps(row, ensure_ascii=False, default=str)
                if wanted.search(line):
                    found += 1
                    if found <= 60:
                        out.append(f"{artifact}, row {start + offset}: {line[:900]}")
        if found > 60:
            out.append(f"{artifact}: {found - 60} more")
    return out


def export(source, with_secrets: bool = False) -> str:
    def rows(artifact: str) -> list:
        return source.rows(artifact, 0, source.names()[artifact])

    events, scripts, files, folders = [], [], set(), set()
    for artifact in source.names():
        low = artifact.lower()
        if not low.startswith("evtx"):
            continue
        if low.endswith(("_application", "_system")):
            for row in rows(artifact):
                provider = str(row.get("provider") or "").lower()
                eid = _event_id(row)
                if (provider.startswith("screenconnect")
                        or (provider == "service control manager" and eid == 7045)
                        or (provider == "msiinstaller" and eid in (1033, 1034, 11707, 11724))
                        or "installer" in provider and "msp360" in provider):
                    sent = provider.startswith("screenconnect") and read_transfer(row)
                    files.update(sent[1] if sent else [])
                    events.append(f"{one_line(row, 600)}   [{row.get('provider')} {eid}]")
        elif "powershell" in low:
            for script in _scripts(rows(artifact)):
                result = _examine(script["text"])
                path = str(script["row"].get("Path") or "")
                for kind, value in (result or {}).get("iocs", []):
                    # Windows' own programs would match thousands of records.
                    if kind != "path" or re.match(r".:\\(?:windows\\sys|program files)", value, re.I):
                        continue
                    value = value.rstrip("\\")
                    name = value.rsplit("\\", 1)[-1]
                    if "." in name:
                        files.add(name)
                    else:
                        folders.add(value)
                if result or "screenconnect" in (path + script["text"][:3000]).lower():
                    scripts.append((str(script["row"].get("timestamp"))[:19], path, artifact,
                                    script["row_index"], result, script["text"]))
    out = ["EVENTS (UTC): ScreenConnect, service installs, package installs and removals", ""]
    out += sorted(set(events)) or ["none found"]
    out += ["", f"SCRIPTS (UTC): {len(scripts)}"]
    for when, path, artifact, idx, result, text in sorted(scripts, key=lambda s: s[:2]):
        out += ["", "=" * 90, f"{when}  {path or '(no file path logged)'}", f"{artifact}, row {idx}"]
        if result:
            out.append("Does: " + "; ".join(result["does"]))
        out += ["-" * 90, text]
    traces = _traces(source, files, folders)
    out += ["", "=" * 90, "TRACES of these files outside the event logs: "
            + ", ".join(sorted(files | folders)), ""]
    out += traces or ["none found"]
    done = "\n".join(out) + "\n"
    return done if with_secrets else _TELEGRAM_SECRET.sub(r"\1…(hidden)", done)


def main() -> int:
    parser = argparse.ArgumentParser(description="Export the scripts run on a host")
    parser.add_argument("incident_id")
    parser.add_argument("--with-secrets", action="store_true")
    args = parser.parse_args()
    path = store_path(get_settings().data_dir, args.incident_id)
    if not path.exists():
        print(f"No stored rows for incident {args.incident_id} ({path}).", file=sys.stderr)
        return 1
    sys.stdout.write(export(SqliteRowSource(path), args.with_secrets))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
