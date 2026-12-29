"""
export_scripts.py — write out what was run on a host, in full and in order.

  docker compose exec -T backend python -m app.export_scripts <incident id> > scripts.txt

Reads the rows stored with the incident, so nothing has to be analysed again.
Contains: files and commands sent over ScreenConnect, installed services and
packages, and the full text of every script that attack_scripts.py recognises
or that was started from a ScreenConnect folder. The secret half of a Telegram
bot token is hidden; --with-secrets keeps it (for the police or Telegram only).
"""
from __future__ import annotations

import argparse
import sys

from app.config import get_settings
from app.detection.attack_scripts import _event_id, _examine, _scripts
from app.event_content import _TELEGRAM_SECRET, one_line
from app.row_store import SqliteRowSource, store_path


def export(source, with_secrets: bool = False) -> str:
    def rows(artifact: str) -> list:
        return source.rows(artifact, 0, source.names()[artifact])

    events, scripts = [], []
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
                    events.append(f"{one_line(row, 600)}   [{row.get('provider')} {eid}]")
        elif "powershell" in low:
            for script in _scripts(rows(artifact)):
                result = _examine(script["text"])
                path = str(script["row"].get("Path") or "")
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
