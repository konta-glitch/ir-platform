"""
inventory.py — what was on the examined computer: programs running, services,
local accounts and what starts by itself, whether suspicious or not.

Read from the stored rows of an incident (row_store), for the HTML report.
"""
from __future__ import annotations

from app.row_store import RowSource

MAX_ROWS = 1000         # per table; the rest stays searchable through the agent

# (heading, artifact names, columns: heading → fields to take the first of)
SECTIONS = [
    ("Processes", ("processes", "pslist"), {
        "PID": ("pid", "Pid"), "Name": ("name", "Name"), "User": ("user", "Username"), "Started": ("create_time", "CreateTime"),
        "Signed by": ("signed_by",), "Command": ("cmdline", "CommandLine", "path", "Exe")}),
    ("Services", ("services", "systemd_units"), {
        "Name": ("name", "Name"), "State": ("state", "State"), "Starts": ("start_mode", "StartMode", "start_type", "setting"),
        "Account": ("account", "user", "UserAccount"), "Signed by": ("signed_by",), "Program": ("path_name", "image_path", "command", "path", "PathName")}),
    ("Local accounts", ("local_users", "users"), {
        "Name": ("name", "Name"), "ID": ("uid", "sid", "Uuid"), "Enabled": ("enabled",), "Administrator": ("admin",),
        "Last logon": ("last_logon",), "Password": ("password", "password_last_set"), "Home or shell": ("home", "shell", "description")}),
    ("Starts by itself", ("autoruns", "scheduled_tasks", "tasks", "cron_jobs", "launch_items", "background_items", "wmi_subscriptions", "registry_autoruns"), {
        "Kind": ("_artifact",), "Name": ("name", "key"), "Where": ("key", "path"), "Signed by": ("signed_by",),
        "Runs": ("command", "value"), "Arguments": ("args",)}),
]


def build_inventory(source: RowSource) -> list[dict]:
    """[{title, columns, rows, total}] of the tables that have rows."""
    names, out = source.names(), []
    for title, artifacts, fields in SECTIONS:
        rows, total = [], 0
        for artifact in artifacts:
            total += names.get(artifact, 0)
            for row in source.rows(artifact, 0, MAX_ROWS - len(rows)) if names.get(artifact) and len(rows) < MAX_ROWS else ():
                if isinstance(row, dict):
                    row = {**row, "_artifact": artifact.replace("_", " ")}
                    rows.append([next((str(row[f])[:300] for f in options if row.get(f) not in (None, "")), "")
                                 for options in fields.values()])
        # A column without a single value says nothing.
        keep = [i for i in range(len(fields)) if any(r[i] for r in rows)]
        if rows:
            out.append({"title": title, "columns": [list(fields)[i] for i in keep],
                        "rows": [[r[i] for i in keep] for r in rows], "total": total})
    return out
