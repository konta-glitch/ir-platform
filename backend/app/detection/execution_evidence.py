"""
detection/execution_evidence.py — Prefetch, Amcache, Shimcache, UserAssist,
Shellbags.

They all help answer "did this run?", but they do NOT prove the same thing, and
the report must not say they do (sources: app/knowledge/windows):

  - Prefetch (detect_execution): written because a program ran. Proves execution.

  - Amcache (detect_amcache) and Shimcache (detect_shimcache): prove the file was
    PRESENT on the system. Since Windows 8 neither proves that it ran. Still very
    useful: the entry often survives after an attacker deletes the file.

  - UserAssist: proves a program was launched via GUI (double-click / Start
    menu), with a run count and last-execution timestamp. Complements
    Shimcache for attacks that don't use the command line at all.

  - Shellbags: proves a user (or attacker with an interactive session)
    BROWSED to a folder — including removable drives, network shares, and
    folders that have since been deleted. Useful for staging/exfil paths.
"""

from __future__ import annotations
import re
import logging
from collections import Counter
from typing import Any

from app.detection.base import location_of

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════
# Signatures
# ══════════════════════════════════════════════════

# Paths that are suspicious regardless of which artifact observed them —
# reused from the same threat model as detection_engine.SUSPICIOUS_PATHS,
# duplicated narrowly here to keep this module import-independent.
SUSPICIOUS_EXEC_PATHS = [
    (r"\\Temp\\", "Executed from Temp", "medium"),
    (r"\\AppData\\Local\\Temp\\", "Executed from user Temp", "medium"),
    (r"\\AppData\\Roaming\\", "Executed from Roaming AppData", "low"),
    (r"\\ProgramData\\", "Executed from ProgramData", "low"),
    (r"\\Users\\Public\\", "Executed from Public", "medium"),
    (r"\\Downloads\\", "Executed from Downloads", "medium"),
    (r"\\Windows\\Temp\\", "Executed from Windows Temp", "medium"),
    (r"\\\$Recycle\.Bin\\", "Executed from Recycle Bin", "high"),
    (r"^[A-Z]:\\[^\\]+\.exe$", "Executed directly from drive root", "medium"),
]

# Double-extension / masquerading patterns — e.g. invoice.pdf.exe
DOUBLE_EXTENSION = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|txt|jpg|png)\.exe$", re.IGNORECASE
)

# Folders that are suspicious to navigate to interactively (shellbags) —
# distinct from exec paths because the signal here is "an attacker with an
# interactive session browsed here", not "a program ran from here".
SUSPICIOUS_BROWSE_PATHS = [
    (r"\\Temp\\", "Browsed to Temp folder", "low"),
    (r"\\AppData\\", "Browsed to AppData", "low"),
    (r"\\\$Recycle\.Bin\\", "Browsed to Recycle Bin", "medium"),
    (r"^[A-Z]:\\$", "Browsed to removable/external drive root", "medium"),
    (r"\\\\[^\\]+\\[^\\]+", "Browsed to network share (UNC path)", "medium"),
]


def _safe(value: Any) -> str:
    return str(value) if value is not None else ""


# ══════════════════════════════════════════════════
# Prefetch execution evidence (core)
# ══════════════════════════════════════════════════

def detect_execution(engine, key: str, rows: list[dict]) -> None:
    """Prefetch — proves a binary ran."""
    for idx, entry in enumerate(rows):
        name = engine._get(entry, ["Name", "name", "Executable", "executable", "FileName"])
        path = engine._get(entry, ["Path", "path", "FullPath"])

        evidence = {"row_index": idx, "name": name, "path": path}
        for field in ("run_count", "last_run"):
            if entry.get(field):
                evidence[field] = entry[field]

        full = f"{name} {path}"
        # The path comes from inside the .pf file (disk_artifacts.py); with
        # name-only rows this check stays quiet by design.
        for pattern, desc, sev in engine._check_suspicious_paths(full, proc_name=name):
            engine._add_finding(
                "execution", sev,
                f"Execution evidence from suspicious path",
                f"'{name}' was executed from {location_of(desc)}: {path}",
                key, evidence,
                score=45 if sev != "low" else 25, mitre="T1204",
            )





# ══════════════════════════════════════════════════
# Detectors — each takes (add_finding_fn, key, rows) and is self-contained
# ══════════════════════════════════════════════════

def detect_amcache(engine, key: str, rows: list[dict]) -> None:
    """Amcache: proves the file was present (and gives its SHA-1), not that it ran."""
    for idx, entry in enumerate(rows):
        name = engine._get(entry, ["Name", "name", "Executable", "executable", "FileName"])
        path = engine._get(entry, ["Path", "path", "FullPath", "LowerCaseLongPath"])
        evidence = {"row_index": idx, "name": name, "path": path}
        sha1 = engine._get(entry, ["sha1", "SHA1"])
        if sha1:
            evidence["sha1"] = sha1
        for pattern, desc, sev in engine._check_suspicious_paths(f"{name} {path}", proc_name=name):
            engine._add_finding(
                "program_presence", sev,
                "Amcache: program present in suspicious path",
                f"Amcache recorded '{name or path}' in {location_of(desc)}: {path}. This proves the "
                f"file was on the system, not that it ran — check Prefetch, UserAssist "
                f"or BAM for execution.",
                key, evidence,
                score=40 if sev != "low" else 25, mitre="T1036.005",
            )


def detect_shimcache(engine, key: str, rows: list[dict]) -> None:
    """
    Shimcache / AppCompatCache: each entry proves a file was present at that
    path. It does not prove execution on Windows 8 and later. The file itself
    may be long gone — this is often the last trace of a deleted tool.
    """
    path_counter: Counter = Counter()

    for idx, row in enumerate(rows):
        path = _safe(row.get("path"))
        last_modified = _safe(row.get("last_modified"))
        if not path:
            continue

        path_counter[path.lower()] += 1
        evidence = {"row_index": idx, "path": path, "last_modified": last_modified}

        for pattern, desc, sev in SUSPICIOUS_EXEC_PATHS:
            if re.search(pattern, path, re.IGNORECASE):
                engine._add_finding(
                    "program_presence", sev,
                    f"Shimcache: program present in {location_of(desc)}",
                    f"AppCompatCache lists '{path}' (file last modified: "
                    f"{last_modified}). This proves the file was at that path, not "
                    f"that it ran — check Prefetch, UserAssist or BAM. The entry "
                    f"often survives after the file is deleted.",
                    key, evidence,
                    score=45 if sev == "medium" else 60,
                    mitre="T1036.005",  # Masquerading: Match Legitimate Name or Location
                )

        if DOUBLE_EXTENSION.search(path):
            engine._add_finding(
                "program_presence", "high",
                "Shimcache: double-extension masquerade present",
                f"AppCompatCache lists '{path}', which uses a double extension "
                f"to disguise an executable as a document — a common "
                f"phishing-payload trick. The entry shows the file was present, "
                f"not that it was opened.",
                key, evidence,
                score=80, mitre="T1036.007",  # Masquerading: Double File Extension
            )


def detect_userassist(engine, key: str, rows: list[dict]) -> None:
    """
    UserAssist: proves GUI-launched execution (Start menu, double-click,
    desktop shortcut) with a run count and last-execution timestamp.
    Complements command-line-based detections — many attacks (trojanized
    installers, malicious shortcuts) never touch a shell at all.
    """
    for idx, row in enumerate(rows):
        path = _safe(row.get("path"))
        run_count = row.get("run_count") or 0
        last_executed = _safe(row.get("last_executed"))
        if not path:
            continue

        evidence = {
            "row_index": idx, "path": path,
            "run_count": run_count, "last_executed": last_executed,
        }

        for pattern, desc, sev in SUSPICIOUS_EXEC_PATHS:
            if re.search(pattern, path, re.IGNORECASE):
                engine._add_finding(
                    "execution_evidence", sev,
                    f"UserAssist: {desc} (GUI-launched)",
                    f"UserAssist shows '{path}' was launched via GUI "
                    f"{run_count}x, last on {last_executed}. This indicates "
                    f"interactive (double-click/Start menu) execution, not "
                    f"command-line invocation.",
                    key, evidence,
                    score=50 if sev == "medium" else 65,
                    mitre="T1204.002",  # User Execution: Malicious File
                )

        if DOUBLE_EXTENSION.search(path):
            engine._add_finding(
                "execution_evidence", "high",
                "UserAssist: double-extension masquerade launched by user",
                f"UserAssist shows the user double-clicked '{path}' "
                f"{run_count}x — a double-extension filename suggests the "
                f"user was tricked into running it.",
                key, evidence,
                score=82, mitre="T1204.002",
            )

        # A single-run, very recently executed unusual binary from a normal
        # location is lower signal on its own, but worth surfacing if it's
        # the ONLY execution of that binary ever recorded (run_count == 1)
        # combined with a suspicious path — already covered above. No
        # additional rule needed here; kept as a placeholder for tuning.


def detect_shellbags(engine, key: str, rows: list[dict]) -> None:
    """
    Shellbags: proves a user (or an attacker operating interactively)
    browsed to a folder in Explorer — including folders, removable drives,
    or network shares that have since been deleted/disconnected. This is
    pure navigation evidence, distinct from execution evidence.
    """
    for idx, row in enumerate(rows):
        path = _safe(row.get("path"))
        last_accessed = _safe(row.get("last_accessed"))
        if not path:
            continue

        evidence = {"row_index": idx, "path": path, "last_accessed": last_accessed}

        for pattern, desc, sev in SUSPICIOUS_BROWSE_PATHS:
            if re.search(pattern, path, re.IGNORECASE):
                engine._add_finding(
                    "file_access", sev,
                    f"Shellbags: {desc}",
                    f"Shellbags show Explorer navigation to '{path}' "
                    f"(last accessed: {last_accessed}). This proves "
                    f"interactive browsing even if the folder/drive/share no "
                    f"longer exists or is disconnected.",
                    key, evidence,
                    score=45 if sev == "low" else 60,
                    mitre="T1083",  # File and Directory Discovery
                )
