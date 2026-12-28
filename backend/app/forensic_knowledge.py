"""
forensic_knowledge.py — what each Windows artifact proves, and what it doesn't.

Reads the sheets in app/knowledge/windows (see ATTRIBUTION.md there). A missing
or broken sheet yields {} — knowledge is an aid and must never stop an analysis.
"""
from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

KNOWLEDGE_DIR = Path(__file__).resolve().parent / "knowledge"

# Evidence class (see knowledge/tiering.yaml) → sheet
_SHEETS = {
    "prefetch": "prefetch", "amcache": "amcache", "shimcache": "shimcache",
    "userassist": "userassist", "bam": "bam", "shellbags": "shellbags",
    "lnk": "lnk_files", "jump_lists": "jump_lists", "mft": "mft",
    "usn_journal": "usn_journal", "recycle_bin": "recycle_bin", "srum": "srum",
    "registry": "registry_run_keys", "scheduled_task": "scheduled_tasks",
    "logon_event": "event_logs_security", "process_event": "event_logs_security",
}

_READABLE = {
    "event_logs": "event logs", "event_logs_sysmon": "Sysmon event log",
    "event_logs_system": "System event log",
    "event_logs_powershell": "PowerShell event log",
    "event_logs_task_scheduler": "Task Scheduler event log",
    "registry_services": "service registry keys",
}


@lru_cache(maxsize=None)
def sheet(evidence_class: str) -> dict:
    name = _SHEETS.get(evidence_class)
    if not name:
        return {}
    try:
        data = yaml.safe_load(
            (KNOWLEDGE_DIR / "windows" / f"{name}.yaml").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, yaml.YAMLError) as e:
        logger.warning(f"Forensic knowledge sheet '{name}' unavailable: {e}")
        return {}


def note_for(evidence_class: str, act: str) -> dict:
    """A short note for a finding resting on this kind of evidence:
    {artifact, proves, does_not_prove, check_next}. {} if there is no sheet."""
    data = sheet(evidence_class)
    if not data:
        return {}
    wanted = {"execution": "for_execution", "presence": "for_presence"}.get(act, "for_timeline")
    check = (data.get("corroborate_with") or {}).get(wanted) or []
    return {
        "artifact": data.get("name", evidence_class),
        "proves": list(data.get("proves") or [])[:3],
        "does_not_prove": list(data.get("does_not_prove") or [])[:3],
        "check_next": [_READABLE.get(c, c) for c in check],
    }
