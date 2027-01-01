"""
detection/ — modular forensic detection engine.

Package layout (one logical concern per file):
  base.py                — DetectionEngine core, shared signatures, routing
  processes.py            — process/service/scheduled-task detection
  network.py               — network connection detection (ports, beaconing)
  dns_dga.py                — DNS/DGA/tunneling detection
  eventlogs.py               — core Windows Event Log detection
  auth_patterns.py            — advanced authentication pattern analysis
  defender.py                  — ALL Windows Defender detection (EVTX + MPLog)
  persistence.py                — registry persistence + LNK analysis
  execution_evidence.py          — Prefetch/Amcache/Shimcache/UserAssist/Shellbags
  file_anomalies.py               — file metadata anomaly detection
  generic.py                       — fallback for unrecognized artifacts
  event_rules.py                    — single telling events, by log
  server_rules.py                   — the same for domain, CA, SQL, SSH, DNS, firewall
  behavior_correlation.py           — cross-finding attack chain detection
  risk_scoring.py                    — process/entity risk aggregation
  clustering.py                       — group findings into one entity
  traces.py                            — downloads, SRUM, shares, firewall, known addresses
  loki.py                               — results of a Loki-RS scan

Adding a NEW detector module: write detect_foo(engine, key, rows) in a new
file, import it below, and add one register_route(...) call. Nothing else
in this package needs to change — base.py's dispatch loop is routing-table
driven specifically so this stays true as the engine grows.

This module re-exports DetectionEngine, ENGINE_VERSION, and
build_llm_context so existing code (orchestrator.py, services.py) that does
`from app.detection_engine import DetectionEngine, build_llm_context,
ENGINE_VERSION` keeps working — see the compatibility shim at
app/detection_engine.py.
"""

from __future__ import annotations

from app.coverage import limits_text
from app.detection.base import (
    DetectionEngine, ENGINE_VERSION, register_route, register_additional_pass,
)
from app.detection.defender import detect_defender_history, detect_protection_state
from app.detection.persistence import detect_wmi_subscriptions
from app.detection.loki import detect_loki
from app.detection.traces import (
    detect_archive_contents, detect_browser_downloads, detect_firewall_rules, detect_known_addresses,
    detect_loaded_modules, detect_program_launches, detect_shares, detect_srum,
)
from app.detection.unix import (
    detect_accounts, detect_changed_system_files, detect_kernel_modules, detect_recent_files,
    detect_shell_history, detect_startup, detect_sudo_rules, detect_suid,
)
from app.detection.clustering import _cluster_findings_by_folder

from app.detection.processes import detect_processes, detect_services, detect_tasks
from app.detection.network import detect_network
from app.detection.dns_dga import detect_dns_anomalies
from app.detection.eventlogs import detect_eventlogs
from app.detection.sysmon import detect_sysmon
from app.detection.attack_scripts import detect_attack_scripts
from app.detection.auth_patterns import detect_auth_patterns
from app.detection.defender import detect_mplog_events
from app.detection.event_rules import detect_event_rules
from app.detection.persistence import detect_persistence_registry, detect_lnk
from app.detection.execution_evidence import (
    detect_execution, detect_amcache, detect_shimcache, detect_userassist,
    detect_shellbags,
)
from app.detection.file_anomalies import detect_file_anomalies
from app.detection.yara_findings import detect_yara_matches
from app.detection.hash_reputation import detect_hash_reputation
from app.detection.generic import detect_generic  # noqa: F401 — used as fallback in base.py
from app.detection.textlogs import detect_textlogs
from app.detection.implant_config import detect_implant_config
from app.detection.file_name_iocs import detect_file_name_iocs
from app.detection.devices import detect_devices
from app.detection.timestomp import detect_mft

# ══════════════════════════════════════════════════
# Route registration — order matters (first match wins)
# ══════════════════════════════════════════════════
#
# This is the routing table that used to be a long if/elif chain inside
# DetectionEngine.analyze(). Each entry maps artifact-key substrings to the
# detector that handles them. More specific matches are registered before
# broader ones so they don't get swallowed (e.g. "shimcache" before the
# generic "prefetch|amcache" execution-evidence bucket).

# Linux and macOS (collectors/ir_collect.sh). First, because names such as
# "shell_profiles" or "launch_items" are more exact than the ones below.
register_route(["cron_jobs", "systemd_units", "launch_items", "background_items", "shell_profiles"], detect_startup)
register_route(["shell_history"], detect_shell_history)
# Only says which file is which copy; the files are in the other lists and YARA reads them.
# Lists of what exists. Names and addresses in them are still checked by the passes below.
register_route(["collected_files_manifest", "copied_artifacts", "open_files", "personal_files", "browser_history",
                "etl_records", "amcache_drivers", "audit_trail"], lambda engine, key, rows: None)
register_route(["loki_matches"], detect_loki)
register_route(["browser_downloads"], detect_browser_downloads)
register_route(["archive_contents"], detect_archive_contents)
register_route(["pca_launches"], detect_program_launches)
register_route(["srum"], detect_srum)
register_route(["loaded_modules"], detect_loaded_modules)
register_route(["shared_folders"], detect_shares)
register_route(["firewall_rules"], detect_firewall_rules)
register_route(["sudo_rules"], detect_sudo_rules)
register_route(["kernel_modules"], detect_kernel_modules)
register_route(["suid_files"], detect_suid)
register_route(["recently_modified_files"], detect_recent_files)
register_route(["changed_system_files"], detect_changed_system_files)
register_route(["protection_state"], detect_protection_state)
register_route(["defender_detections"], detect_defender_history)
register_route(["wmi_subscriptions"], detect_wmi_subscriptions)
register_route(["yara_matches", "yara"], detect_yara_matches)
register_route(["cobaltstrike_config"], detect_implant_config)
register_route(["device_install_inventory"], detect_devices)
register_route(["mft"], detect_mft)
register_route(["pslist", "process", "pstree"], detect_processes)
register_route(["dns"], detect_dns_anomalies)
register_route(["netstat", "network", "connection"], detect_network)
register_route(["service", "executable"], detect_services)
register_route(["scheduledtask", "task", "command"], detect_tasks)
register_route(["mplog", "defender_mplogs"], detect_mplog_events)
register_route(["sysmon"], detect_sysmon)
register_route(["evtx", "eventlog", "event", "logon"], detect_eventlogs)
register_route(["shimcache", "appcompatcache"], detect_shimcache)
register_route(["userassist"], detect_userassist)
register_route(["shellbag"], detect_shellbags)
register_route(["amcache"], detect_amcache)
register_route(["prefetch"], detect_execution)
register_route(["registry", "run", "autorun", "startup"], detect_persistence_registry)
register_route(["lnk", "shortcut", "jump_list", "jumplist"], detect_lnk)
register_route(["searchglobs", "matches", "metadata", "upload"], detect_file_anomalies)

# Additional passes run ALONGSIDE whichever primary route matched, for the
# same artifact key — auth-pattern analysis runs whenever an eventlog
# route fires, without replacing detect_eventlogs's own brute-force check.
register_additional_pass(["users"], detect_accounts)
register_additional_pass(["evtx", "eventlog", "event", "logon"], detect_auth_patterns)
register_additional_pass(["evtx", "eventlog", "powershell"], detect_attack_scripts)
register_additional_pass(["evtx", "eventlog", "sysmon"], detect_event_rules)
# Hash/IOC reputation runs alongside whichever primary detector handled a
# hash-bearing artifact (processes, file listings, YARA matches). A hash match
# is identity-level evidence, so it corroborates the path/content heuristics
# those primary detectors emit. No-op when no local IOC feed is present.
register_additional_pass(
    ["pslist", "process", "pstree", "matches", "searchglobs", "metadata",
     "upload", "yara_matches", "yara", "amcache", "prefetch", "sysmon"],
    detect_hash_reputation,
)
register_additional_pass([""], detect_file_name_iocs)       # paths are everywhere
register_additional_pass(["dns", "netstat", "network_connections", "browser_", "downloaded_files", "sysmon"], detect_known_addresses)
# Text-based log formats: syslog, Apache/Nginx, Zeek, Suricata EVE, CSV/SIEM
register_route(
    ["syslog", "authlog", "auth_log", "apache", "nginx", "iis",
     "zeek", "bro", "suricata", "eve", "access_log", "textlog",
     "csv_log", "siem_export", "firewall_log"],
    detect_textlogs,
)

# ══════════════════════════════════════════════════
# LLM context builder
# ══════════════════════════════════════════════════

def build_llm_context(detection_result: dict) -> str:
    """
    The detection results as text for the LLM. Findings come last and the most
    serious first, so that shortening the text (local_analyzer.fit_text) drops
    only the least serious ones.
    """
    lines = []
    lines.append("=== AUTOMATED FORENSIC DETECTION RESULTS ===")
    lines.append(f"Total findings: {detection_result['total_findings']}")
    lines.append(f"Critical: {detection_result['critical_count']}, "
                f"High: {detection_result['high_count']}, "
                f"Medium: {detection_result['medium_count']}")
    lines.append("")

    behavioral = detection_result.get("behavioral_summary", {})
    if behavioral.get("attack_chains"):
        lines.append("=== ATTACK CHAINS DETECTED ===")
        for chain in behavioral["attack_chains"]:
            lines.append(f"  • {chain}")
        lines.append("")

    if behavioral.get("findings_by_category"):
        lines.append("=== FINDINGS BY CATEGORY ===")
        for cat, count in sorted(behavioral["findings_by_category"].items(),
                                  key=lambda x: -x[1]):
            lines.append(f"  {cat}: {count}")
        lines.append("")

    corr_bits = []
    if behavioral.get("timeline_clusters"):
        corr_bits.append(f"{behavioral['timeline_clusters']} timeline activity bursts")
    if behavioral.get("suspicious_process_chains"):
        corr_bits.append(f"{behavioral['suspicious_process_chains']} suspicious process chains")
    if behavioral.get("frequency_outliers"):
        corr_bits.append(f"{behavioral['frequency_outliers']} rare/outlier artifacts")
    if corr_bits:
        lines.append("=== CROSS-DATASET CORRELATION ===")
        for bit in corr_bits:
            lines.append(f"  • {bit}")
        lines.append("")

    # Explicit same-folder/same-tool clustering — see clustering.py. Fix for
    # findings that ARE individually low-signal but collectively
    # significant (e.g. 4 "rare executable" findings that are actually 4
    # binaries from the same installed tool). Surfacing this BEFORE the
    # flat findings list means the LLM doesn't have to spot the pattern
    # itself by comparing long paths character-by-character.
    clusters = _cluster_findings_by_folder(detection_result["findings"])
    if clusters:
        lines.append("=== FINDINGS SHARING THE SAME FOLDER (likely one entity, not N) ===")
        lines.append(
            "The following finding groups share a parent folder. Findings in the "
            "same group very likely represent ONE installed tool or one staging "
            "event, not independent occurrences — treat them as a single entity "
            "in your analysis rather than N separate low-confidence items."
        )
        for cluster in clusters[:15]:  # cap to keep context bounded
            ids = ", ".join(f"[{i}]" for i in cluster["finding_ids"])
            lines.append(f"  • {cluster['count']}× findings in '{cluster['folder']}': {ids}")
        lines.append("")

    gaps = limits_text(detection_result.get("coverage", {}))
    if gaps:
        lines.append("=== DATA NOT FULLY EXAMINED (absence here proves nothing) ===")
        lines.append(gaps)
        lines.append("")

    lines.append("=== COLLECTION STATISTICS ===")
    for key, val in detection_result.get("statistics", {}).items():
        if key.endswith("_total_rows"):
            lines.append(f"  {key.replace('_total_rows', '')}: {val} rows analyzed")
    lines.append("")

    lines.append("=== DETAILED FINDINGS (with evidence pointers) ===")
    for finding in detection_result["findings"]:
        occ = finding.get("occurrences", 1)
        occ_str = f" | seen {occ}× (deduplicated)" if occ > 1 else ""
        lines.append(
            f"\n[{finding['id']}] {finding['severity'].upper()} | "
            f"{finding['category']} | MITRE: {finding['mitre'] or 'N/A'}{occ_str}"
        )
        if finding.get("tier"):
            et = finding.get("evidence_tier", {})
            lines.append(f"  Evidence strength: {finding['tier']} (that {et.get('claim', '?')}; "
                         f"seen in: {', '.join(et.get('classes', [])) or 'none'})")
        if finding.get("review", {}).get("verdict") in ("CONTRADICTED", "UNVERIFIABLE"):
            lines.append(f"  Second examiner: {finding['review']['verdict']} — "
                         f"{finding['review'].get('reason', '')}")
        lines.append(f"  Title: {finding['title']}")
        lines.append(f"  Detail: {finding['description']}")
        locator = finding["evidence"].get("locator") or f"{finding['artifact']} (row {finding['evidence'].get('row_index', 'N/A')})"
        lines.append(f"  Evidence location: {locator}")
        ev = finding["evidence"]
        ev_parts = []
        for k in ["name", "path", "cmdline", "command", "remote", "key", "value", "timestamp"]:
            if k in ev and ev[k]:
                ev_parts.append(f"{k}={str(ev[k])[:150]}")
        if ev_parts:
            lines.append(f"  Evidence: {' | '.join(ev_parts)}")
        if finding["severity"] in ("critical", "high", "medium"):
            if ev.get("event_content"):
                text = ", ".join(f"{k}={v}" for k, v in ev["event_content"].items())
                lines.append(f"  Logged: {text[:300]}")
            for tool in ev.get("tools") or []:
                lines.append(f"  Tool: {tool}")
            for run in (ev.get("transfers") or [])[:15]:
                lines.append(f"  Sent: {run}")

    return "\n".join(lines)


__all__ = ["DetectionEngine", "ENGINE_VERSION", "build_llm_context"]
