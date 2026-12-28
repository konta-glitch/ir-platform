"""
detection/event_sources.py — which log an event id has to come from.

An event id means something only together with its provider. Id 4625 is a failed
logon in the Security log, and a routine message from Microsoft-Windows-
EventSystem in the Application log; on a real case the latter was reported as a
brute-force attack.
"""
from __future__ import annotations

_SECURITY = ("security",)
_EXPECTED: dict[int, tuple[str, ...]] = {
    **{eid: _SECURITY for eid in (
        1102, 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4702, 4720, 4728, 4732,
        4756, 4768, 4769, 4771, 4776, 4778, 4779)},
    7045: ("system", "service control manager"),
    4104: ("powershell",),
    1149: ("terminalservices",),
    106: ("taskscheduler",), 140: ("taskscheduler",), 141: ("taskscheduler",),
    1006: ("windows defender",), 1015: ("windows defender",),
    1116: ("windows defender",), 1117: ("windows defender",),
}
# Exact names, so that "Microsoft-Windows-Security-SPP" is not the Security log.
_SECURITY_CHANNELS = {"security"}
_SECURITY_PROVIDERS = {"security", "microsoft-windows-security-auditing",
                       "microsoft-windows-eventlog"}


def _value(row: dict, *names: str) -> str:
    for name in names:
        if row.get(name):
            return str(row[name]).strip().lower()
    return ""


def from_expected_log(event_id: int, row: dict) -> bool:
    """False if this row certainly comes from another log than the one in which
    the id has its known meaning. Without channel and provider: True."""
    expected = _EXPECTED.get(event_id)
    if not expected:
        return True
    channel = _value(row, "channel", "Channel", "LogName", "log_name")
    provider = _value(row, "provider", "Provider", "Provider_Name", "ProviderName",
                      "SourceName", "source_name")
    if not channel and not provider:
        return True
    if expected is _SECURITY:
        return channel in _SECURITY_CHANNELS or provider in _SECURITY_PROVIDERS
    if event_id == 7045:
        return channel == "system" or provider == "service control manager"
    return any(word in channel or word in provider for word in expected)
