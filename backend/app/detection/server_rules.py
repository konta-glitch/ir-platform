"""
detection/server_rules.py — single events from domain controllers, certificate,
SQL, SSH and DNS servers, and the Windows firewall.

Same contract as event_rules.py, which runs them: a rule gets one event and
yields (severity, score, category, MITRE, title, explanation). They describe the
technique (who changed what), not one particular tool. None of these events is
in the clean logs we measure on, so most are "medium".
"""
from __future__ import annotations

import re

from app.event_content import event_text, flat_text

_I = re.I
# User rights that lead to full control of a computer.
_STRONG_RIGHTS = ("SeDebugPrivilege", "SeTcbPrivilege", "SeCreateTokenPrivilege", "SeAssignPrimaryTokenPrivilege",
                  "SeImpersonatePrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
                  "SeLoadDriverPrivilege", "SeEnableDelegationPrivilege", "SeSyncAgentPrivilege")
_ACCOUNT_FLAGS = {"%%2091": "password stored in a reversible form", "%%2093": "trusted for delegation",
                  "%%2095": "weak DES encryption only", "%%2096": "logon without Kerberos pre-authentication",
                  "%%2098": "may log on as any user to other services"}
_LSA_PACKAGES = {"lsasrv", "negoexts", "kerberos", "msv1_0", "tspkg", "pku2u", "cloudap", "wdigest", "schannel",
                 "livessp", "efslsaext", "dpapisrv", "sfapm", "msapsspc", "netlogon", "scecli", "rassfm", "kdcsvc"}
# The firewall service itself: it adds an open rule for every app from the Store.
_FIREWALL_SERVICE = "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052"
_DIRECTORY_ATTRIBUTES = {
    "msds-keycredentiallink": ("high", "T1556", "a new key that logs on as this account"),
    "msds-allowedtoactonbehalfofotheridentity": ("high", "T1098", "who may act as other users on this computer"),
    "sidhistory": ("high", "T1134.005", "hidden membership through an old identity"),
    "msds-allowedtodelegateto": ("medium", "T1098", "services this account may use as another user"),
    "gpcmachineextensionnames": ("medium", "T1484.001", "what a group policy runs on computers"),
    "gpcuserextensionnames": ("medium", "T1484.001", "what a group policy runs for users"),
    "scriptpath": ("medium", "T1037.003", "the logon script of an account"),
}


def _g(row: dict, *names: str) -> str:
    for name in names:
        if row.get(name) not in (None, ""):
            return str(row[name])
    return ""


def _by_person(row) -> bool:
    """Not the computer itself (group policy, updates)."""
    return not _g(row, "SubjectUserName").endswith("$") and _g(row, "SubjectUserSid") not in ("S-1-5-18", "S-1-5-19")


def _who(row) -> str:
    return f"'{_g(row, 'SubjectUserName') or 'an unknown account'}'"


def _audit_policy(row):
    changes = _g(row, "AuditPolicyChanges")
    if "%%8448" in changes or "%%8450" in changes:
        person = _by_person(row)
        yield ("medium" if person else "low", 65 if person else 30, "defense_evasion", "T1562.002",
               "Windows told to log less", f"{_who(row)} switched off part of the security logging.")


def _domain_policy(row):
    if _by_person(row):
        yield ("medium", 58, "defense_evasion", "T1484", "Domain password or lockout policy changed by a person",
               f"By {_who(row)}.")


def _account_enabled(row):
    known = {"500": "The built-in administrator", "501": "The guest account"}.get(
        _g(row, "TargetSid").rsplit("-", 1)[-1])
    if known and _g(row, "TargetSid").startswith("S-1-5-21-"):
        yield ("medium", 60, "persistence", "T1078.001", "Built-in account switched on",
               f"{known} ('{_g(row, 'TargetUserName')}') was enabled by {_who(row)}.")


def _account_flags(row):
    target = _g(row, "TargetUserName")
    flags = [text for code, text in _ACCOUNT_FLAGS.items() if code in _g(row, "UserAccountControl")]
    if flags:
        yield ("medium", 62, "persistence", "T1098", "Account made easier to abuse",
               f"{_who(row)} changed '{target}': {', '.join(flags)}.")
    delegate = _g(row, "AllowedToDelegateTo").strip()
    if delegate and delegate not in ("-", "%%1793"):
        yield ("medium", 60, "persistence", "T1098", "Account may act as other users",
               f"{_who(row)} let '{target}' delegate to {delegate[:200]}.")
    history = _g(row, "SidHistory").strip()
    if history and history not in ("-", "%%1793"):
        yield ("high", 80, "privilege_escalation", "T1134.005", "Old identity added to an account (SID history)",
               f"'{target}' now also counts as {history[:200]}.")


def _computer_created(row):
    yield from _account_flags(row)
    if _by_person(row) and "SeMachineAccountPrivilege" in _g(row, "PrivilegeList"):
        yield ("medium", 55, "persistence", "T1136.002", "Computer account created by an ordinary user",
               f"{_who(row)} added '{_g(row, 'TargetUserName')}'. Any user may do this ten times by default, and "
               f"several attacks on a domain begin with it.")


def _renamed(row):
    old, new = _g(row, "OldTargetUserName"), _g(row, "NewTargetUserName")
    if old.endswith("$") and new and not new.endswith("$"):
        yield ("high", 88, "privilege_escalation", "T1068", "Computer account renamed to look like another account",
               f"'{old}' became '{new}'. noPac (CVE-2021-42278) does this to become a domain controller.")


def _right_given(row):
    rights = [r for r in _STRONG_RIGHTS if r in _g(row, "PrivilegeList")]
    if rights and _by_person(row):
        yield ("medium", 62, "privilege_escalation", "T1134", "Powerful right given to an account",
               f"{_who(row)} gave {', '.join(rights)} to {_g(row, 'TargetSid', 'TargetUserName')}.")


def _sid_history(row):
    yield ("high", 80, "privilege_escalation", "T1134.005", "Old identity added to an account (SID history)",
           f"By {_who(row)}, on '{_g(row, 'TargetUserName')}'.")


def _recovery_password(row):
    yield ("medium", 68, "persistence", "T1098", "Recovery password of a domain controller set",
           f"By {_who(row)}. Whoever knows it can log on even without the domain.")


def _directory(row):
    known = _DIRECTORY_ATTRIBUTES.get(_g(row, "AttributeLDAPDisplayName").lower())
    if known and _by_person(row):
        severity, mitre, meaning = known
        yield (severity, 78 if severity == "high" else 58, "persistence", mitre,
               f"Directory attribute changed: {_g(row, 'AttributeLDAPDisplayName')}",
               f"{_who(row)} changed '{_g(row, 'ObjectDN')[:200]}' — {meaning}.")


def _lsass_object(row):
    if not re.search(r"\\lsass\.exe$", _g(row, "ObjectName"), _I) or _g(row, "ObjectType").lower() != "process":
        return
    try:
        rights = int(_g(row, "AccessMask") or "0", 16)
    except ValueError:
        return
    program = _g(row, "ProcessName")
    name = program.split("\\")[-1].lower()
    installed = re.match(r"^[a-z]:\\(?:windows|program files(?: \(x86\))?)\\(?!temp\\)", program, _I)
    handy = name in ("taskmgr.exe", "rundll32.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "procdump.exe",
                     "procdump64.exe", "wmic.exe", "cscript.exe", "wscript.exe", "mshta.exe")
    if rights & 0x10 and (handy or not installed):
        yield ("medium" if name == "taskmgr.exe" else "high", 65 if name == "taskmgr.exe" else 80,
               "credential_access", "T1003.001", f"Memory of lsass.exe read by {name}",
               f"{_who(row)} used '{program}'. That memory holds passwords.")


def _lsa_package(row):
    package = _g(row, "SecurityPackageName", "AuthenticationPackageName", "NotificationPackageName").split(" : ")[0]
    path = package.strip()
    name = re.sub(r"\.dll$", "", path.split("\\")[-1].lower())
    outside = "\\" in path and not re.match(r"^(?:[a-z]:\\windows|%?\\?systemroot%?)\\system32\\[^\\]+$", path, _I)
    if path and (outside or name not in _LSA_PACKAGES):
        yield ("high" if outside else "medium", 80 if outside else 55, "persistence", "T1547.005",
               "Unusual library loaded into the logon process", f"'{path}' sees every password typed at logon.")


def _certificate_rights(row):
    text = _g(row, "SecuritySettings")
    everyone = re.search(r"\)\s*(?:Everyone|NT AUTHORITY\\(?:Authenticated Users|ANONYMOUS LOGON))\s+"
                         r"(?:CA Administrator|Certificate Manager)", text, _I)
    yield ("high" if everyone else "medium", 80 if everyone else 58, "privilege_escalation", "T1649",
           "Rights on the certificate authority changed",
           f"By {_who(row)}." + (" Every user can now manage it." if everyone else ""))


def _certificate_for_another(row):
    wanted = re.search(r"SAN:[^\s]*?upn=([^\s&@]+)", _g(row, "Attributes") + " " + _g(row, "RequestAttributes"), _I)
    requester = _g(row, "Requester").split("\\")[-1].lower()
    if wanted and requester and wanted.group(1).lower() != requester:
        yield ("high", 85, "credential_access", "T1649", "Certificate requested in the name of another user",
               f"'{requester}' asked for a certificate that logs on as '{wanted.group(1)}'.")


def _certificate_settings(row):
    yield ("medium", 55, "defense_evasion", "T1649", "Settings of the certificate authority changed",
           f"By {_who(row)}: {event_text(row, 300)}")


def _firewall_setting(row):
    # 2003: setting type 1 is "firewall on"; the value is four bytes.
    off = (_g(row, "SettingType") == "1" and re.fullmatch(r"0+", _g(row, "SettingValue"))
           or re.search("enable windows firewall", _g(row, "SettingType"), _I)
           and _g(row, "SettingValue").lower() == "no")
    if off:
        yield ("medium", 62, "defense_evasion", "T1562.004", "Windows firewall switched off",
               f"Profile {_g(row, 'ProfileChanged', 'Profiles')}, by '{_g(row, 'ModifyingApplication') or 'unknown'}'.")


def _firewall_rule(row):
    if _g(row, "ModifyingUser") == _FIREWALL_SERVICE:
        return
    anyone = _g(row, "RemoteAddresses") in ("*", "") and _g(row, "LocalPorts") in ("*", "")
    if (_g(row, "Direction") == "1" and _g(row, "Action") == "3" and _g(row, "Protocol") == "256" and anyone
            and not _g(row, "ApplicationPath") and not _g(row, "ServiceName") and _g(row, "Active") != "0"):
        yield ("medium", 60, "defense_evasion", "T1562.004", "Firewall opened for everything",
               f"Rule '{_g(row, 'RuleName')}' lets anyone connect to any program.")


def _sql_audit(row):
    text = flat_text(row.get("Data") or event_text(row))
    found = re.search(r"statement:(.*?)(?:\nadditional_information:|$)", text, re.S)
    statement = " ".join((found.group(1) if found else "").split())
    if not statement or "succeeded:false" in text:
        return
    who = re.search(r"\nserver_principal_name:([^\n]*)", text)
    by = f"'{who.group(1).strip() if who else 'unknown'}': {statement[:200]}"
    if re.search(r"^(?:alter|drop)\b.*\baudit\b", statement, _I) and re.search(r"^drop|state\s*=\s*off", statement, _I):
        yield ("medium", 65, "defense_evasion", "T1562.002", "SQL Server logging switched off", by)
    elif re.search(r"^alter login \[?sa\]? enable", statement, _I):
        yield ("medium", 65, "persistence", "T1078.001", "SQL Server account 'sa' switched on", by)
    elif re.search(r"\b(?:sysadmin|securityadmin)\b.*\badd member\b|sp_addsrvrolemember", statement, _I):
        yield ("medium", 65, "persistence", "T1098", "SQL Server administrator added", by)
    elif re.search(r"^create login\b", statement, _I):
        yield ("medium", 52, "persistence", "T1136", "SQL Server account created", by)
    elif re.search(r"xp_cmdshell", statement, _I):
        yield ("high", 78, "execution", "T1505.001", "Windows commands run or enabled through SQL Server", by)


def _sql_option(row):
    text = flat_text(row.get("Data") or "").replace("|", " ")
    if re.search(r"(?:xp_cmdshell|Ole Automation Procedures|clr enabled)\b\D*0\s+(?:to\s+)?1\b", text, _I):
        yield ("high", 76, "execution", "T1505.001", "SQL Server allowed to run Windows programs", text[:200])


def _dns_record(row):
    name = re.sub(r"^b'|'$", "", _g(row, "NAME", "Name"))
    if name.startswith("*") or re.fullmatch(r"(?:wpad|isatap)(?:\..*)?", name, _I):
        yield ("medium", 62, "credential_access", "T1557", "DNS name that catches other computers' traffic",
               f"Record '{name}' was added to the zone '{_g(row, 'Zone')}'.")


def _dns_setting(row):
    if "serverlevelplugindll" in _g(row, "Setting").lower():
        yield ("high", 85, "privilege_escalation", "T1574.002", "Library set to load into the DNS server",
               f"New value: {_g(row, 'NewValue')[:200]}")


def _filter_unloaded(row):
    name = _g(row, "DeviceName")
    if ("filtermanager" in _g(row, "provider", "Provider_Name").lower()
            and re.fullmatch(r"sysmon\w*|wdfilter|sentinelmonitor|csagent|mfehidk|epfw\w*", name, _I)):
        # Defender's own driver is replaced at every platform update.
        own = name.lower() == "wdfilter"
        yield ("low" if own else "medium", 30 if own else 60, "defense_evasion", "T1562.001", "Security driver unloaded",
               f"'{name}' stopped watching the disk. This is ordinary only while Windows shuts down or updates.")


RULES = (
    ("security", (4719,), (_audit_policy,)), ("security", (4739,), (_domain_policy,)),
    ("security", (4722,), (_account_enabled,)), ("security", (4720, 4738, 4742), (_account_flags,)),
    ("security", (4741,), (_computer_created,)), ("security", (4781,), (_renamed,)),
    ("security", (4704,), (_right_given,)), ("security", (4765,), (_sid_history,)),
    ("security", (4794,), (_recovery_password,)), ("security", (5136,), (_directory,)),
    ("security", (4656, 4663), (_lsass_object,)), ("security", (4610, 4614, 4622), (_lsa_package,)),
    ("security", (4882,), (_certificate_rights,)), ("security", (4886, 4887), (_certificate_for_another,)),
    ("security", (4885, 4890, 4892, 4899, 4900), (_certificate_settings,)),
    ("security", (4950,), (_firewall_setting,)),
    ("windows firewall with advanced security", (2003, 2082), (_firewall_setting,)),
    ("windows firewall with advanced security", (2004, 2071, 2097), (_firewall_rule,)),
    ("application", (33205,), (_sql_audit,)), ("application", (15457,), (_sql_option,)),
    ("dnsserver", (515,), (_dns_record,)), ("dnsserver", (541,), (_dns_setting,)),
    ("system", (1,), (_filter_unloaded,)),
)
