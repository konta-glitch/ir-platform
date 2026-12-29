"""Rules for domain, certificate, SQL, SSH and DNS servers and the firewall:
the attack next to the ordinary event."""
import pytest

from test_event_rules import SYS, _severity

FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
DNS = "Microsoft-Windows-DNSServer/Audit"
OPEN = dict(Direction="1", Action="3", Protocol="256", RemoteAddresses="*", RuleName="r")
ADMIN = "S-1-5-21-1-2-3-500"


def _sql(statement, action="AL  "):
    return dict(Data=[f"action_id:{action}\nsucceeded:true\nserver_principal_name:D\\bob\nstatement:{statement}\n"
                      "additional_information:\n"])


@pytest.mark.parametrize("event_id,fields,severity", [
    (4719, dict(SubjectUserName="bob", AuditPolicyChanges="%%8448"), "medium"),
    (4719, dict(SubjectUserName="PC$", AuditPolicyChanges="%%8448"), "low"),
    (4719, dict(SubjectUserName="bob", AuditPolicyChanges="%%8449"), None),
    (4739, dict(SubjectUserName="bob"), "medium"), (4739, dict(SubjectUserName="DC$"), None),
    (4722, dict(TargetSid="S-1-5-21-1-2-3-501"), "medium"), (4722, dict(TargetSid="S-1-5-21-1-2-3-1501"), None),
    (4738, dict(UserAccountControl="%%2096"), "medium"), (4738, dict(UserAccountControl="%%2089"), None),
    (4738, dict(SidHistory=ADMIN), "high"), (4738, dict(SidHistory="-", AllowedToDelegateTo="-"), None),
    (4741, dict(SubjectUserName="bob", PrivilegeList="SeMachineAccountPrivilege", UserAccountControl="%%2087"), "medium"),
    (4741, dict(SubjectUserName="bob", PrivilegeList="-"), None),
    (4781, dict(OldTargetUserName="PC1$", NewTargetUserName="DC1"), "high"),
    (4781, dict(OldTargetUserName="PC1$", NewTargetUserName="PC2$"), None),
    (4704, dict(SubjectUserName="bob", PrivilegeList="SeDebugPrivilege"), "medium"),
    (4704, dict(SubjectUserName="bob", PrivilegeList="SeShutdownPrivilege"), None),
    (4704, dict(SubjectUserName="PC$", PrivilegeList="SeDebugPrivilege"), None),
    (5136, dict(SubjectUserName="bob", AttributeLDAPDisplayName="msDS-KeyCredentialLink"), "high"),
    (5136, dict(SubjectUserName="bob", AttributeLDAPDisplayName="description"), None),
    (4663, dict(ObjectType="Process", ObjectName="\\Device\\V\\lsass.exe", AccessMask="0x10",
                ProcessName=SYS + "Taskmgr.exe"), "medium"),
    (4663, dict(ObjectType="Process", ObjectName="\\Device\\V\\lsass.exe", AccessMask="0x10",
                ProcessName="C:\\Temp\\a.exe"), "high"),
    (4663, dict(ObjectType="Process", ObjectName="\\Device\\V\\lsass.exe", AccessMask="0x10",
                ProcessName="C:\\Program Files\\AV\\scan.exe"), None),
    (4622, dict(SecurityPackageName=SYS + "lsasrv.dll : Negotiate"), None),
    (4622, dict(SecurityPackageName=SYS + "strange.dll : X"), "medium"),
    (4622, dict(SecurityPackageName="C:\\Temp\\kerberos.dll : X"), "high"),
    (4882, dict(SecuritySettings="Allow(0x303) Everyone CA Administrator Certificate Manager"), "high"),
    (4882, dict(SecuritySettings="Allow(0x200) Everyone Enroll"), "medium"),
    (4886, dict(Requester="D\\bob", Attributes="CertificateTemplate:U SAN:upn=admin@d.lan"), "high"),
    (4886, dict(Requester="D\\bob", Attributes="CertificateTemplate:U SAN:upn=bob@d.lan"), None),
    (4950, dict(SettingType="Enable Windows Firewall", SettingValue="No"), "medium"),
    (4950, dict(SettingType="Enable Windows Firewall", SettingValue="Yes"), None),
    (5142, dict(ShareName="\\\\*\\Kiwi Legit Printer", ShareLocalPath="Kiwi Legit Printer"), "high"),
])
def test_security(event_id, fields, severity):
    assert _severity(event_id, "Security", **fields) == severity


@pytest.mark.parametrize("event_id,channel,fields,severity", [
    (2003, FIREWALL, dict(SettingType="1", SettingValue="00000000"), "medium"),
    (2003, FIREWALL, dict(SettingType="1", SettingValue="01000000"), None),
    (2004, FIREWALL, OPEN, "medium"), (2004, FIREWALL, dict(OPEN, ApplicationPath="C:\\a.exe"), None),
    (2004, FIREWALL, dict(OPEN, LocalPorts="443"), None),
    (2004, FIREWALL, dict(OPEN, ModifyingUser="S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052"), None),
    (33205, "Application", _sql("ALTER LOGIN [sa] ENABLE"), "medium"),
    (33205, "Application", _sql("DROP DATABASE AUDIT SPECIFICATION [a]"), "medium"),
    (33205, "Application", _sql("ALTER SERVER AUDIT [a] WITH (STATE = ON)"), None),
    (33205, "Application", _sql("EXEC xp_cmdshell 'whoami'"), "high"),
    (33205, "Application", _sql("SELECT 1"), None),
    (15457, "Application", dict(Data=["xp_cmdshell", "0", "1"]), "high"),
    (15457, "Application", dict(Data=["show advanced options", "0", "1"]), None),
    (515, DNS, dict(NAME="b'*.zone'"), "medium"), (515, DNS, dict(NAME="b'www.zone'"), None),
    (541, DNS, dict(Setting="b'ServerLevelPluginDll'", NewValue="C:\\a.dll"), "high"),
    (541, DNS, dict(Setting="b'EventLogLevel'"), None),
    (1, "System", dict(provider="Microsoft-Windows-FilterManager", DeviceName="SysmonDrv"), "medium"),
    (1, "System", dict(provider="Microsoft-Windows-FilterManager", DeviceName="luafv"), None),
    (1, "System", dict(provider="Microsoft-Windows-FilterManager", DeviceName="WdFilter"), "low"),
    (1, "System", dict(provider="Microsoft-Windows-Kernel-General", DeviceName="SysmonDrv"), None),
    (400, "Windows PowerShell", dict(Data=["\tHostApplication=powershell -c ((" + "91 , " * 80 + "10))"]), "high"),
    (400, "Windows PowerShell", dict(Data=["\tHostApplication=powershell -File C:\\a.ps1"]), None),
    (800, "Windows PowerShell", dict(Data=["Set-MpPreference -HighThreatDefaultAction 6"]), "medium"),
    (800, "Windows PowerShell", dict(Data=["Add-PrinterPort -Name C:\\Windows\\System32\\u.dll"]), "medium"),
    (800, "Windows PowerShell", dict(Data=["sdelete64.exe -p 3 C:\\a.txt"]), "medium"),
    (800, "Windows PowerShell", dict(Data=["using System.Security.Cryptography; bool UsersDelete;"]), None),
    (800, "Windows PowerShell", dict(Data=["Get-Date", "\tDetailSequence=1 HostApplication=vssadmin delete shadows"]),
     None),
])
def test_other_logs(event_id, channel, fields, severity):
    assert _severity(event_id, channel, **fields) == severity


def test_repeated_events():
    ssh = dict(payload="Failed password for bob from 10.0.0.5 port 22 ssh2")
    assert _severity(4, "OpenSSH/Operational", [ssh] * 5) == "medium"
    assert _severity(4, "OpenSSH/Operational", [ssh] * 4) is None
    one = dict(Status="0x18", IpAddress="10.0.0.5", TargetUserName="bob")
    assert _severity(4771, "Security", [one] * 10) == "medium"
    assert _severity(4771, "Security", [one] * 9) is None
    rdp = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
    assert _severity(131, rdp, [dict(ClientIP=f"10.0.0.5:{p}") for p in range(1000, 1030)]) == "medium"
    assert _severity(131, rdp, [dict(ClientIP=f"10.0.0.{p}:99") for p in range(30)]) is None
    asked = [dict(CommandLine=c) for c in ("whoami /all", "net group x /domain", "nltest /dclist:", "systeminfo")]
    assert _severity(4688, "Security", asked) == "medium"
    assert _severity(4688, "Security", asked[:3] + asked[:3]) is None
