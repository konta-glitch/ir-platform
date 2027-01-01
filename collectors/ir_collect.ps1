<#
.SYNOPSIS
    IR Collector - standalone forensic artifact collector for Windows.
    Needs only Windows PowerShell 5.1 or later. Nothing to install.

.DESCRIPTION
    Takes the live state (processes, connections, users), persistence (services,
    tasks, autoruns, WMI), the original event logs and registry hives, and
    traces of execution. Writes one ZIP to the current folder.

    The ZIP holds personal data (command history, logins, file names). Get
    authorisation first and handle it as evidence.

    What could not be collected is written to collection_log.json, and the
    platform shows it in the report. An empty result is not a clean result.

.PARAMETER Quick
    Live state, persistence and the last 3 days of the main event logs only.

.PARAMETER CollectFiles
    Also copy suspicious program files, so that YARA has content to scan.

.PARAMETER Loki
    Folder of Loki-RS (scripts/get-loki.sh). Also scans all files and the memory
    of running programs. With -Quick only the memory.

.PARAMETER AuditTrail
    Also list every file on the local disks.

.PARAMETER NoShadowCopy
    Do not make a temporary shadow copy for files that Windows keeps locked
    (Amcache, SRUM). They are then missing.

.PARAMETER PrintConfig
    Only show what would be collected.

.PARAMETER OutputDir
    Folder for the ZIP. Default: the current folder.

.PARAMETER MaxFileMB
    Largest file to copy with -CollectFiles.

.PARAMETER NoZip
    Leave a folder instead of a ZIP.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File ir_collect.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File ir_collect.ps1 -CollectFiles -OutputDir E:\evidence
#>

# This file must stay plain ASCII. Windows PowerShell 5.1 reads a script without
# a byte-order mark in the local code page, where the last byte of a long dash is
# a quotation mark: one in a string stopped the whole script from starting.

param(
    [switch]$Quick,
    [switch]$CollectFiles,
    [string]$OutputDir = "",
    [int]$MaxFileMB = 32,
    [string]$Loki = "",
    [switch]$AuditTrail,
    [switch]$NoShadowCopy,
    [switch]$PrintConfig,
    [switch]$NoZip
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
# Otherwise 5.1 writes some lists as {"value": [...], "Count": n}.
Remove-TypeData System.Array -ErrorAction SilentlyContinue

# ---- Setup ------------------------------------------------------------------

if (-not $OutputDir) { $OutputDir = (Get-Location -PSProvider FileSystem).ProviderPath }
if (-not (Test-Path -LiteralPath $OutputDir -PathType Container)) {
    Write-Host "The folder $OutputDir does not exist." -ForegroundColor Red
    exit 2
}
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).ProviderPath
if ($Loki) {
    if (-not (Test-Path -LiteralPath "$Loki\loki.exe") -or -not (Test-Path -LiteralPath "$Loki\signatures")) {
        Write-Host "No loki.exe and signatures folder in $Loki" -ForegroundColor Red
        exit 2
    }
    $Loki = (Resolve-Path -LiteralPath $Loki).ProviderPath
}
$Name = "IR_{0}_{1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
# Always a new folder of our own: only this one is deleted at the end.
$Out = Join-Path $OutputDir $Name
try { if (-not $PrintConfig) { New-Item -ItemType Directory -Path $Out -ErrorAction Stop | Out-Null } }
catch { Write-Host "Cannot write to ${OutputDir}: $($_.Exception.Message)" -ForegroundColor Red; exit 2 }

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$Log = New-Object System.Collections.ArrayList
$Utf8 = New-Object System.Text.UTF8Encoding($false)

Write-Host ""
Write-Host "  IR Collector - $env:COMPUTERNAME"
Write-Host "  Mode: $(if ($Quick) { 'quick' } else { 'full' })$(if ($CollectFiles) { ', with file content' })$(if ($Loki) { ', with Loki-RS' })"
if ($PrintConfig) { Write-Host "  Nothing is collected now. Lists and original files:" }

# ---- Helpers ----------------------------------------------------------------

function Add-Note([string]$Artifact, [string]$Status, [string]$Reason) {
    [void]$Log.Add(@{ artifact = $Artifact; status = $Status; reason = $Reason })
}

# Called by a collecting block: why something is missing.
$script:Missing = @()
function Add-Missing([string]$Reason) { $script:Missing += $Reason }

function Get-FirstLine($Problem) { ("$($Problem.Exception.Message)" -split '\r?\n')[0] }

function Save-Json([string]$File, $Rows) {
    $json = ConvertTo-Json -InputObject @($Rows) -Depth 6 -Compress
    [IO.File]::WriteAllText((Join-Path $Out $File), $json, $Utf8)
}

function Collect([string]$Artifact, [scriptblock]$Action) {
    if ($PrintConfig) { Write-Host "  $Artifact"; return }
    Write-Host ("  [*] {0,-26}" -f $Artifact) -NoNewline
    $script:Missing = @()
    $Error.Clear()
    # One by one, so that a failure halfway keeps what was already collected.
    $rows = New-Object System.Collections.ArrayList
    $ErrorActionPreference = "SilentlyContinue"     # single items may fail
    try { & $Action | ForEach-Object { if ($null -ne $_) { [void]$rows.Add($_) } } }
    catch { Add-Missing (Get-FirstLine $_) }
    if ($rows.Count -eq 0 -and $script:Missing.Count -eq 0) {
        # Nothing at all and an error is not the same as "there is nothing". A
        # folder or key that does not exist is.
        $why = @($Error | Where-Object { $_.Exception -and $_.Exception -isnot [System.Management.Automation.ItemNotFoundException] })
        if ($why) { Add-Missing (Get-FirstLine $why[-1]) }
    }
    if ($rows.Count -eq 0 -and $script:Missing.Count -gt 0) {
        Add-Note $Artifact "error" $script:Missing[0]
        Write-Host " not collected: $($script:Missing[0])" -ForegroundColor Yellow
        return
    }
    foreach ($m in ($script:Missing | Select-Object -Unique)) { Add-Note $Artifact "partial" $m }
    try {
        Save-Json "$Artifact.json" $rows
        Write-Host " $($rows.Count)" -ForegroundColor Green
    }
    catch {
        Add-Note $Artifact "error" $_.Exception.Message
        Write-Host " could not be saved: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# All times in UTC, in one format.
function Get-Utc($Time) {
    if ($Time -is [datetime] -and $Time.Year -gt 1980) { $Time.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { "" }
}
function Get-FileTimeUtc([byte[]]$Bytes, [int]$Offset) {
    if (-not $Bytes -or $Bytes.Length -lt $Offset + 8) { return "" }
    $ticks = [BitConverter]::ToInt64($Bytes, $Offset)
    if ($ticks -le 0) { return "" }
    try { Get-Utc ([datetime]::FromFileTimeUtc($ticks)) } catch { "" }
}

$Hashes = @{}
function Get-Sha256([string]$Path) {
    if (-not $Path) { return "" }
    if (-not $Hashes.ContainsKey($Path)) {
        $h = Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction SilentlyContinue
        $Hashes[$Path] = if ($h) { $h.Hash.ToLower() } else { "" }
    }
    $Hashes[$Path]
}

$Signers = @{}
function Get-Signer([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return "" }
    if (-not $Signers.ContainsKey($Path)) {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
        $Signers[$Path] = if (-not $s) { "" }
            elseif ($s.Status -eq "Valid") { $s.SignerCertificate.GetNameInfo("SimpleName", $false) }
            elseif ($s.Status -eq "NotSigned") { "unsigned" }
            else { "invalid signature: $($s.Status)" }
    }
    $Signers[$Path]
}

# The program in a command line: "C:\a b\c.exe" -x, C:\a\c.exe -x, \SystemRoot\...
function Get-Program([string]$Command) {
    if (-not $Command) { return "" }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim()) -replace '^\\\?\?\\', '' `
        -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^system32\\', "$env:SystemRoot\System32\"
    if ($c -match '^"([^"]+)"') { return $matches[1] }
    if ($c -match '^(.+?\.(?:exe|dll|sys|com|scr|bat|cmd|ps1|vbs|js))(?:\s|,|$)') { return $matches[1] }
    ($c -split '\s+')[0]
}

# Works on files that another program is writing to, and gives plain strings:
# 5.1 turns the lines of Get-Content into objects when it writes JSON.
function Read-Lines([string]$Path, [int]$Last) {
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]"ReadWrite,Delete")
    $reader = New-Object IO.StreamReader($stream, $true)
    $queue = New-Object System.Collections.Generic.Queue[string]
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            $queue.Enqueue($line)
            if ($queue.Count -gt $Last) { [void]$queue.Dequeue() }
        }
    } finally { $reader.Dispose() }
    , $queue.ToArray()
}

# Every profile on the computer, not only the one of whoever runs this.
$Users = @(Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
    Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) } |
    ForEach-Object { @{ name = (Split-Path $_.LocalPath -Leaf); home = $_.LocalPath; sid = $_.SID } })

if (-not $IsAdmin) {
    Write-Host "  [!] Not run as Administrator: event logs, other users and protected files will be missing" -ForegroundColor Yellow
    Add-Note "whole collection" "partial" "not run as Administrator: protected logs, registry and other users' data are missing"
}
Write-Host ""

# ---- System -------------------------------------------------------------------

Collect "system_info" {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    @{
        hostname = $env:COMPUTERNAME; domain = $cs.Domain; user = "$env:USERDOMAIN\$env:USERNAME"
        os = "Windows"; os_version = "$($os.Caption) $($os.Version)"; architecture = $env:PROCESSOR_ARCHITECTURE
        install_date = Get-Utc $os.InstallDate; last_boot = Get-Utc $os.LastBootUpTime
        timezone = [TimeZoneInfo]::Local.Id; collection_time = Get-Utc (Get-Date); is_admin = $IsAdmin
        powershell = "$($PSVersionTable.PSVersion)"
    }
}

# ---- Live state -----------------------------------------------------------------

Collect "processes" {
    Get-CimInstance Win32_Process | ForEach-Object {
        $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        @{
            pid = $_.ProcessId; ppid = $_.ParentProcessId; name = $_.Name; path = $_.ExecutablePath
            cmdline = $_.CommandLine; user = if ($owner.User) { "$($owner.Domain)\$($owner.User)" } else { "" }
            create_time = Get-Utc $_.CreationDate; sha256 = Get-Sha256 $_.ExecutablePath
            signed_by = Get-Signer $_.ExecutablePath
        }
    }
}

Collect "loaded_modules" {
    # Libraries inside programs, except those in the folders of Windows itself.
    $seen = @{}
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        foreach ($m in $p.Modules) {
            $f = $m.FileName
            if (-not $f -or $f -eq $p.Path -or $f -match '^[A-Z]:\\Windows\\(System32|SysWOW64|WinSxS|assembly|SystemApps|Microsoft\.NET)\\') { continue }
            if (-not $seen.ContainsKey($f)) { $seen[$f] = New-Object System.Collections.ArrayList }
            [void]$seen[$f].Add("$($p.ProcessName) ($($p.Id))")
        }
    }
    foreach ($f in $seen.Keys) { @{ path = $f; signed_by = Get-Signer $f; processes = @($seen[$f] | Select-Object -First 10) -join ", "; process_count = $seen[$f].Count } }
}

$Names = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $Names[[int]$_.Id] = $_ }
function Join-Address($Address, $Port) { if ("$Address".Contains(":")) { "[$Address]:$Port" } else { "${Address}:$Port" } }

Collect "network_connections" {
    Get-NetTCPConnection | Where-Object { $_.State -ne "Listen" -and $_.State -ne "Bound" } | ForEach-Object {
        $p = $Names[[int]$_.OwningProcess]
        @{
            proto = "tcp"; state = "$($_.State)".ToUpper()
            local = Join-Address $_.LocalAddress $_.LocalPort; remote = Join-Address $_.RemoteAddress $_.RemotePort
            pid = $_.OwningProcess; process_name = $p.ProcessName; process_path = $p.Path; created = Get-Utc $_.CreationTime
        }
    }
}

Collect "listening_ports" {
    Get-NetTCPConnection -State Listen | ForEach-Object {
        $p = $Names[[int]$_.OwningProcess]
        @{ proto = "tcp"; local = Join-Address $_.LocalAddress $_.LocalPort; pid = $_.OwningProcess; process_name = $p.ProcessName; process_path = $p.Path }
    }
    Get-NetUDPEndpoint | ForEach-Object {
        $p = $Names[[int]$_.OwningProcess]
        @{ proto = "udp"; local = Join-Address $_.LocalAddress $_.LocalPort; pid = $_.OwningProcess; process_name = $p.ProcessName; process_path = $p.Path }
    }
}

Collect "dns_cache" { Get-DnsClientCache | ForEach-Object { @{ name = $_.Entry; type = "$($_.Type)"; data = $_.Data; ttl = $_.TimeToLive } } }
Collect "arp_table" { Get-NetNeighbor | Where-Object { $_.LinkLayerAddress } | ForEach-Object { @{ ip = $_.IPAddress; mac = $_.LinkLayerAddress; state = "$($_.State)"; interface = $_.InterfaceAlias } } }
Collect "network_interfaces" { Get-NetIPAddress | ForEach-Object { @{ interface = $_.InterfaceAlias; family = "$($_.AddressFamily)"; address = $_.IPAddress } } }
Collect "hosts_and_resolver" {
    $f = "$env:SystemRoot\System32\drivers\etc\hosts"
    (Read-Lines $f 100000) | Where-Object { $_ -match '^\s*[^#\s]' } | ForEach-Object { @{ path = $f; line = $_ } }
    Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses } | ForEach-Object { @{ path = $_.InterfaceAlias; line = $_.ServerAddresses -join ", " } }
}
Collect "shared_folders" {
    Get-SmbShare | ForEach-Object {
        $access = @(Get-SmbShareAccess -Name $_.Name -ErrorAction SilentlyContinue | ForEach-Object { "$($_.AccountName): $($_.AccessControlType) $($_.AccessRight)" })
        @{ name = $_.Name; path = $_.Path; type = "smb"; description = $_.Description; special = $_.Special; access = $access -join "; " }
    }
}
Collect "smb_sessions" {
    Get-SmbSession | ForEach-Object { @{ kind = "connected to this computer"; computer = $_.ClientComputerName; user = $_.ClientUserName; open_files = $_.NumOpens; seconds = $_.SecondsExists } }
    Get-SmbOpenFile | ForEach-Object { @{ kind = "file opened from the network"; computer = $_.ClientComputerName; user = $_.ClientUserName; path = $_.Path } }
    Get-SmbConnection | ForEach-Object { @{ kind = "connected from this computer"; computer = $_.ServerName; share = $_.ShareName; user = $_.UserName } }
}
Collect "firewall_rules" {
    # Straight from the registry: Get-NetFirewallRule needs minutes for the same.
    foreach ($k in "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules", "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules") {
        $key = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
        if (-not $key) { continue }
        foreach ($n in $key.GetValueNames()) {
            $f = @{}
            foreach ($part in "$($key.GetValue($n))".Split("|")) {
                $i = $part.IndexOf("=")
                if ($i -gt 0) { $a = $part.Substring(0, $i); $v = $part.Substring($i + 1); $f[$a] = if ($f[$a]) { "$($f[$a]), $v" } else { $v } }
            }
            @{
                name = $f["Name"]; id = $n; enabled = ($f["Active"] -eq "TRUE"); action = $f["Action"]; direction = $f["Dir"]; protocol = $f["Protocol"]
                local_port = "$($f['LPort'])$($f['LPort2_10'])"; remote_port = $f["RPort"]; remote_address = $f["RA4"]
                program = [Environment]::ExpandEnvironmentVariables("$($f['App'])"); service = $f["Svc"]; from_policy = $k -like "*Policies*"
            }
        }
    }
}
Collect "logged_in_users" {
    Get-CimInstance Win32_LogonSession | ForEach-Object {
        $session = $_
        Get-CimAssociatedInstance -InputObject $session -ResultClassName Win32_Account | ForEach-Object {
            @{ user = "$($_.Domain)\$($_.Name)"; logon_type = $session.LogonType; start_time = Get-Utc $session.StartTime }
        }
    }
}

# ---- Persistence ------------------------------------------------------------------

Collect "services" {
    # Drivers too: a vulnerable driver is a common way to switch off protection.
    foreach ($class in "Win32_Service", "Win32_SystemDriver") {
        Get-CimInstance $class | ForEach-Object {
            $program = Get-Program $_.PathName
            $dll = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
            @{
                name = $_.Name; display_name = $_.DisplayName; state = $_.State; start_mode = $_.StartMode
                path = $_.PathName; account = $_.StartName; service_dll = $dll
                signed_by = Get-Signer $(if ($dll) { [Environment]::ExpandEnvironmentVariables($dll) } else { $program })
                kind = if ($class -eq "Win32_Service") { "service" } else { "driver" }
            }
        }
    }
}

Collect "scheduled_tasks" {
    # Disabled ones too: they show what was there.
    Get-ScheduledTask | ForEach-Object {
        $task = $_
        $info = $task | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        foreach ($a in $task.Actions) {
            @{
                name = "$($task.TaskPath)$($task.TaskName)"; state = "$($task.State)"; author = $task.Author; registered = $task.Date
                run_as = $task.Principal.UserId; command = if ($a.Execute) { $a.Execute } else { "COM handler $($a.ClassId)" }
                args = $a.Arguments; last_run = Get-Utc $info.LastRunTime; next_run = Get-Utc $info.NextRunTime
                last_result = $info.LastTaskResult; hidden = $task.Settings.Hidden
                triggers = @($task.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace '^MSFT_Task' }) -join ", "
            }
        }
    }
}

Collect "autoruns" {
    $roots = @("HKLM:\SOFTWARE", "HKLM:\SOFTWARE\WOW6432Node")
    # Registry of every user who is logged in.
    $loaded = @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$|^S-1-12-1-[\d-]+$' } | ForEach-Object { $_.PSChildName })
    $roots += $loaded | ForEach-Object { "Registry::HKEY_USERS\$_\SOFTWARE" }
    foreach ($u in $Users) { if ($loaded -notcontains $u.sid) { Add-Missing "registry of user $($u.name) not read: the user is not logged in" } }

    function Read-Key($Path, $Only) {
        $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
        if (-not $k) { return }
        foreach ($n in $k.GetValueNames()) {
            if ($Only -and $Only -notcontains $n) { continue }
            $v = $k.GetValue($n, "", "DoNotExpandEnvironmentNames") -join ", "
            if ($v) { @{ key = $k.Name; name = $n; value = "$v"; signed_by = Get-Signer (Get-Program $v) } }
        }
    }
    foreach ($r in $roots) {
        foreach ($k in "Run", "RunOnce", "RunServices", "Policies\Explorer\Run") { Read-Key "$r\Microsoft\Windows\CurrentVersion\$k" }
        Read-Key "$r\Microsoft\Windows NT\CurrentVersion\Winlogon" @("Shell", "Userinit", "Taskman")
        Read-Key "$r\Microsoft\Windows NT\CurrentVersion\Windows" @("AppInit_DLLs", "Load", "Run")
        Get-ChildItem -LiteralPath "$r\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue |
            ForEach-Object { Read-Key $_.PSPath @("Debugger") }
        Get-ChildItem -LiteralPath "$r\Microsoft\Windows NT\CurrentVersion\SilentProcessExit" -ErrorAction SilentlyContinue |
            ForEach-Object { Read-Key $_.PSPath @("MonitorProcess") }
    }
    Read-Key "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" @("Authentication Packages", "Security Packages", "Notification Packages")
    Read-Key "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" @("BootExecute")

    $shell = New-Object -ComObject WScript.Shell
    $folders = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
    $folders += $Users | ForEach-Object { Join-Path $_.home "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" }
    foreach ($d in $folders) {
        Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "desktop.ini" } | ForEach-Object {
            $target = $_.FullName
            if ($_.Extension -eq ".lnk") { $l = $shell.CreateShortcut($_.FullName); $target = "$($l.TargetPath) $($l.Arguments)".Trim() }
            @{ key = $d; name = $_.Name; value = $target; modified = Get-Utc $_.LastWriteTime; signed_by = Get-Signer (Get-Program $target) }
        }
    }
}

Collect "wmi_subscriptions" {
    foreach ($ns in "root\subscription", "root\default") {
        foreach ($class in "__EventFilter", "__EventConsumer", "__FilterToConsumerBinding") {
            Get-CimInstance -Namespace $ns -ClassName $class -ErrorAction SilentlyContinue | ForEach-Object {
                # What it runs is the part that matters.
                @{
                    type = $_.CimClass.CimClassName; namespace = $ns; name = $_.Name; query = $_.Query
                    command = (@($_.ExecutablePath, $_.CommandLineTemplate, $_.ScriptFileName, $_.ScriptText) | Where-Object { $_ }) -join " "
                    filter = "$($_.Filter.Name)"; consumer = "$($_.Consumer.Name)"
                }
            }
        }
    }
}

Collect "bits_jobs" {
    Get-BitsTransfer -AllUsers | ForEach-Object {
        $job = $_
        foreach ($f in $job.FileList) {
            @{ name = $job.DisplayName; state = "$($job.JobState)"; owner = $job.OwnerAccount; created = Get-Utc $job.CreationTime; url = $f.RemoteName; path = $f.LocalName }
        }
    }
}

# ---- Users --------------------------------------------------------------------------

Collect "local_users" {
    Get-LocalUser | ForEach-Object {
        @{ name = $_.Name; enabled = $_.Enabled; last_logon = Get-Utc $_.LastLogon; password_last_set = Get-Utc $_.PasswordLastSet; password_required = $_.PasswordRequired; description = $_.Description; sid = "$($_.SID)" }
    }
}
Collect "local_groups" {
    Get-LocalGroup | ForEach-Object {
        # Get-LocalGroupMember fails on a whole group for one unknown account.
        $members = @(([ADSI]"WinNT://./$($_.Name),group").psbase.Invoke("Members") | ForEach-Object { ([ADSI]$_).Path -replace '^WinNT://', '' })
        @{ name = $_.Name; sid = "$($_.SID)"; members = $members -join ", " }
    }
}

Collect "powershell_history" {
    foreach ($u in $Users) {
        $d = Join-Path $u.home "AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine"
        Get-ChildItem -LiteralPath $d -Filter "*_history.txt" -ErrorAction SilentlyContinue | ForEach-Object {
            $file = $_.FullName; $n = 0
            foreach ($line in (Read-Lines $file 20000)) { $n++; if ($line.Trim()) { @{ user = $u.name; path = $file; line_number = $n; command = $line } } }
        }
    }
}

# ---- Protection -----------------------------------------------------------------------

Collect "protection_state" {
    $s = Get-MpComputerStatus
    if ($s) {
        foreach ($p in "AntivirusEnabled", "RealTimeProtectionEnabled", "BehaviorMonitorEnabled", "IsTamperProtected") { @{ name = "Defender $p"; value = "$($s.$p)" } }
        @{ name = "Defender signatures"; value = Get-Utc $s.AntivirusSignatureLastUpdated }
    }
    $m = Get-MpPreference
    foreach ($p in "ExclusionPath", "ExclusionProcess", "ExclusionExtension") { foreach ($v in $m.$p) { @{ name = "Defender $p"; value = "$v" } } }
    Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { @{ name = "Antivirus"; value = $_.displayName } }
    Get-NetFirewallProfile | ForEach-Object { @{ name = "Firewall $($_.Name)"; value = "$($_.Enabled)" } }
}
Collect "defender_detections" {
    Get-MpThreatDetection | ForEach-Object {
        $t = Get-MpThreat -ThreatID $_.ThreatID
        @{ threat = $t.ThreatName; path = @($_.Resources) -join "; "; process = $_.ProcessName; user = $_.DomainUser; time = Get-Utc $_.InitialDetectionTime; cleaned = $_.ActionSuccess }
    }
}

# ---- Event logs, as they are ------------------------------------------------------------
#
# The original .evtx files: every detection and Sigma rule of the platform works
# on them. Texts from Get-WinEvent, cut to 500 characters, matched almost none.

if ($PrintConfig) { Write-Host "  evtx\ $(if ($Quick) { 'the last 3 days of the main event logs' } else { 'every event log that is not empty' })" }
else {
Write-Host ("  [*] {0,-26}" -f "event logs") -NoNewline
$EvtxDir = Join-Path $Out "evtx"
New-Item -ItemType Directory -Path $EvtxDir | Out-Null
$MainLogs = @("Security", "System", "Application", "Windows PowerShell",
    "Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational", "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WMI-Activity/Operational", "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-TerminalServices-RDPClient/Operational", "Microsoft-Windows-WinRM/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall")
$All = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue)
if (-not ($All | Where-Object { $_.LogName -eq "Security" })) { Add-Note "evtx_Security" "error" "the Security log could not be opened (Administrator needed)" }
$Logs = @($All | Where-Object { $_.RecordCount -gt 0 -and $_.LogType -notin "Analytical", "Debug" } | ForEach-Object { $_.LogName })
if ($Quick) { $Logs = @($Logs | Where-Object { $MainLogs -contains $_ }) }
$done = 0
foreach ($l in $Logs) {
    # "%254" is "%4" (how Windows itself writes the slash) after URL decoding.
    $file = Join-Path $EvtxDir ((($l -replace '/', '%254') -replace '[\\:*?"<>|]', '_') + ".evtx")
    $arguments = @("epl", $l, $file, "/ow:true")
    if ($Quick) { $arguments += "/q:*[System[TimeCreated[timediff(@SystemTime) <= 259200000]]]" }
    $answer = & wevtutil.exe $arguments 2>&1
    if ($LASTEXITCODE -eq 0) { $done++ } else { Add-Note "evtx_$l" "error" "could not be exported: $(@($answer)[0])" }
}
if ($Quick) { Add-Note "event logs" "partial" "quick mode: only the last 3 days of the main logs" }
Write-Host " $done of $($Logs.Count) logs" -ForegroundColor Green
}

# ---- Slower parts -------------------------------------------------------------------------

if (-not $Quick) {
    # Original files, under disk\C\... as they lie on the disk. The platform reads
    # Prefetch, Amcache, Shimcache, UserAssist, shellbags, shortcuts, Jump Lists,
    # SRUM, PCA, ETL and browser history from them. Not SAM and SECURITY (password
    # hashes), and from browsers never passwords or cookies.
    $W = $env:SystemRoot
    $Wanted = @("$W\Prefetch\*.pf", "$W\AppCompat\Programs\Amcache.hve", "$W\AppCompat\Programs\Amcache.hve.LOG?", "$W\appcompat\pca\*.txt",
        "$W\System32\sru\SRUDB.dat", "$W\System32\LogFiles\WMI\*.etl", "$W\System32\WDI\LogFiles\*.etl",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*.lnk")
    $InProfile = @("AppData\Roaming\Microsoft\Windows\Recent\*.lnk", "AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\*",
        "AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\*", "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*.lnk",
        "Desktop\*.lnk", "Downloads\*.lnk",
        "AppData\Local\Google\Chrome\User Data\*\History", "AppData\Local\Microsoft\Edge\User Data\*\History",
        "AppData\Local\BraveSoftware\Brave-Browser\User Data\*\History", "AppData\Local\Vivaldi\User Data\*\History",
        "AppData\Local\Chromium\User Data\*\History", "AppData\Roaming\Opera Software\*\History",
        "AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite", "AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite-wal")

    if ($PrintConfig) {
        Write-Host "  disk\ original files:"
        foreach ($f in @("$W\System32\config\SYSTEM", "$W\System32\config\SOFTWARE") + $Wanted) { Write-Host "      $f" }
        foreach ($f in @("NTUSER.DAT", "AppData\Local\Microsoft\Windows\UsrClass.dat") + $InProfile) { Write-Host "      <every user>\$f" }
        Write-Host "      $W\INF\setupapi.dev*.log"
    }

    # C:\a\b -> <collection>\disk\C\a\b, with the folders made.
    function Get-Target([string]$Path) {
        $t = Join-Path $Out ("disk\" + $Path.Replace(":", ""))
        [void][IO.Directory]::CreateDirectory((Split-Path $t -Parent))
        $t
    }
    function Copy-Shared([string]$From, [string]$To) {
        $in = New-Object IO.FileStream($From, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]"ReadWrite,Delete")
        try { $o = [IO.File]::Create($To); try { $in.CopyTo($o) } finally { $o.Dispose() } } finally { $in.Dispose() }
    }
    # Files that Windows keeps locked are read from a shadow copy that exists only
    # for as long as this takes. Windows deletes the oldest shadow copy when the
    # space for them runs out, and those can be evidence: then none is made.
    $script:Shadow = $null
    $script:ShadowProblem = ""
    function Get-ShadowPath {
        if ($script:Shadow) { return $script:Shadow.link }
        if ($script:ShadowProblem) { return "" }
        if ($NoShadowCopy) { $script:ShadowProblem = "locked by Windows, and no shadow copy was wanted"; return "" }
        if (-not $IsAdmin) { $script:ShadowProblem = "locked by Windows; needs Administrator"; return "" }
        $volume = Get-CimInstance Win32_Volume -Filter "DriveLetter='$env:SystemDrive'"
        if (@(Get-CimInstance Win32_ShadowCopy | Where-Object { $_.VolumeName -eq $volume.DeviceID })) {
            $space = Get-CimInstance Win32_ShadowStorage | Where-Object { $_.Volume.DeviceID -eq $volume.DeviceID } | Select-Object -First 1
            if (-not $space -or ($space.MaxSpace - $space.UsedSpace) -lt 2GB) {
                $script:ShadowProblem = "locked by Windows; no shadow copy was made because it could push out an older one"
                return ""
            }
        }
        $made = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = "$env:SystemDrive\"; Context = "ClientAccessible" }
        $copy = if ($made -and $made.ReturnValue -eq 0) { Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $made.ShadowID } }
        if (-not $copy) { $script:ShadowProblem = "locked by Windows, and a shadow copy could not be made (code $($made.ReturnValue))"; return "" }
        $link = Join-Path $env:TEMP "$Name.shadow"
        & cmd.exe /c mklink /d "$link" "$($copy.DeviceObject)\" 2>&1 | Out-Null
        $script:Shadow = @{ copy = $copy; link = $link }
        $link
    }
    function Remove-Shadow {
        if (-not $script:Shadow) { return }
        if (Test-Path -LiteralPath $script:Shadow.link) { & cmd.exe /c rmdir "$($script:Shadow.link)" 2>&1 | Out-Null }     # the link, not what is behind it
        Remove-CimInstance -InputObject $script:Shadow.copy -ErrorAction SilentlyContinue
        if (Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $script:Shadow.copy.ID }) { Add-Missing "the temporary shadow copy $($script:Shadow.copy.ID) could not be deleted" }
        $script:Shadow = $null
    }

    Collect "copied_artifacts" {
        try {
            foreach ($h in "SYSTEM", "SOFTWARE") {
                $path = "$W\System32\config\$h"
                $answer = & reg.exe save "HKLM\$h" (Get-Target $path) /y 2>&1
                if ($LASTEXITCODE -eq 0) { @{ path = $path; how = "registry export" } } else { Add-Missing "$path could not be saved: $(@($answer)[0])" }
            }
            $list = New-Object System.Collections.ArrayList
            foreach ($u in $Users) {
                # The registry of someone who is logged in is locked, but Windows exports it.
                foreach ($h in @(@("$($u.sid)", "NTUSER.DAT"), @("$($u.sid)_Classes", "AppData\Local\Microsoft\Windows\UsrClass.dat"))) {
                    $path = Join-Path $u.home $h[1]
                    if (Test-Path "Registry::HKEY_USERS\$($h[0])") {
                        $answer = & reg.exe save "HKU\$($h[0])" (Get-Target $path) /y 2>&1
                        if ($LASTEXITCODE -eq 0) { @{ path = $path; how = "registry export" } } else { Add-Missing "$path could not be saved: $(@($answer)[0])" }
                    }
                    elseif (Test-Path -LiteralPath $path) { [void]$list.Add($path) }
                }
            }
            $patterns = $Wanted + @($Users | ForEach-Object { foreach ($f in $InProfile) { Join-Path $_.home $f } })
            foreach ($p in $patterns) { Get-ChildItem -Path $p -File -Force -ErrorAction SilentlyContinue | ForEach-Object { [void]$list.Add($_.FullName) } }
            foreach ($path in ($list | Select-Object -Unique)) {
                $f = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
                if (-not $f) { continue }
                if ($f.Extension -eq ".etl" -and $f.Length -gt 64MB) { Add-Missing "$path was not copied: over 64 MB"; continue }
                $target = Get-Target $path
                $how = "copy"
                try { Copy-Shared $path $target }
                catch {
                    $why = Get-FirstLine $_
                    $how = "shadow copy"
                    $link = Get-ShadowPath
                    try {
                        if (-not $link) { throw $script:ShadowProblem }
                        Copy-Shared (Join-Path $link $path.Substring(3)) $target
                    }
                    catch {
                        Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
                        Add-Missing "$path could not be copied: $(if ($link) { "$why / $(Get-FirstLine $_)" } else { $script:ShadowProblem })"
                        continue
                    }
                }
                @{ path = $path; size = $f.Length; modified = Get-Utc $f.LastWriteTime; created = Get-Utc $f.CreationTime; how = $how }
            }
        }
        finally { Remove-Shadow }
    }

    Collect "bam_dam" {
        foreach ($service in "bam", "dam") {
            Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\$service\State\UserSettings" -ErrorAction SilentlyContinue | ForEach-Object {
                $k = $_
                foreach ($n in $k.GetValueNames()) {
                    if ($n -match '\\') { @{ sid = $k.PSChildName; executable = $n; last_run = Get-FileTimeUtc ([byte[]]$k.GetValue($n)) 0 } }
                }
            }
        }
    }

    Collect "recycle_bin" {
        # The $I files hold the original name and the time of deletion.
        Get-PSDrive -PSProvider FileSystem | ForEach-Object {
            Get-ChildItem -LiteralPath (Join-Path $_.Root '$Recycle.Bin') -Recurse -Force -File -Filter '$I*' -ErrorAction SilentlyContinue
        } | ForEach-Object {
            $b = [IO.File]::ReadAllBytes($_.FullName)
            if ($b.Length -gt 28) {
                $start = if ([BitConverter]::ToInt64($b, 0) -eq 2) { 28 } else { 24 }
                @{
                    path = [Text.Encoding]::Unicode.GetString($b, $start, $b.Length - $start).Split([char]0)[0]
                    size = [BitConverter]::ToInt64($b, 8); deleted = Get-FileTimeUtc $b 16; stored_as = $_.FullName
                }
            }
        }
    }

    Collect "recently_modified_files" {
        $since = (Get-Date).AddDays(-14)
        $folders = @("$env:SystemRoot\Temp", "$env:SystemDrive\Users\Public", $env:ProgramData, "$env:SystemDrive\PerfLogs")
        $folders += $Users | ForEach-Object { foreach ($s in "AppData\Local\Temp", "AppData\Roaming", "Downloads", "Desktop") { Join-Path $_.home $s } }
        $found = @($folders | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object {
            Get-ChildItem -LiteralPath $_ -Recurse -Force -File -ErrorAction SilentlyContinue |
                Where-Object { ($_.LastWriteTime -gt $since -or $_.CreationTime -gt $since) -and -not $_.FullName.StartsWith($Out) }
        } | Sort-Object LastWriteTime -Descending)
        if ($found.Count -gt 20000) { Add-Missing "only the newest 20000 of $($found.Count) files" }
        $script:Recent = @($found | Select-Object -First 20000)
        foreach ($f in $script:Recent) {
            $program = $f.Extension -match '^\.(exe|dll|sys|scr|com|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|jar|msi|lnk)$'
            @{
                path = $f.FullName; size = $f.Length; modified = Get-Utc $f.LastWriteTime; created = Get-Utc $f.CreationTime
                sha256 = if ($program -and $f.Length -lt 100MB) { Get-Sha256 $f.FullName } else { "" }
            }
        }
    }

    # That they exist, and since when. Mail and private keys are not copied.
    Collect "personal_files" {
        foreach ($u in $Users) {
            $places = "Desktop", "Documents", "Downloads", ".ssh", "AppData\Local\Microsoft\Outlook", "AppData\Roaming\Thunderbird\Profiles" | ForEach-Object { Join-Path $u.home $_ }
            foreach ($d in $places) {
                Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $f = $_; $detail = ""
                    $kind = switch -Regex ($f.FullName) { '\.ics$' { "calendar"; break } '\.(pst|ost|eml|msg|mbox)$|\\(Inbox|Sent)$' { "mail"; break } '\\\.ssh\\' { "ssh file"; break } default { "" } }
                    if (-not $kind) { return }
                    if ($kind -eq "calendar" -and $f.Length -lt 5MB) {
                        $detail = @([regex]::Matches([IO.File]::ReadAllText($f.FullName), 'https?://[^\s"<>\\;]+') | ForEach-Object { $_.Value } | Select-Object -Unique -First 3) -join " "
                    }
                    if ($kind -eq "ssh file" -and $f.Length -lt 1MB) {
                        $text = [IO.File]::ReadAllText($f.FullName)
                        if ($text -match 'PRIVATE KEY') {
                            $kind = "ssh private key"
                            # "none" is the cipher name at the start of an OpenSSH key without a password.
                            $detail = if ($text -match 'ENCRYPTED') { "protected by a password" } elseif ($text -match 'OPENSSH' -and $text -notmatch 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmU') { "protected by a password" } else { "not protected by a password" }
                        }
                        elseif ($text -match '^(ssh-|ecdsa-)') { $kind = "ssh public key" }
                    }
                    @{ user = $u.name; path = $f.FullName; kind = $kind; size = $f.Length; modified = Get-Utc $f.LastWriteTime; created = Get-Utc $f.CreationTime; detail = $detail }
                }
            }
        }
    }

    # What is inside recent ZIP files, by name.
    Collect "archive_contents" {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archives = @($script:Recent | Where-Object { $_.Extension -match '^\.(zip|jar|war)$' })
        if ($archives.Count -gt 200) { Add-Missing "only the newest 200 of $($archives.Count) archives were opened" }
        foreach ($a in ($archives | Select-Object -First 200)) {
            try { $zip = [IO.Compression.ZipFile]::OpenRead($a.FullName) } catch { Add-Missing "$($a.FullName) could not be opened"; continue }
            try { $zip.Entries | Select-Object -First 1000 | ForEach-Object { @{ archive = $a.FullName; path = $_.FullName; size = $_.Length } } }
            finally { $zip.Dispose() }
        }
    }

    Collect "defender_mplogs" {
        $d = "$env:ProgramData\Microsoft\Windows Defender\Support"
        Get-ChildItem -LiteralPath $d -Filter "MPLog-*.log" -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 5 | ForEach-Object {
            $lines = Read-Lines $_.FullName 50000
            if ($lines.Count -eq 50000) { Add-Missing "only the newest 50000 lines of $($_.Name)" }
            @{ filename = $_.Name; modified = Get-Utc $_.LastWriteTime; size = $_.Length; lines = $lines }
        }
    }

    Collect "firewall_log" {
        $f = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
        if (Test-Path -LiteralPath $f) { (Read-Lines $f 50000) | Where-Object { $_ -and $_ -notmatch '^#' } | ForEach-Object { @{ raw = $_ } } }
        else { Add-Missing "logging is off in Windows Firewall" }
    }

    Collect "hotfixes" { Get-HotFix | ForEach-Object { @{ id = $_.HotFixID; description = $_.Description; installed = Get-Utc $_.InstalledOn; by = $_.InstalledBy } } }

    # Device installation log (USB history). The platform reads it as it is.
    Get-ChildItem "$env:SystemRoot\INF" -Filter "setupapi.dev*.log" -ErrorAction SilentlyContinue | Where-Object { -not $PrintConfig } | ForEach-Object {
        try { Copy-Item -LiteralPath $_.FullName -Destination $Out -ErrorAction Stop }
        catch { Add-Note $_.Name "error" "could not be copied: $($_.Exception.Message)" }
    }
}

Collect "installed_software" {
    $keys = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "Registry::HKEY_USERS\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*")
    Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
        @{ name = $_.DisplayName; version = "$($_.DisplayVersion)"; publisher = $_.Publisher; installed = "$($_.InstallDate)"; path = $_.InstallLocation }
    }
}

# ---- File content, for YARA --------------------------------------------------------------------

if ($CollectFiles) {
    Collect "collected_files_manifest" {
        # Not "uploads": that name means a Velociraptor collection.
        $dir = Join-Path $Out "files"
        New-Item -ItemType Directory -Path $dir | Out-Null
        # What runs or starts by itself, outside the folders of Windows...
        $wanted = @(Get-CimInstance Win32_Process | ForEach-Object { $_.ExecutablePath })
        $wanted += @(Get-CimInstance Win32_Service) + @(Get-CimInstance Win32_SystemDriver) | ForEach-Object { Get-Program $_.PathName }
        $wanted = @($wanted | Where-Object { $_ -and -not $_.StartsWith("$env:SystemRoot\System32\", "OrdinalIgnoreCase") -and
            -not $_.StartsWith("$env:SystemRoot\WinSxS\", "OrdinalIgnoreCase") })
        # ... and recent programs from folders anyone can write to. In step with
        # SCANNABLE_EXTENSIONS in backend/app/yara_scanner.py.
        if ($Quick) { Add-Missing "quick mode: recently changed files were not looked for" }
        $wanted += @($script:Recent | Where-Object { $_.Extension -match '^\.(exe|dll|sys|scr|com|pif|cpl|ocx|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|bat|cmd|hta|jar|msi|lnk|dat|bin|tmp|php|asp|aspx|jsp)$|^$' } |
            ForEach-Object { $_.FullName })
        $copied = 0
        foreach ($path in ($wanted | Select-Object -Unique)) {
            $f = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            if (-not $f -or $f.Length -eq 0 -or $f.Length -gt $MaxFileMB * 1MB) { continue }
            if ($copied -ge 3000) { Add-Missing "stopped after 3000 files"; break }
            $sha = Get-Sha256 $path
            if (-not $sha) { Add-Missing "$path could not be read"; continue }
            # Named after the hash: the same file once, and no name chosen by an attacker.
            $stored = $sha + $(if ($f.Extension) { $f.Extension.ToLower() } else { ".bin" })
            $target = Join-Path $dir $stored
            try { if (-not (Test-Path -LiteralPath $target)) { Copy-Item -LiteralPath $path -Destination $target -ErrorAction Stop; $copied++ } }
            catch { Add-Missing "$path could not be copied: $($_.Exception.Message)"; continue }
            @{ stored_as = $stored; original_path = $path; size = $f.Length; sha256 = $sha; modified = Get-Utc $f.LastWriteTime; created = Get-Utc $f.CreationTime }
        }
    }
}

# ---- Every file on the local disks ----------------------------------------------------------------

if ($AuditTrail) {
    if ($PrintConfig) { Write-Host "  audit_trail.csv: path, size, modified, created of every file on the local disks" }
    else {
        Write-Host ("  [*] {0,-26}" -f "audit_trail") -NoNewline
        $writer = New-Object IO.StreamWriter((Join-Path $Out "audit_trail.csv"), $false, $Utf8)
        $writer.WriteLine("path,size,modified,created")
        $count = 0; $denied = 0
        $todo = New-Object System.Collections.Generic.Stack[string]
        Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { $todo.Push("$($_.DeviceID)\") }
        while ($todo.Count) {
            $d = New-Object IO.DirectoryInfo($todo.Pop())
            try {
                foreach ($e in $d.EnumerateFileSystemInfos()) {
                    # Links lead to folders that are listed anyway, or in circles.
                    if ($e.Attributes -band [IO.FileAttributes]::Directory) {
                        if (-not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $e.FullName -ne $Out) { $todo.Push($e.FullName) }
                        continue
                    }
                    $writer.WriteLine(('"{0}",{1},{2},{3}' -f $e.FullName, $e.Length, (Get-Utc $e.LastWriteTime), (Get-Utc $e.CreationTime)))
                    $count++
                }
            }
            catch { $denied++ }
        }
        $writer.Dispose()
        if ($denied) { Add-Note "audit_trail" "partial" "$denied folders could not be opened" }
        Write-Host " $count" -ForegroundColor Green
    }
}

# ---- Loki-RS: YARA and known-bad lists over files and process memory ----------------------------------

if ($Loki -and $PrintConfig) { Write-Host "  loki.jsonl: findings of $Loki\loki.exe$(if ($Quick) { ' (process memory only)' })" }
elseif ($Loki) {
    Write-Host "  [*] Loki-RS scan. $(if ($Quick) { 'It takes 10 minutes at most.' } else { 'This can take an hour or more on a full disk.' })"
    # It reads signatures and exclusions from the folder it is started in.
    $run = Join-Path $env:TEMP "$Name.loki"
    New-Item -ItemType Directory -Path "$run\config" | Out-Null
    try {
        Copy-Item -LiteralPath "$Loki\signatures" -Destination $run -Recurse
        [IO.File]::WriteAllLines("$run\config\excludes.cfg", [string[]]@([regex]::Escape($Out), [regex]::Escape($run)), $Utf8)
        $result = Join-Path $Out "loki.jsonl"
        $arguments = @("--no-tui", "--no-log", "--no-html", "--jsonl", "`"$result`"", "--folder", "$env:SystemDrive\")
        if ($Quick) { $arguments += "--no-fs" }
        $scan = Start-Process -FilePath "$Loki\loki.exe" -ArgumentList $arguments -WorkingDirectory $run -NoNewWindow -PassThru `
            -RedirectStandardOutput "$run\out.txt" -RedirectStandardError "$run\err.txt" -ErrorAction Stop
        $null = $scan.Handle      # without this there is no exit code later
        $limit = if ($Quick) { 600000 } else { -1 }
        if (-not $scan.WaitForExit($limit)) {
            $scan.Kill(); $scan.WaitForExit()
            Add-Note "loki" "partial" "stopped at the time limit of the quick mode: not every process was scanned"
        }
        # 2 means that something was found.
        elseif ($scan.ExitCode -notin 0, 2) {
            $answer = @(Get-Content -LiteralPath "$run\out.txt", "$run\err.txt" | Where-Object { $_.Trim() })
            Add-Note "loki" "error" "Loki-RS stopped with code $($scan.ExitCode): $(if ($answer) { $answer[-1] })"
        }
        $found = if (Test-Path -LiteralPath $result) { @(Select-String -LiteralPath $result -Pattern '_match"' -SimpleMatch).Count } else { 0 }
        Write-Host "      $found match(es)"
    }
    catch { Add-Note "loki" "error" "Loki-RS could not be run: $(Get-FirstLine $_)" }
    finally { Remove-Item -LiteralPath $run -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($PrintConfig) {
    if ($CollectFiles) { Write-Host "  files\ copies of programs that run from outside the Windows folders and of recent programs and scripts, up to $MaxFileMB MB" }
    exit 0
}

# ---- Archive --------------------------------------------------------------------------------------

Save-Json "collection_log.json" $Log
Write-Host ""
$failed = @($Log | Where-Object { $_.status -eq "error" }).Count
if ($failed) { Write-Host "  [!] $failed artifact(s) could not be collected; the reasons are in collection_log.json" -ForegroundColor Yellow }

if ($NoZip) {
    Write-Host "  Finished: $Out" -ForegroundColor Green
    exit 0
}
$Zip = "$Out.zip"
try {
    # Not Compress-Archive: in 5.1 it fails on files over 2 GB.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($Out, $Zip)
    $check = [IO.Compression.ZipFile]::OpenRead($Zip)
    $entries = $check.Entries.Count
    $check.Dispose()
    if ($entries -lt @(Get-ChildItem -LiteralPath $Out -Recurse -File -Force).Count) { throw "the ZIP is not complete" }
}
catch {
    Remove-Item -LiteralPath $Zip -Force -ErrorAction SilentlyContinue
    Write-Host "  [!] The ZIP could not be written: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "      The results are in $Out"
    exit 1
}
Remove-Item -LiteralPath $Out -Recurse -Force
Write-Host "  Finished: $Zip" -ForegroundColor Green
Write-Host "  SHA-256:  $((Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLower())"
Write-Host ""
Write-Host "  Upload it in the IR Platform: Collector > Analyze Collection"
