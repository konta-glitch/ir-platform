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
$Name = "IR_{0}_{1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
# Always a new folder of our own: only this one is deleted at the end.
$Out = Join-Path $OutputDir $Name
try { New-Item -ItemType Directory -Path $Out -ErrorAction Stop | Out-Null }
catch { Write-Host "Cannot write to ${OutputDir}: $($_.Exception.Message)" -ForegroundColor Red; exit 2 }

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$Log = New-Object System.Collections.ArrayList
$Utf8 = New-Object System.Text.UTF8Encoding($false)

Write-Host ""
Write-Host "  IR Collector - $env:COMPUTERNAME"
Write-Host "  Mode: $(if ($Quick) { 'quick' } else { 'full' })$(if ($CollectFiles) { ', with file content' })"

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

# ---- Slower parts -------------------------------------------------------------------------

if (-not $Quick) {
    Write-Host ("  [*] {0,-26}" -f "registry hives") -NoNewline
    # Not SAM and SECURITY: they hold password hashes and the platform does not need them.
    $hives = Join-Path $Out "registry"
    New-Item -ItemType Directory -Path $hives | Out-Null
    $done = @()
    foreach ($h in "SYSTEM", "SOFTWARE") {
        $answer = & reg.exe save "HKLM\$h" (Join-Path $hives $h) /y 2>&1
        if ($LASTEXITCODE -eq 0) { $done += $h } else { Add-Note "registry_$h" "error" "could not be saved: $(@($answer)[0])" }
    }
    Write-Host " $(if ($done) { $done -join ', ' } else { 'not collected' })" -ForegroundColor $(if ($done) { "Green" } else { "Yellow" })

    Collect "prefetch" {
        Get-ChildItem "$env:SystemRoot\Prefetch" -Filter "*.pf" -ErrorAction Stop | ForEach-Object {
            @{ name = $_.Name; size = $_.Length; created = Get-Utc $_.CreationTime; last_run = Get-Utc $_.LastWriteTime }
        }
    }

    Collect "userassist" {
        Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object {
            $sid = $_.PSChildName
            Get-ChildItem "Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist" | ForEach-Object {
                $k = Get-Item -LiteralPath "$($_.PSPath)\Count"
                foreach ($n in $k.GetValueNames()) {
                    $plain = -join ($n.ToCharArray() | ForEach-Object {
                        $c = [int]$_
                        if (($c -ge 65 -and $c -le 77) -or ($c -ge 97 -and $c -le 109)) { [char]($c + 13) }
                        elseif (($c -ge 78 -and $c -le 90) -or ($c -ge 110 -and $c -le 122)) { [char]($c - 13) }
                        else { $_ }
                    })
                    $b = [byte[]]$k.GetValue($n)
                    if ($plain -like "UEME_*") { continue }
                    @{ sid = $sid; path = $plain; run_count = if ($b.Length -ge 8) { [BitConverter]::ToInt32($b, 4) } else { 0 }; last_executed = Get-FileTimeUtc $b 60 }
                }
            }
        }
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
    Get-ChildItem "$env:SystemRoot\INF" -Filter "setupapi.dev*.log" -ErrorAction SilentlyContinue | ForEach-Object {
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
