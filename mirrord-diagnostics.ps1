<#
.SYNOPSIS
    mirrord diagnostics collector - gathers a full Windows machine report into a single,
    self-contained HTML file you can send to MetalBear support.

.DESCRIPTION
    Collects a broad snapshot of the machine (operating system, hardware, running processes,
    installed software, drivers, services, security software, network, recent error events) plus
    any mirrord layer logs / crash artifacts present, and writes a styled, self-contained HTML
    report. A "Summary & findings" section at the top highlights conditions that commonly explain
    why the mirrord layer fails to load or initialize on a client machine (most often endpoint
    security software that blocks DLL injection or API hooking).

    Nothing is uploaded or sent anywhere - the script only reads local state and writes one HTML
    file. Review it before sharing.

.PARAMETER OutputPath
    Folder (or full .html path) for the report. Defaults to the current directory.

.PARAMETER TargetProcess
    Optional. Name (e.g. "node") or PID of the program you run under mirrord. When given, the
    report checks whether the mirrord layer DLL is actually loaded into that process.

.PARAMETER NoOpen
    Do not open the report in the default browser when finished.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\mirrord-diagnostics.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\mirrord-diagnostics.ps1 -TargetProcess node
#>

[CmdletBinding()]
param(
    [string]$OutputPath = (Get-Location).Path,
    [string]$TargetProcess,
    [switch]$NoOpen
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ScriptVersion = '1.0.2'
$LayerDllName = 'mirrord_layer_win.dll'

# ---------------------------------------------------------------------------------------------------
# Helpers (no scriptblocks passed across scopes - everything below runs in the caller's scope so the
# script behaves identically whether run as a file, via `irm | iex`, or via [scriptblock]::Create)
# ---------------------------------------------------------------------------------------------------

function Enc([string]$s) {
    if ($null -eq $s) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($s)
}

$Sections = New-Object System.Collections.ArrayList
$Findings = New-Object System.Collections.ArrayList

function Add-Section {
    param([string]$Title, [string]$Desc, [string]$Html, [switch]$Open)
    [void]$Sections.Add([pscustomobject]@{ Title = $Title; Desc = $Desc; Html = $Html; Open = [bool]$Open })
}

function Add-Finding {
    # Severity: critical | warning | info | ok
    param([string]$Severity, [string]$Title, [string]$Detail)
    [void]$Findings.Add([pscustomobject]@{ Severity = $Severity; Title = $Title; Detail = $Detail })
}

function To-Table {
    param($Data)
    if ($null -eq $Data -or @($Data).Count -eq 0) {
        return '<p class="empty">No data, or not available in this context.</p>'
    }
    $frag = $Data | ConvertTo-Html -Fragment
    return (($frag -join "`n") -replace '<table>', '<table class="data">')
}

function Count-Of { param($Data) if ($null -eq $Data) { 0 } else { @($Data).Count } }

# Known endpoint-security products, keyed to substrings that appear in process / service / driver
# names. Matching is case-insensitive and substring-based against the collected process, service,
# and kernel-driver names + their image paths. Curated, not exhaustive; presence is informational.
$SecuritySignatures = [ordered]@{
    'Microsoft Defender / Defender for Endpoint' = @('msmpeng', 'mssense', 'sensecnc', 'wdfilter', 'wdboot', 'wdnisdrv', 'windefend', 'sense')
    'CrowdStrike Falcon'                          = @('csfalcon', 'csagent', 'crowdstrike')
    'SentinelOne'                                 = @('sentinelagent', 'sentinelservice', 'sentinelstatic', 'sentinelctl', 'sentinelmonitor', 'sentinelone')
    'VMware Carbon Black'                         = @('carbonblack', 'cbdefense', 'repmgr', 'repwsc', 'cbk7', 'paritydriver', 'cb.exe')
    'Palo Alto Cortex XDR / Traps'                = @('cyserver', 'cytool', 'traps', 'cyverak', 'cyvrmtgn', 'cyvrlpc', 'cyvrfsfd', 'cortex')
    'Sophos'                                      = @('sophos', 'savservice', 'hmpalert')
    'Trend Micro'                                 = @('tmlisten', 'ntrtscan', 'pccntmon', 'tmccsf', 'tmcomm', 'tmactmon', 'tmevtmgr', 'tmumh', 'amsp')
    'McAfee / Trellix'                            = @('mcshield', 'mfemms', 'mfevtps', 'mfetp', 'mfeesp', 'mfewfpk', 'mfeavfk', 'mfehidk', 'masvc', 'trellix')
    'Symantec / Broadcom Endpoint'                = @('ccsvchst', 'sepmaster', 'srtsp', 'symefa', 'symevent', 'ccsetmgr', 'smc.exe')
    'ESET'                                        = @('ekrn', 'egui', 'ehdrv', 'eamonm', 'edevmon')
    'Kaspersky'                                   = @('avp.exe', 'kavfs', 'klif', 'klhk', 'klflt', 'klbackupflt', 'kaspersky')
    'Bitdefender'                                 = @('bdservicehost', 'vsserv', 'bdagent', 'trufos', 'gzflt', 'bdsandbox', 'epsecurity', 'epprotectedservice')
    'BlackBerry / Cylance'                        = @('cylancesvc', 'cylanceui', 'cyprotectdrv', 'cyoptics', 'cydevflt')
    'Cisco Secure Endpoint (AMP)'                 = @('ciscoamp', 'immunetprotect', 'csc3', 'ciscosam', 'sfc.exe')
    'Trellix / FireEye HX'                        = @('xagt', 'fireeye', 'eclipsert')
    'Elastic Defend / Endgame'                    = @('elastic-endpoint', 'esensor', 'endgame')
    'Tanium'                                      = @('taniumclient', 'taniumdetect')
    'Cybereason'                                  = @('cybereason', 'minionhost', 'cramtray', 'esdoctor')
    'Webroot'                                     = @('wrsa', 'wrcore', 'wrkrn')
    'Malwarebytes'                                = @('mbamservice', 'mbae', 'mbamswissarmy', 'farflt', 'mwac')
    'Avast / AVG / Norton'                        = @('avastsvc', 'aswsp', 'aswsnx', 'avgsvc', 'norton', 'nortonsecurity')
    'Deep Instinct'                               = @('deepinstinct', 'deepui')
    'Check Point Harmony'                         = @('tracsrvwrapper', 'cpda', 'checkpoint')
    'Fortinet FortiClient'                        = @('forticlient', 'fortitray', 'fortishield', 'fortimon', 'fcappdb')
    'WatchGuard'                                  = @('watchguard', 'wgcsc')
    'Avecto / BeyondTrust Privilege Management'   = @('avecto', 'beyondtrust', 'defendpoint', 'pghook', 'pgdriver', 'pgservice', 'pgsystemtray', 'privilegeguard')
    'Cisco / Duo / Umbrella'                      = @('csc_ui', 'acumbrellaagent', 'swgagent', 'duo')
    'Zscaler'                                     = @('zscaler', 'zsatray', 'zsaservice')
    'Ivanti / AppSense'                           = @('ivanti', 'appsense', 'emcoreservice', 'emsystem')
}

# ---------------------------------------------------------------------------------------------------
# Collection - inline try/catch per category, all assigning into this (the body) scope.
# ---------------------------------------------------------------------------------------------------

Write-Host ""
Write-Host "mirrord diagnostics collector v$ScriptVersion" -ForegroundColor Cyan
Write-Host "Collecting machine report (this can take a minute)..." -ForegroundColor Cyan
Write-Host ""

$now = Get-Date
$hostName = $env:COMPUTERNAME

# --- Identity / privilege ---
Write-Host "  [*] Identity & privileges"
$isAdmin = $false
$currentUser = "$env:USERDOMAIN\$env:USERNAME"
try {
    $wid = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object System.Security.Principal.WindowsPrincipal($wid)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    $currentUser = $wid.Name
} catch {}

# --- Operating system & hardware ---
Write-Host "  [*] Operating system & hardware"
$os = $null; $cs = $null; $bios = $null; $cpu = $null
try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { Write-Host "      ! $($_.Exception.Message)" -ForegroundColor Yellow }
try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch {}
try { $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop } catch {}
try { $cpu = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1 } catch {}

$ubr = $null
try { $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).UBR } catch {}

$vmHint = ''
if ($cs) {
    $mm = "$($cs.Manufacturer) $($cs.Model)"
    foreach ($v in 'VMware', 'VirtualBox', 'Hyper-V', 'Virtual Machine', 'KVM', 'QEMU', 'Xen', 'Parallels', 'Google Compute', 'Amazon EC2') {
        if ($mm -match [regex]::Escape($v)) { $vmHint = $v; break }
    }
}

$sysInfo = [pscustomobject]@{
    Hostname                 = $hostName
    'OS'                     = if ($os) { $os.Caption } else { '' }
    'OS version'             = if ($os) { "$($os.Version)$(if ($ubr) { ".$ubr" })" } else { '' }
    'OS build'               = if ($os) { $os.BuildNumber } else { '' }
    'OS architecture'        = if ($os) { $os.OSArchitecture } else { '' }
    'Install date'           = if ($os) { $os.InstallDate } else { '' }
    'Last boot'              = if ($os) { $os.LastBootUpTime } else { '' }
    'Locale / TZ'            = "$((Get-Culture).Name) / $([System.TimeZoneInfo]::Local.Id)"
    'Domain'                 = if ($cs) { $cs.Domain } else { '' }
    'Manufacturer / model'   = if ($cs) { "$($cs.Manufacturer) / $($cs.Model)" } else { '' }
    'Virtualization'         = if ($vmHint) { "Likely virtual ($vmHint)" } else { 'Physical / undetected' }
    'CPU'                    = if ($cpu) { $cpu.Name } else { '' }
    'CPU cores / threads'    = if ($cpu) { "$($cpu.NumberOfCores) / $($cpu.NumberOfLogicalProcessors)" } else { '' }
    'Physical memory (GB)'   = if ($cs) { [math]::Round($cs.TotalPhysicalMemory / 1GB, 1) } else { '' }
    'BIOS'                   = if ($bios) { "$($bios.Manufacturer) $($bios.SMBIOSBIOSVersion)" } else { '' }
    'OS 64-bit'              = [Environment]::Is64BitOperatingSystem
    'PowerShell host 64-bit' = [Environment]::Is64BitProcess
    'PowerShell version'     = $PSVersionTable.PSVersion.ToString()
}

# --- .NET runtimes ---
Write-Host "  [*] .NET runtimes"
$dotnet = New-Object System.Collections.ArrayList
try {
    $cmd = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($cmd) {
        (& $cmd.Source --list-runtimes) 2>$null | ForEach-Object {
            if ($_ -match '^(\S+)\s+(\S+)') { [void]$dotnet.Add([pscustomobject]@{ Runtime = $Matches[1]; Version = $Matches[2] }) }
        }
    }
} catch {}
try {
    $ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop
    if ($ndp.Release) { [void]$dotnet.Add([pscustomobject]@{ Runtime = '.NET Framework (v4)'; Version = "$($ndp.Version) (release $($ndp.Release))" }) }
} catch {}

# --- Processes ---
Write-Host "  [*] Running processes"
$procs = $null
try {
    $procs = Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            PID         = $_.ProcessId
            PPID        = $_.ParentProcessId
            Name        = $_.Name
            Session     = $_.SessionId
            Started     = $_.CreationDate
            Path        = $_.ExecutablePath
            CommandLine = $_.CommandLine
        }
    } | Sort-Object Name, PID
} catch { Write-Host "      ! $($_.Exception.Message)" -ForegroundColor Yellow }

# --- Installed software (registry, not Win32_Product) ---
Write-Host "  [*] Installed software"
$software = $null
try {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $software = Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object @{N = 'Name'; E = { $_.DisplayName } },
                      @{N = 'Version'; E = { $_.DisplayVersion } },
                      @{N = 'Publisher'; E = { $_.Publisher } },
                      @{N = 'Installed'; E = { $_.InstallDate } } |
        Sort-Object Name -Unique
} catch { Write-Host "      ! $($_.Exception.Message)" -ForegroundColor Yellow }

# --- Kernel drivers ---
Write-Host "  [*] Kernel drivers"
$sysDrivers = $null
try {
    $sysDrivers = Get-CimInstance Win32_SystemDriver -ErrorAction Stop |
        Select-Object Name, DisplayName, State, StartMode, @{N = 'Path'; E = { $_.PathName } } |
        Sort-Object Name
} catch { Write-Host "      ! $($_.Exception.Message)" -ForegroundColor Yellow }

# --- Signed PnP drivers ---
Write-Host "  [*] Signed PnP drivers"
$pnpDrivers = $null
try {
    $pnpDrivers = Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop |
        Where-Object { $_.DeviceName } |
        Select-Object DeviceName, Manufacturer, DriverVersion, @{N = 'DriverDate'; E = { $_.DriverDate } }, Signer, InfName |
        Sort-Object DeviceName -Unique
} catch { Write-Host "      ! $($_.Exception.Message)" -ForegroundColor Yellow }

# --- Minifilter drivers (fltmc) - strong EDR signal ---
Write-Host "  [*] Minifilter drivers (fltmc)"
$fltmc = $null
try {
    $fltmc = (& cmd /c 'fltmc filters' 2>&1 | Out-String).Trim()
    if (-not $fltmc -or $fltmc -match 'denied|privilege') {
        $fltmc = "(fltmc requires elevation; re-run as Administrator to capture minifilter drivers)`n$fltmc"
    }
} catch { $fltmc = "(fltmc unavailable: $($_.Exception.Message))" }

# --- Services ---
Write-Host "  [*] Services"
$services = $null
try {
    $services = Get-CimInstance Win32_Service -ErrorAction Stop |
        Select-Object Name, DisplayName, State, StartMode, @{N = 'Account'; E = { $_.StartName } }, @{N = 'Path'; E = { $_.PathName } } |
        Sort-Object Name
} catch { Write-Host "      ! $($_.Exception.Message)" -ForegroundColor Yellow }

# --- Security software ---
Write-Host "  [*] Security software (AV / EDR)"
$avProducts = $null; $defenderStatus = $null
try {
    $avProducts = Get-CimInstance -Namespace 'root\SecurityCenter2' -Class AntivirusProduct -ErrorAction Stop |
        ForEach-Object {
            $hex = ('{0:X6}' -f [int]$_.productState)
            $rt = $hex.Substring(2, 2); $sig = $hex.Substring(4, 2)
            [pscustomobject]@{
                Product       = $_.displayName
                'Realtime'    = if ($rt -in '10', '11') { 'Enabled' } else { 'Disabled / Snoozed' }
                'Definitions' = if ($sig -eq '00') { 'Up to date' } else { 'Out of date' }
                Path          = $_.pathToSignedProductExe
            }
        }
} catch {}
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $defenderStatus = [pscustomobject]@{
        'Antivirus enabled'    = $mp.AntivirusEnabled
        'Real-time protection' = $mp.RealTimeProtectionEnabled
        'Behavior monitor'     = $mp.BehaviorMonitorEnabled
        'Tamper protection'    = $mp.IsTamperProtected
        'Antimalware service'  = $mp.AMRunningMode
        'Engine version'       = $mp.AMEngineVersion
        'Signature version'    = $mp.AntivirusSignatureVersion
    }
} catch {}

$detectedSecurity = New-Object System.Collections.ArrayList
try {
    $hay = New-Object System.Collections.Generic.List[string]
    foreach ($p in $procs) { if ($p.Name) { $hay.Add($p.Name.ToLower()) }; if ($p.Path) { $hay.Add($p.Path.ToLower()) } }
    foreach ($s in $services) { if ($s.Name) { $hay.Add($s.Name.ToLower()) }; if ($s.Path) { $hay.Add($s.Path.ToLower()) } }
    foreach ($d in $sysDrivers) { if ($d.Name) { $hay.Add($d.Name.ToLower()) }; if ($d.Path) { $hay.Add($d.Path.ToLower()) } }
    foreach ($product in $SecuritySignatures.Keys) {
        $hits = New-Object System.Collections.Generic.List[string]
        foreach ($sig in $SecuritySignatures[$product]) {
            foreach ($h in $hay) { if ($h.Contains($sig)) { if (-not $hits.Contains($sig)) { $hits.Add($sig) }; break } }
        }
        if ($hits.Count -gt 0) { [void]$detectedSecurity.Add([pscustomobject]@{ Product = $product; 'Matched on' = ($hits -join ', ') }) }
    }
} catch {}

# --- Network ---
Write-Host "  [*] Network configuration"
$network = $null
try {
    $network = Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction Stop |
        Where-Object { $_.IPEnabled } |
        Select-Object Description,
                      @{N = 'IP'; E = { ($_.IPAddress -join ', ') } },
                      @{N = 'Gateway'; E = { ($_.DefaultIPGateway -join ', ') } },
                      @{N = 'DNS'; E = { ($_.DNSServerSearchOrder -join ', ') } },
                      @{N = 'DHCP'; E = { $_.DHCPEnabled } }
} catch {}

# --- mirrord environment ---
Write-Host "  [*] mirrord environment variables"
$mirrordEnv = New-Object System.Collections.ArrayList
foreach ($scope in 'Process', 'User', 'Machine') {
    try {
        $vars = [Environment]::GetEnvironmentVariables($scope)
        foreach ($k in $vars.Keys) {
            if ($k -like 'MIRRORD*') { [void]$mirrordEnv.Add([pscustomobject]@{ Scope = $scope; Name = $k; Value = $vars[$k] }) }
        }
    } catch {}
}

# --- mirrord version ---
Write-Host "  [*] mirrord version"
$mirrordVersion = '(mirrord.exe not found on PATH)'
try {
    $cmd = Get-Command mirrord -ErrorAction SilentlyContinue
    if ($cmd) { $mirrordVersion = "$($cmd.Source)`n$((& $cmd.Source --version 2>&1 | Out-String).Trim())" }
} catch {}

# --- mirrord logs & crash artifacts ---
Write-Host "  [*] mirrord logs & crash artifacts"
$artifacts = $null; $latestReport = $null
try {
    $dirs = New-Object System.Collections.Generic.List[string]
    foreach ($d in $env:MIRRORD_LAYER_LOG_PATH, "$env:TEMP\mirrord", "$env:TMP\mirrord", "$env:LOCALAPPDATA\Temp\mirrord", 'C:\Windows\Temp\mirrord') {
        if ($d -and (Test-Path $d) -and -not $dirs.Contains($d)) { $dirs.Add($d) }
    }
    $found = New-Object System.Collections.ArrayList
    foreach ($d in $dirs) {
        Get-ChildItem -Path $d -Filter 'mirrord*' -File -ErrorAction SilentlyContinue | ForEach-Object {
            [void]$found.Add([pscustomobject]@{ Folder = $d; Name = $_.Name; 'KB' = [math]::Round($_.Length / 1KB, 1); Modified = $_.LastWriteTime })
        }
    }
    $artifacts = $found | Sort-Object Modified -Descending
    $report = $found | Where-Object { $_.Name -like '*.report.txt' } | Sort-Object Modified -Descending | Select-Object -First 1
    if ($report) { $latestReport = Get-Content -Path (Join-Path $report.Folder $report.Name) -Raw -ErrorAction SilentlyContinue }
} catch {}

# --- Layer loaded in target? ---
$layerCheck = $null; $layerLoaded = $null
if ($TargetProcess) {
    Write-Host "  [*] Layer DLL in target process '$TargetProcess'"
    try {
        if ($TargetProcess -match '^\d+$') { $targets = @(Get-Process -Id ([int]$TargetProcess) -ErrorAction SilentlyContinue) }
        else { $targets = @(Get-Process -Name ($TargetProcess -replace '\.exe$', '') -ErrorAction SilentlyContinue) }

        $rows = New-Object System.Collections.ArrayList
        $any = $false
        foreach ($t in $targets) {
            $loaded = $false; $note = ''
            try {
                $mods = $t.Modules | Where-Object { $_.ModuleName -like '*mirrord*' -or $_.FileName -like "*$LayerDllName" }
                $loaded = [bool]$mods
                if ($mods) { $note = ($mods.FileName -join '; ') }
            } catch { $note = "modules not readable ($($_.Exception.Message))" }
            if ($loaded) { $any = $true }
            [void]$rows.Add([pscustomobject]@{ PID = $t.Id; Process = $t.ProcessName; 'Layer loaded' = if ($loaded) { 'YES' } else { 'NO' }; Detail = $note })
        }
        if (-not $targets) { [void]$rows.Add([pscustomobject]@{ PID = ''; Process = $TargetProcess; 'Layer loaded' = 'process not running'; Detail = '' }) }
        $layerCheck = $rows
        if ($targets) { $layerLoaded = $any }
    } catch { Write-Host "      ! $($_.Exception.Message)" -ForegroundColor Yellow }
}

# --- Recent error events ---
Write-Host "  [*] Recent error events (last 7 days)"
$appEvents = $null; $sysEvents = $null
$since = (Get-Date).AddDays(-7)
$msgSel = @{N = 'Message'; E = { (($_.Message -split "`r?`n") | Select-Object -First 1) } }
try { $appEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 1, 2; StartTime = $since } -MaxEvents 150 -ErrorAction Stop | Select-Object TimeCreated, Id, ProviderName, $msgSel } catch {}
try { $sysEvents = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = $since } -MaxEvents 150 -ErrorAction Stop | Select-Object TimeCreated, Id, ProviderName, $msgSel } catch {}

# ---------------------------------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------------------------------

Write-Host "  [*] Analysis"

if ((Count-Of $detectedSecurity) -gt 0) {
    $names = ($detectedSecurity.Product -join '; ')
    Add-Finding 'warning' 'Endpoint security software detected' (
        "Detected: $names. Endpoint protection (EDR/AV) installs kernel minifilters and process/thread " +
        "creation callbacks. These are the most common reason DLL injection or API hooking is blocked, " +
        "delayed, or silently torn down - which can stop the mirrord layer from loading or finishing " +
        "initialization. If mirrord fails to start, an allow-list / exclusion for the mirrord executable " +
        "and its layer DLL in this product is the first thing to try.")
}

if ($TargetProcess -and $null -ne $layerLoaded) {
    if ($layerLoaded) {
        Add-Finding 'ok' "mirrord layer is loaded in '$TargetProcess'" "The layer DLL ($LayerDllName) is present in the target process modules, so injection itself succeeded."
    } else {
        Add-Finding 'critical' "mirrord layer NOT loaded in '$TargetProcess'" (
            "The layer DLL ($LayerDllName) was not found in the target process modules. The layer either " +
            "never injected (most likely blocked by endpoint security - see above) or was unloaded before " +
            "it could initialize. This matches the 'process runs without mirrord' / silent-failure symptom.")
    }
}

if ((Count-Of $artifacts) -gt 0) {
    $crashCount = (Count-Of ($artifacts | Where-Object { $_.Name -like '*crash*' }))
    if ($crashCount -gt 0) {
        Add-Finding 'warning' "mirrord crash/diagnostic artifacts present ($crashCount)" "The machine has mirrord crash artifacts. The most recent report.txt is embedded below; attach the matching .zip when sending this report."
    } else {
        Add-Finding 'info' 'mirrord layer logs present' 'Layer log files were found and are listed below.'
    }
} else {
    Add-Finding 'info' 'No mirrord artifacts found' 'No mirrord layer logs or crash artifacts were found in the usual locations. If mirrord was run with a custom MIRRORD_LAYER_LOG_PATH, re-run this script in that environment.'
}

if (-not $isAdmin) {
    Add-Finding 'info' 'Report collected without elevation' 'Some data (minifilter drivers, process details for other sessions) is limited. For the most complete report, re-run this script in an elevated PowerShell ("Run as administrator").'
}

if ($defenderStatus -and $defenderStatus.'Tamper protection' -eq $true) {
    Add-Finding 'info' 'Microsoft Defender Tamper Protection is ON' 'Tamper Protection prevents programmatic changes to Defender. Exclusions must be added via the Security app or management policy, not the command line.'
}

if ((Count-Of $Findings) -eq 0) {
    Add-Finding 'ok' 'No blocking conditions detected' 'No obvious cause for a mirrord layer failure was found in the collected data.'
}

# ---------------------------------------------------------------------------------------------------
# Build report sections
# ---------------------------------------------------------------------------------------------------

$sysInfoHtml = (($sysInfo | ConvertTo-Html -Fragment -As List) -join "`n") -replace '<table>', '<table class="data kv">'
Add-Section 'System & hardware' 'Operating system, build, hardware, and virtualization.' $sysInfoHtml -Open

if ((Count-Of $detectedSecurity) -gt 0) {
    Add-Section 'Security software detected (curated match)' 'AV/EDR products inferred from running processes, services, and kernel drivers.' (To-Table $detectedSecurity) -Open
}
if ($avProducts) { Add-Section 'Registered antivirus (Security Center)' 'Products registered with Windows Security Center.' (To-Table $avProducts) }
if ($defenderStatus) { Add-Section 'Microsoft Defender status' 'Live Defender configuration (when Defender is the active AV).' ((($defenderStatus | ConvertTo-Html -Fragment -As List) -join "`n") -replace '<table>', '<table class="data kv">') }

Add-Section 'Running processes' "All processes running at report time ($(Count-Of $procs))." (To-Table $procs)
Add-Section 'Installed software' "Programs from the registry uninstall keys ($(Count-Of $software))." (To-Table $software)
Add-Section 'Kernel drivers' "Kernel-mode drivers / services ($(Count-Of $sysDrivers)) - relevant to injection blocking." (To-Table $sysDrivers)
Add-Section 'Minifilter drivers (fltmc)' 'File-system minifilters; security products register here.' ("<pre>$(Enc $fltmc)</pre>")
Add-Section 'Signed PnP drivers' "Plug-and-play signed drivers ($(Count-Of $pnpDrivers))." (To-Table $pnpDrivers)
Add-Section 'Services' "All Windows services ($(Count-Of $services))." (To-Table $services)
Add-Section '.NET runtimes' 'Installed .NET runtimes and .NET Framework.' (To-Table $dotnet)
Add-Section 'Network configuration' 'IP-enabled network adapters.' (To-Table $network)

$mirrordHtml = "<p><strong>mirrord:</strong></p><pre>$(Enc $mirrordVersion)</pre>"
$mirrordHtml += '<p><strong>mirrord environment variables:</strong></p>' + (To-Table $mirrordEnv)
if ($layerCheck) { $mirrordHtml += "<p><strong>Layer DLL in target '$(Enc $TargetProcess)':</strong></p>" + (To-Table $layerCheck) }
$mirrordHtml += '<p><strong>Layer logs &amp; crash artifacts:</strong></p>' + (To-Table $artifacts)
if ($latestReport) { $mirrordHtml += '<p><strong>Most recent crash report:</strong></p><pre>' + (Enc $latestReport) + '</pre>' }
Add-Section 'mirrord context' 'mirrord version, environment, layer-load check, and any logs / crash artifacts on this machine.' $mirrordHtml -Open

Add-Section 'Recent Application errors' "Application log, errors/critical, last 7 days ($(Count-Of $appEvents))." (To-Table $appEvents)
Add-Section 'Recent System errors' "System log, errors/critical, last 7 days ($(Count-Of $sysEvents))." (To-Table $sysEvents)

# ---------------------------------------------------------------------------------------------------
# Render HTML
# ---------------------------------------------------------------------------------------------------

$css = @'
:root { --bg:#0f1117; --card:#171a23; --line:#262b38; --fg:#e6e8ee; --muted:#9aa3b2; --accent:#7c5cff; --crit:#ff5c6c; --warn:#ffb454; --ok:#4ec98e; --info:#5ca8ff; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.55 "Segoe UI",system-ui,sans-serif; }
header { background:linear-gradient(135deg,#1b1340,#0f1117); border-bottom:3px solid var(--accent); padding:26px 32px; }
header h1 { margin:0; font-size:22px; letter-spacing:.3px; }
header .sub { color:var(--muted); margin-top:6px; font-size:13px; }
main { padding:24px 32px 64px; max-width:1500px; }
h2 { font-size:15px; margin:0; }
.summary { display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:12px; margin:18px 0 30px; }
.finding { background:var(--card); border:1px solid var(--line); border-left:4px solid var(--info); border-radius:8px; padding:14px 16px; }
.finding.critical { border-left-color:var(--crit); }
.finding.warning { border-left-color:var(--warn); }
.finding.ok { border-left-color:var(--ok); }
.finding.info { border-left-color:var(--info); }
.finding .tag { font-size:11px; text-transform:uppercase; letter-spacing:.6px; font-weight:700; }
.finding.critical .tag { color:var(--crit); }
.finding.warning .tag { color:var(--warn); }
.finding.ok .tag { color:var(--ok); }
.finding.info .tag { color:var(--info); }
.finding h3 { margin:4px 0 6px; font-size:14px; }
.finding p { margin:0; color:var(--muted); font-size:13px; }
details { background:var(--card); border:1px solid var(--line); border-radius:8px; margin:10px 0; overflow:hidden; }
summary { cursor:pointer; padding:13px 16px; font-weight:600; list-style:none; display:flex; justify-content:space-between; align-items:center; }
summary::-webkit-details-marker { display:none; }
summary::after { content:"+"; color:var(--muted); font-size:18px; }
details[open] summary::after { content:"\2212"; }
summary:hover { background:#1d212c; }
.sdesc { color:var(--muted); font-size:12px; padding:0 16px 10px; margin-top:-4px; }
.body { padding:0 16px 16px; overflow:auto; }
table.data { border-collapse:collapse; width:100%; font-size:12.5px; }
table.data th { text-align:left; background:#1d2230; color:#cdd3df; padding:7px 9px; position:sticky; top:0; border-bottom:1px solid var(--line); }
table.data td { padding:6px 9px; border-bottom:1px solid var(--line); vertical-align:top; word-break:break-word; }
table.data tr:hover td { background:#1b2030; }
table.kv td:first-child, table.kv th:first-child { color:var(--muted); width:240px; white-space:nowrap; }
pre { background:#0b0d13; border:1px solid var(--line); border-radius:6px; padding:12px; overflow:auto; font:12px/1.5 "Cascadia Mono",Consolas,monospace; color:#cdd3df; white-space:pre-wrap; word-break:break-word; }
.empty { color:var(--muted); font-style:italic; }
footer { color:var(--muted); font-size:12px; padding:22px 32px; border-top:1px solid var(--line); }
.privacy { background:#241a10; border:1px solid #5a431f; color:#ffd9a8; border-radius:8px; padding:12px 16px; margin:6px 0 22px; font-size:13px; }
a { color:var(--info); }
'@

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">')
[void]$sb.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1">')
[void]$sb.AppendLine("<title>mirrord diagnostics - $(Enc $hostName)</title>")
[void]$sb.AppendLine("<style>$css</style></head><body>")
[void]$sb.AppendLine('<header><h1>mirrord &mdash; System Diagnostics Report</h1>')
[void]$sb.AppendLine("<div class='sub'>Host <strong>$(Enc $hostName)</strong> &middot; user $(Enc $currentUser) &middot; $(if ($isAdmin) { 'elevated' } else { 'standard user' }) &middot; generated $(Enc ($now.ToString('yyyy-MM-dd HH:mm:ss zzz'))) &middot; collector v$ScriptVersion</div></header>")
[void]$sb.AppendLine('<main>')
[void]$sb.AppendLine('<div class="privacy"><strong>Before sharing:</strong> this report describes your machine (software, processes, command lines, network) and may contain sensitive values. It is not uploaded anywhere by this script. Share it only with your MetalBear / mirrord support contact.</div>')

[void]$sb.AppendLine('<h2>Summary &amp; findings</h2><div class="summary">')
$order = @{ critical = 0; warning = 1; ok = 2; info = 3 }
foreach ($f in ($Findings | Sort-Object @{ E = { $order[$_.Severity] } })) {
    [void]$sb.AppendLine("<div class='finding $($f.Severity)'><div class='tag'>$(Enc $f.Severity)</div><h3>$(Enc $f.Title)</h3><p>$(Enc $f.Detail)</p></div>")
}
[void]$sb.AppendLine('</div>')

foreach ($s in $Sections) {
    $open = if ($s.Open) { ' open' } else { '' }
    [void]$sb.AppendLine("<details$open><summary><span>$(Enc $s.Title)</span></summary>")
    if ($s.Desc) { [void]$sb.AppendLine("<div class='sdesc'>$(Enc $s.Desc)</div>") }
    [void]$sb.AppendLine("<div class='body'>$($s.Html)</div></details>")
}

[void]$sb.AppendLine('</main>')
[void]$sb.AppendLine("<footer>Generated by the mirrord diagnostics collector v$ScriptVersion on $(Enc ($now.ToString('u'))). Sections reflect machine state at collection time.</footer>")
[void]$sb.AppendLine('</body></html>')

if ($OutputPath -like '*.html' -or $OutputPath -like '*.htm') {
    $outFile = $OutputPath
    $outDir = Split-Path -Parent $outFile
    if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
} else {
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null }
    $outFile = Join-Path $OutputPath ("mirrord-diagnostics_{0}_{1}.html" -f $hostName, $now.ToString('yyyyMMdd_HHmmss'))
}

[System.IO.File]::WriteAllText($outFile, $sb.ToString(), [System.Text.Encoding]::UTF8)

Write-Host ""
Write-Host "Report written to:" -ForegroundColor Green
Write-Host "  $outFile" -ForegroundColor Green
Write-Host ""
Write-Host "Send this single HTML file to your MetalBear contact." -ForegroundColor Cyan

if (-not $NoOpen) { try { Start-Process $outFile } catch {} }
