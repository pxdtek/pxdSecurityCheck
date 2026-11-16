#Requires -Version 5.1
<#
.SYNOPSIS
    pxd Security Check (PowerShell edition) - one page of Pass / Warn / Fail security checks for this PC.

.DESCRIPTION
    The console edition of pxd Security Check. It only reads: nothing on the PC is changed, nothing is installed and
    nothing is saved unless you ask (S at the end, or -Report / -Json). Run it straight from the web:

        irm pxdtek.com/sc | iex

    (pxdtek.com serves the latest copy of
        https://raw.githubusercontent.com/pxdtek/pxdSecurityCheck/main/cli/pxdSecurityCheck.ps1)

    28 checks in five groups (protection, updates and support, accounts and sign-in, device security, network and
    sharing), each with a plain-English reason and how to fix it, and a score out of 100. The rules, thresholds and
    weights are the same as the pxd Security Check app (Core\Rules.cs); change both together.

    Works as a standard user (it says which checks were limited and A restarts it as administrator), as
    administrator, and as SYSTEM (ScreenConnect Backstage, remote shells): then the signed-in user's settings are read
    from their part of the registry.

    With parameters through the web:
        & ([scriptblock]::Create((irm pxdtek.com/sc))) -ProblemsOnly
        & ([scriptblock]::Create((irm pxdtek.com/sc))) -Report C:\Temp\security.txt

    Windows PowerShell 5.1 and PowerShell 7. ASCII only, so irm | iex never trips.

.PARAMETER Report
    Also write the results as a text file (the same text the app's Save report writes).
.PARAMETER Json
    Also write the results as JSON (id, status, value, reason, fix, details per check, and the score).
.PARAMETER ProblemsOnly
    Show only the checks that warned or failed.
.PARAMETER Quiet
    No header, no results on screen and no question at the end (with -Report or -Json, for scripts).
#>
[CmdletBinding()]
param(
    [string]$Report = '',
    [string]$Json = '',
    [switch]$ProblemsOnly,
    [switch]$Quiet
)

$PxscVersion = '1.0.0'
$PxscUrl = 'pxdtek.com/sc'
# In-memory mode (set by the pxd Toolkit console while it runs this script): nothing is written to disk unless the
# user asks for it (S at the end, -Report, -Json). This edition never writes anything by itself either way.
$PxscInMemory = $env:PXD_INMEMORY -eq '1'

# ======================================================================================
#  Helpers
# ======================================================================================

function Get-PxscReg([string]$Path, [string]$Name) {
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function ConvertTo-PxscInt($v) {
    if ($null -eq $v) { return $null }
    $n = 0
    if ([int]::TryParse([string]$v, [ref]$n)) { return $n }
    return $null
}

function Get-PxscAgo([datetime]$When, [datetime]$Now) {
    $d = $Now - $When
    if ($d.TotalDays -ge 2) { return '{0} days ago' -f [int][math]::Floor($d.TotalDays) }
    if ($d.TotalHours -ge 2) { return '{0} hours ago' -f [int][math]::Floor($d.TotalHours) }
    '{0} minutes ago' -f [int][math]::Max(0, [math]::Floor($d.TotalMinutes))
}

function Join-PxscList($Items) {
    $l = @($Items | Where-Object { $null -ne $_ -and "$_" -ne '' })
    switch ($l.Count) {
        0 { return '' }
        1 { return [string]$l[0] }
        2 { return "$($l[0]) and $($l[1])" }
        default { return (($l[0..($l.Count - 2)]) -join ', ') + ' and ' + $l[-1] }
    }
}

function Get-PxscDate($v) {
    # CIM leaves never-happened times as 1601-01-01 (or nothing).
    if ($null -eq $v) { return $null }
    try { $d = [datetime]$v } catch { return $null }
    if ($d.Year -lt 2000) { return $null }
    $d
}

function Get-PxscCim([string]$Namespace, [string]$Class, [string]$Filter = '') {
    $p = @{ Namespace = $Namespace; ClassName = $Class; ErrorAction = 'Stop' }
    if ($Filter) { $p.Filter = $Filter }
    @(Get-CimInstance @p)
}

function Test-PxscAdmin {
    try { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $false }
}

# ======================================================================================
#  Reading the PC (read only)
# ======================================================================================

# Everything the rules look at, in one hashtable. $null = couldn't be read. Mirrors the app's Core\Reader.cs and
# pxd Report (same WMI classes, registry values and event IDs).
function Read-PxscFacts {
    $F = @{ Errors = (New-Object System.Collections.Generic.List[string]) }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    $F.IsAdmin = Test-PxscAdmin
    $F.IsSystem = $me.User.Value -eq 'S-1-5-18'
    $F.Computer = $env:COMPUTERNAME

    # Who is signed in, and where their part of the registry is. Run as SYSTEM (ScreenConnect Backstage, a remote
    # shell), HKCU is SYSTEM's own, so the signed-in user's hive is read from HKEY_USERS instead (as pxd Report does).
    $userName = ''; $userHive = 'Registry::HKEY_CURRENT_USER'; $userProfile = $env:USERPROFILE
    try { $userName = [string](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName } catch { }
    if (-not $userName -and $F.IsSystem) {
        # a Remote Desktop session: whoever owns an explorer.exe
        try {
            $ex = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop | Select-Object -First 1
            if ($ex) { $o = Invoke-CimMethod -InputObject $ex -MethodName GetOwner -ErrorAction Stop; if ($o.User) { $userName = "$($o.Domain)\$($o.User)" } }
        } catch { }
    }
    if ($F.IsSystem) {
        $userHive = $null; $userProfile = $null
        if ($userName) {
            try {
                $sid = (New-Object Security.Principal.NTAccount($userName)).Translate([Security.Principal.SecurityIdentifier]).Value
                if (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid") { $userHive = "Registry::HKEY_USERS\$sid" }
                $userProfile = Get-PxscReg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" 'ProfileImagePath'
            } catch { }
        }
    } elseif (-not $userName) { $userName = "$env:USERDOMAIN\$env:USERNAME" }
    $F.SignedIn = $userName
    $F.UserProfile = $userProfile

    $try = {
        param([string]$Name, [scriptblock]$Do)
        try { & $Do } catch { $F.Errors.Add("${Name}: $($_.Exception.Message)") }
    }

    # ---- protection
    $F.Antivirus = $null; $F.Firewalls = $null
    & $try 'antivirus' { $F.Antivirus = @(Get-PxscCim 'root\SecurityCenter2' 'AntiVirusProduct' | ForEach-Object { @{ Name = [string]$_.displayName; State = [uint32]$_.productState } }) }
    & $try 'firewall products' { $F.Firewalls = @(Get-PxscCim 'root\SecurityCenter2' 'FirewallProduct' | ForEach-Object { @{ Name = [string]$_.displayName; State = [uint32]$_.productState } }) }
    $F.Defender = $null
    # Straight from WMI rather than Get-MpComputerStatus, which throws when Defender is off or another antivirus is in charge.
    & $try 'defender' {
        $mp = Get-PxscCim 'root\Microsoft\Windows\Defender' 'MSFT_MpComputerStatus' | Select-Object -First 1
        if ($mp) {
            $F.Defender = @{
                AntivirusEnabled = [bool]$mp.AntivirusEnabled; RealTime = [bool]$mp.RealTimeProtectionEnabled; Tamper = [bool]$mp.IsTamperProtected
                SignaturesUpdated = Get-PxscDate $mp.AntivirusSignatureLastUpdated; QuickScanEnd = Get-PxscDate $mp.QuickScanEndTime; FullScanEnd = Get-PxscDate $mp.FullScanEndTime
                RunningMode = [string]$mp.AMRunningMode
            }
        }
    }
    $F.Threats = $null
    & $try 'threats' {
        $names = @{}
        foreach ($t in Get-PxscCim 'root\Microsoft\Windows\Defender' 'MSFT_MpThreat') { $names[[string]$t.ThreatID] = [string]$t.ThreatName }
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($d in Get-PxscCim 'root\Microsoft\Windows\Defender' 'MSFT_MpThreatDetection') {
            $when = Get-PxscDate $d.InitialDetectionTime
            if (-not $when) { continue }
            $n = $names[[string]$d.ThreatID]; if (-not $n) { $n = "Threat $($d.ThreatID)" }
            $list.Add(@{ Name = $n; When = $when; StatusId = [int]$d.ThreatStatusID })
        }
        $F.Threats = $list.ToArray()
    }
    $F.FirewallProfiles = $null
    & $try 'firewall' {
        # Enabled is a GpoBoolean: 0 False, 1 True, 2 NotConfigured (which means on), as Get-NetFirewallProfile reads it.
        $order = @('Domain', 'Private', 'Public')
        $F.FirewallProfiles = @(Get-PxscCim 'root\StandardCimv2' 'MSFT_NetFirewallProfile' | ForEach-Object { @{ Name = [string]$_.Name; On = ([int]$_.Enabled -ne 0) } } |
            Sort-Object { [array]::IndexOf($order, $_.Name) })
    }
    $F.SmartScreen = Get-PxscReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
    $F.SmartScreenPolicy = ConvertTo-PxscInt (Get-PxscReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen')

    # ---- updates and support
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = ConvertTo-PxscInt (Get-PxscReg $cv 'CurrentBuildNumber'); if ($null -eq $build) { $build = [Environment]::OSVersion.Version.Build }
    $ubr = ConvertTo-PxscInt (Get-PxscReg $cv 'UBR'); if ($null -eq $ubr) { $ubr = 0 }
    $dv = [string](Get-PxscReg $cv 'DisplayVersion'); if (-not $dv) { $dv = [string](Get-PxscReg $cv 'ReleaseId') }
    $F.Windows = @{ Build = $build; Ubr = $ubr; EditionId = [string](Get-PxscReg $cv 'EditionID'); DisplayVersion = $dv; ProductName = [string](Get-PxscReg $cv 'ProductName'); InstallationType = [string](Get-PxscReg $cv 'InstallationType') }
    $F.UpdateServiceDisabled = (ConvertTo-PxscInt (Get-PxscReg 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv' 'Start')) -eq 4
    $F.LastUpdate = $null
    # Event 19 of the Windows Update client: an update installed (as pxd Report reads it).
    try { $F.LastUpdate = (Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19 } -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { }
    if (-not $F.LastUpdate) {
        # No event (log cleared): the newest hotfix's install date.
        & $try 'hotfixes' {
            foreach ($h in Get-PxscCim 'root\cimv2' 'Win32_QuickFixEngineering') {
                $d = [datetime]::MinValue
                if ([datetime]::TryParse([string]$h.InstalledOn, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) {
                    if (-not $F.LastUpdate -or $d -gt $F.LastUpdate) { $F.LastUpdate = $d }
                }
            }
        }
    }
    $why = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $why += 'Windows components' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $why += 'Windows Update' }
    $F.PendingRestart = $why
    $F.LicenseStatus = $null
    & $try 'activation' {
        $lic = Get-PxscCim 'root\cimv2' 'SoftwareLicensingProduct' "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" | Select-Object -First 1
        if ($lic) { $F.LicenseStatus = [int]$lic.LicenseStatus }
    }
    $F.Browsers = @()
    foreach ($b in @(@('chrome.exe', 'Chrome'), @('msedge.exe', 'Edge'), @('firefox.exe', 'Firefox'))) {
        $ap = "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($b[0])"
        $path = Get-PxscReg "HKLM:\$ap" '(default)'
        if ([string]::IsNullOrWhiteSpace($path) -and $userHive) { $path = Get-PxscReg "$userHive\$ap" '(default)' }
        if (-not $path) { continue }
        $path = ([string]$path).Trim().Trim('"')
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        try { $v = ([string](Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo.ProductVersion).Trim() } catch { $v = '' }
        if ($v) { $F.Browsers += @{ Name = $b[1]; Version = ($v -split ' ')[0] } }
    }

    # ---- accounts
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $F.EnableLua = ConvertTo-PxscInt (Get-PxscReg $sys 'EnableLUA')
    $F.ConsentPromptAdmin = ConvertTo-PxscInt (Get-PxscReg $sys 'ConsentPromptBehaviorAdmin')
    $F.PromptOnSecureDesktop = ConvertTo-PxscInt (Get-PxscReg $sys 'PromptOnSecureDesktop')
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $F.AutoAdminLogon = $null; $v = Get-PxscReg $wl 'AutoAdminLogon'; if ($null -ne $v) { $F.AutoAdminLogon = [string]$v }
    # Only whether the value exists: the password itself is never read.
    $F.DefaultPasswordPresent = $false
    try { $F.DefaultPasswordPresent = @((Get-Item -LiteralPath $wl -ErrorAction Stop).GetValueNames()) -contains 'DefaultPassword' } catch { }
    $F.BuiltinAdminEnabled = $null; $F.GuestEnabled = $null
    & $try 'accounts' {
        # Local accounts by well-known RID: 500 the built-in Administrator, 501 Guest.
        foreach ($u in Get-PxscCim 'root\cimv2' 'Win32_UserAccount' 'LocalAccount=True') {
            if ($u.SID -like '*-500') { $F.BuiltinAdminEnabled = -not $u.Disabled }
            elseif ($u.SID -like '*-501') { $F.GuestEnabled = -not $u.Disabled }
        }
    }
    $F.Admins = $null
    & $try 'administrators' {
        $grp = ((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value -split '\\')[-1]
        $F.Admins = @(([ADSI]"WinNT://./$grp,group").psbase.Invoke('Members') | ForEach-Object {
            $p = [string]$_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)
            # Local accounts as just their name; others keep their domain (AzureAD\..., DOMAIN\...).
            $parts = @(($p -replace '^WinNT://', '') -split '/')
            if ($parts.Count -ge 2 -and $parts[-2] -eq $env:COMPUTERNAME) { $parts[-1] } elseif ($parts.Count -ge 2) { "$($parts[-2])\$($parts[-1])" } else { $parts[-1] }
        })
    }
    $F.Passwords = $null
    & $try 'password policy' {
        # net accounts prints its lines in a fixed order in every language: force logoff, min age, max age, min length,
        # history, lockout threshold, lockout duration, observation window, role. Words ("Never", "None") mean 0 / never.
        $lines = @(net accounts 2>$null | Where-Object { $_ -match ':' })
        if ($lines.Count -ge 6) {
            $val = { param($i) $s = $lines[$i]; $s.Substring($s.LastIndexOf(':') + 1).Trim() }
            $num = { param($i, $none) $n = ConvertTo-PxscInt (& $val $i); if ($null -eq $n) { $none } else { $n } }
            $F.Passwords = @{ MinLength = (& $num 3 0); MaxAgeDays = (& $num 2 -1); History = (& $num 4 0); LockoutThreshold = (& $num 5 0) }
        }
    }

    # ---- device security
    $sysDrive = ([string]$env:SystemDrive).TrimEnd('\').ToUpperInvariant(); if (-not $sysDrive) { $sysDrive = 'C:' }
    $fixed = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' } | ForEach-Object { $_.Name.TrimEnd('\').ToUpperInvariant() })
    $F.BitLocker = $null
    if ($F.IsAdmin) {
        # As administrator: the BitLocker WMI class (what Get-BitLockerVolume reads).
        & $try 'bitlocker' {
            $list = @()
            foreach ($v in Get-PxscCim 'root\CIMV2\Security\MicrosoftVolumeEncryption' 'Win32_EncryptableVolume') {
                $letter = ([string]$v.DriveLetter).ToUpperInvariant()
                if (-not $letter -or $fixed -notcontains $letter) { continue }
                $prot = [int]$v.ProtectionStatus; $conv = [int]$v.ConversionStatus
                $state = switch ($conv) { { $_ -in 2, 4 } { 'Encrypting'; break } { $_ -in 3, 5 } { 'Decrypting'; break } 1 { if ($prot -eq 1) { 'On' } elseif ($prot -eq 2) { 'Locked' } else { 'Suspended' }; break } default { 'Off' } }
                $list += @{ Drive = $letter; IsSystem = ($letter -eq $sysDrive); State = $state }
            }
            if ($list.Count) { $F.BitLocker = @($list | Sort-Object { $_.Drive }) }
        }
    }
    if (-not $F.BitLocker) {
        # Without administrator: Explorer's System.Volume.BitLockerProtection property (1 on, 2 off, 3 encrypting,
        # 4 decrypting, 5 suspended, 6 on and locked, 8 waiting to be turned on).
        & $try 'bitlocker (Explorer)' {
            $sh = New-Object -ComObject Shell.Application
            $list = @()
            foreach ($d in $fixed) {
                $ns = $sh.NameSpace("$d\"); if (-not $ns) { continue }
                $p = ConvertTo-PxscInt $ns.Self.ExtendedProperty('System.Volume.BitLockerProtection')
                $state = switch ($p) { 1 { 'On' } 2 { 'Off' } 3 { 'Encrypting' } 4 { 'Decrypting' } 5 { 'Suspended' } 6 { 'Locked' } 8 { 'Waiting' } default { 'NotAvailable' } }
                $list += @{ Drive = $d; IsSystem = ($d -eq $sysDrive); State = $state }
            }
            if ($list.Count) { $F.BitLocker = @($list | Sort-Object { $_.Drive }) }
        }
    }
    $F.SecureBoot = ConvertTo-PxscInt (Get-PxscReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled')
    $F.Tpm = $null
    & $try 'tpm' {
        # Anyone can see the TPM device (ACPI\MSFT0101 is a TPM 2.0); whether it's ready needs administrator.
        $dev = Get-PxscCim 'root\cimv2' 'Win32_PnPEntity' "Service='TPM'" | Select-Object -First 1
        $ver = ''
        if ($dev) { $ver = if (([string]$dev.PNPDeviceID) -match 'MSFT0101' -or ([string]$dev.Name) -match '2\.0') { '2.0' } else { '1.2' } }
        $ready = $null
        $present = [bool]$dev
        if ($F.IsAdmin) {
            $t = Get-PxscCim 'root\cimv2\security\microsofttpm' 'Win32_Tpm' | Select-Object -First 1
            if ($t) {
                $spec = (([string]$t.SpecVersion) -split ',')[0].Trim()
                if ($spec) { $ver = if ($spec.StartsWith('2')) { '2.0' } else { $spec } }
                try { $ready = [bool](Invoke-CimMethod -InputObject $t -MethodName IsReady -ErrorAction Stop).IsReady } catch { }
                if (-not $ver) { $ver = '2.0' }
                $present = $true
            }
        }
        $F.Tpm = @{ Present = $present; Version = $ver; Ready = $ready }
    }
    $F.DeviceGuardRunning = $null; $F.DeviceGuardConfigured = $null
    & $try 'device guard' {
        $dg = Get-PxscCim 'root\Microsoft\Windows\DeviceGuard' 'Win32_DeviceGuard' | Select-Object -First 1
        if ($dg) { $F.DeviceGuardRunning = @($dg.SecurityServicesRunning | ForEach-Object { [int]$_ }); $F.DeviceGuardConfigured = @($dg.SecurityServicesConfigured | ForEach-Object { [int]$_ }) }
    }
    $F.HvciRegistry = ConvertTo-PxscInt (Get-PxscReg 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled')
    $F.RunAsPpl = ConvertTo-PxscInt (Get-PxscReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL')

    # ---- network and sharing
    # Remote Desktop: a policy wins over the normal setting.
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $F.RdpDeny = ConvertTo-PxscInt (Get-PxscReg $pol 'fDenyTSConnections'); if ($null -eq $F.RdpDeny) { $F.RdpDeny = ConvertTo-PxscInt (Get-PxscReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') }
    $F.RdpNla = ConvertTo-PxscInt (Get-PxscReg $pol 'UserAuthentication'); if ($null -eq $F.RdpNla) { $F.RdpNla = ConvertTo-PxscInt (Get-PxscReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication') }
    $F.Smb1Feature = $null; $F.PsV2 = $null; $F.FeaturesRead = $false
    & $try 'features' {
        foreach ($o in Get-PxscCim 'root\cimv2' 'Win32_OptionalFeature' "Name='SMB1Protocol' OR Name='MicrosoftWindowsPowerShellV2Root'") {
            if ($o.Name -eq 'SMB1Protocol') { $F.Smb1Feature = [int]$o.InstallState } else { $F.PsV2 = [int]$o.InstallState }
        }
        $F.FeaturesRead = $true
    }
    # Answers only as administrator; the optional feature decides otherwise.
    $F.Smb1Server = $null
    try { $s = Get-PxscCim 'root\Microsoft\Windows\SMB' 'MSFT_SmbServerConfiguration' | Select-Object -First 1; if ($s -and $null -ne $s.EnableSMB1Protocol) { $F.Smb1Server = [bool]$s.EnableSMB1Protocol } } catch { }
    $F.Ports = $null
    & $try 'ports' {
        $names = @{}
        $F.Ports = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::' } | ForEach-Object {
            $procId = [int]$_.OwningProcess
            if (-not $names.ContainsKey($procId)) {
                $n = "process $procId"
                if ($procId -eq 4) { $n = 'System' } else { try { $n = (Get-Process -Id $procId -ErrorAction Stop).ProcessName } catch { } }
                $names[$procId] = $n
            }
            @{ Port = [int]$_.LocalPort; Process = $names[$procId] }
        })
    }
    $F.NoDriveTypeAutoRun = ConvertTo-PxscInt (Get-PxscReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun')
    $F.DisableAutoplay = $null
    if ($userHive) {
        $F.DisableAutoplay = ConvertTo-PxscInt (Get-PxscReg "$userHive\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers" 'DisableAutoplay')
        if ($null -eq $F.NoDriveTypeAutoRun) { $F.NoDriveTypeAutoRun = ConvertTo-PxscInt (Get-PxscReg "$userHive\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" 'NoDriveTypeAutoRun') }
    }
    $F.Now = Get-Date
    $F
}

# ======================================================================================
#  The rules (the same as the app's Core\Rules.cs: order, thresholds, weights)
# ======================================================================================

$PxscCategories = @('Protection', 'Updates and support', 'Accounts and sign-in', 'Device security', 'Network and sharing')
$PxscActiveThreat = @(1, 102, 103, 105, 107)
$PxscRiskyPorts = @{ 21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 69 = 'TFTP'; 1433 = 'SQL Server'; 3306 = 'MySQL'; 3389 = 'Remote Desktop'; 5432 = 'PostgreSQL'; 5800 = 'VNC (web)'; 5900 = 'VNC'; 5901 = 'VNC'; 5985 = 'WinRM'; 5986 = 'WinRM'; 6379 = 'Redis'; 9200 = 'Elasticsearch'; 11211 = 'Memcached'; 27017 = 'MongoDB' }

# Microsoft's published end-of-servicing dates: family, build, name, Home/Pro end, Enterprise/Education end (26H2: expected).
$PxscReleases = @(
    @('Windows 10', 10240, '1507', '2017-05-09', '2017-05-09'), @('Windows 10', 10586, '1511', '2017-10-10', '2018-04-10'),
    @('Windows 10', 14393, '1607', '2018-04-10', '2019-04-09'), @('Windows 10', 15063, '1703', '2018-10-09', '2019-10-08'),
    @('Windows 10', 16299, '1709', '2019-04-09', '2020-10-13'), @('Windows 10', 17134, '1803', '2019-11-12', '2021-05-11'),
    @('Windows 10', 17763, '1809', '2020-11-10', '2021-05-11'), @('Windows 10', 18362, '1903', '2020-12-08', '2020-12-08'),
    @('Windows 10', 18363, '1909', '2021-05-11', '2022-05-10'), @('Windows 10', 19041, '2004', '2021-12-14', '2021-12-14'),
    @('Windows 10', 19042, '20H2', '2022-05-10', '2023-05-09'), @('Windows 10', 19043, '21H1', '2022-12-13', '2022-12-13'),
    @('Windows 10', 19044, '21H2', '2023-06-13', '2024-06-11'), @('Windows 10', 19045, '22H2', '2025-10-14', '2025-10-14'),
    @('Windows 11', 22000, '21H2', '2023-10-10', '2024-10-08'), @('Windows 11', 22621, '22H2', '2024-10-08', '2025-10-14'),
    @('Windows 11', 22631, '23H2', '2025-11-11', '2026-11-10'), @('Windows 11', 26100, '24H2', '2026-10-13', '2027-10-12'),
    @('Windows 11', 26200, '25H2', '2027-10-12', '2028-10-10'), @('Windows 11', 26300, '26H2', '2028-10-10', '2029-10-09'),
    @('LTSC', 14393, 'LTSB 2016', '2026-10-13', '2026-10-13'), @('LTSC', 17763, 'LTSC 2019', '2029-01-09', '2029-01-09'),
    @('LTSC', 19044, 'LTSC 2021', '2027-01-12', '2027-01-12'), @('LTSC', 26100, 'LTSC 2024', '2029-10-09', '2029-10-09'),
    @('Windows Server', 14393, '2016', '2027-01-12', '2027-01-12'), @('Windows Server', 17763, '2019', '2029-01-09', '2029-01-09'),
    @('Windows Server', 20348, '2022', '2031-10-14', '2031-10-14'), @('Windows Server', 26100, '2025', '2034-10-10', '2034-10-10')
)

function ConvertTo-PxscDay([string]$s) { [datetime]::ParseExact($s, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }

function New-PxscCheck([string]$Id, [string]$Category, [string]$Title, [int]$Weight, [string]$Setting = '') {
    [pscustomobject][ordered]@{ id = $Id; category = $Category; title = $Title; weight = $Weight; status = 'Unknown'; value = ''; reason = ''; fix = ''
        details = (New-Object System.Collections.Generic.List[string]); setting = $Setting; adminNote = $null }
}

function Set-PxscCheck($R, [string]$Status, [string]$Value, [string]$Reason, [string]$Fix = '') {
    $R.status = $Status; $R.value = $Value; $R.reason = $Reason
    $R.fix = if ($Status -eq 'Pass' -or $Status -eq 'Info') { '' } else { $Fix }
    $R
}

function Test-PxscProductOn($p) { (($p.State -shr 12) -band 0xF) -eq 1 }
function Test-PxscProductOld($p) { (($p.State -shr 4) -band 0xF) -ne 0 }
function Test-PxscIsDefender($p) { $p.Name -match 'Defender' }
function Get-PxscProductName($p) { if (Test-PxscIsDefender $p) { 'Microsoft Defender' } else { $p.Name } }
function Test-PxscOtherAvOn($F) { [bool](@($F.Antivirus | Where-Object { $_ -and (Test-PxscProductOn $_) -and -not (Test-PxscIsDefender $_) }).Count) }
function Get-PxscOtherAvNames($F) { Join-PxscList (@($F.Antivirus | Where-Object { $_ -and (Test-PxscProductOn $_) -and -not (Test-PxscIsDefender $_) } | ForEach-Object { Get-PxscProductName $_ }) | Select-Object -Unique) }
function Test-PxscDefenderInCharge($F) { $d = $F.Defender; [bool]($d -and ($d.RealTime -or ($d.AntivirusEnabled -and -not (Test-PxscOtherAvOn $F)))) }

function Get-PxscNotDefender($R, $F) {
    if (Test-PxscOtherAvOn $F) { return Set-PxscCheck $R 'Info' 'Not used' "$(Get-PxscOtherAvNames $F) is in charge, so this Defender setting doesn't apply." }
    Set-PxscCheck $R 'Unknown' "Couldn't read" "Couldn't read Microsoft Defender's status." 'Open Windows Security > Virus & threat protection to see what''s wrong.'
}

function Get-PxscThreatStatusName([int]$Id) {
    switch ($Id) { 1 { 'detected, not removed' } 2 { 'cleaned' } 3 { 'quarantined' } 4 { 'removed' } 5 { 'allowed' } 6 { 'blocked' } 102 { 'quarantine failed' } 103 { 'removal failed' } 104 { 'allow failed' } 105 { 'abandoned' } 107 { 'block failed' } default { 'status unknown' } }
}

function Get-PxscLicenseName([int]$S) {
    switch ($S) { 0 { 'not activated' } 1 { 'activated' } 2 { 'grace period' } 3 { 'grace period' } 4 { 'not genuine grace' } 5 { 'not activated' } 6 { 'extended grace' } default { 'unknown' } }
}

function Get-PxscExpectedMajor([string]$Browser, [datetime]$Now) {
    # Chromium browsers (Chrome, Edge) and Firefox ship a new major version every 4 weeks: an estimate.
    if ($Browser -eq 'Firefox') { $anchor = 133; $at = ConvertTo-PxscDay '2024-11-26' } else { $anchor = 131; $at = ConvertTo-PxscDay '2024-11-12' }
    $anchor + [int][math]::Floor(($Now - $at).TotalDays / 28)
}

function Get-PxscStateText([string]$S) {
    switch ($S) { 'On' { 'encrypted' } 'Off' { 'not encrypted' } 'Encrypting' { 'encrypting' } 'Decrypting' { 'decrypting' } 'Suspended' { 'suspended' } 'Locked' { 'encrypted (locked)' } 'Waiting' { 'not encrypted (waiting to be turned on)' } 'NotAvailable' { 'BitLocker not available' } default { $S } }
}

function Get-PxscResults($F) {
    $now = $F.Now
    $out = New-Object System.Collections.Generic.List[object]
    $otherOn = Test-PxscOtherAvOn $F
    $otherNames = Get-PxscOtherAvNames $F
    $defenderInCharge = Test-PxscDefenderInCharge $F
    $C = $PxscCategories

    # ---------- Protection ----------

    # Antivirus
    $r = New-PxscCheck 'av' $C[0] 'Antivirus' 3 'ms-settings:windowsdefender'
    $fix = 'Open Windows Security > Virus & threat protection and turn Microsoft Defender on, or turn on (or renew) your other antivirus.'
    $list = $F.Antivirus
    if ($null -eq $list -or @($list).Count -eq 0) {
        if ($F.Defender -and $F.Defender.RealTime) { $null = Set-PxscCheck $r 'Pass' 'Microsoft Defender' 'Microsoft Defender is protecting this PC.' }
        elseif ($null -eq $list -and $null -eq $F.Defender) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read which antivirus is installed (Windows Security Center didn't answer)." $fix }
        else { $null = Set-PxscCheck $r 'Fail' 'None' "No antivirus is protecting this PC, so nothing checks files as they're downloaded or opened." $fix }
    } else {
        foreach ($p in $list) { $r.details.Add("$(Get-PxscProductName $p): $(if (Test-PxscProductOn $p) { 'on' } else { 'off' }), $(if (Test-PxscProductOld $p) { 'definitions out of date' } else { 'definitions up to date' })") }
        $on = @($list | Where-Object { Test-PxscProductOn $_ })
        $all = Join-PxscList (@($list | ForEach-Object { Get-PxscProductName $_ }) | Select-Object -Unique)
        if (-not $on.Count) { $null = Set-PxscCheck $r 'Fail' 'None turned on' "$all $(if (@($list).Count -eq 1) { 'is' } else { 'are' }) installed but turned off or expired, so nothing checks files as they open." $fix }
        else {
            $current = @($on | Where-Object { -not (Test-PxscProductOld $_) })
            $onNames = Join-PxscList (@($on | ForEach-Object { Get-PxscProductName $_ }) | Select-Object -Unique)
            if (-not $current.Count) { $null = Set-PxscCheck $r 'Warn' "${onNames}: out of date" "$onNames is on, but its virus definitions are out of date, so it can miss new threats." "Open it and update it, and check its subscription hasn't run out." }
            else { $names = Join-PxscList (@($current | ForEach-Object { Get-PxscProductName $_ }) | Select-Object -Unique); $null = Set-PxscCheck $r 'Pass' $names "$names is on and up to date." }
        }
    }
    $out.Add($r)

    # Defender real-time protection
    $r = New-PxscCheck 'defender' $C[0] 'Defender real-time protection' 3 'ms-settings:windowsdefender'
    $d = $F.Defender
    if (-not $d) {
        if ($otherOn) { $null = Set-PxscCheck $r 'Info' 'Not in use' "$otherNames is in charge, so Microsoft Defender steps aside. That's normal." }
        else { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read Microsoft Defender's status (it may be turned off or removed)." "Open Windows Security > Virus & threat protection to see what's wrong." }
    } elseif ($d.RealTime) { $null = Set-PxscCheck $r 'Pass' 'On' "Microsoft Defender checks files as they're downloaded and opened." }
    elseif ($otherOn) { $null = Set-PxscCheck $r 'Info' 'Off (another antivirus is in charge)' "$otherNames is in charge, so Defender's real-time protection is off. That's normal." }
    else { $null = Set-PxscCheck $r 'Fail' 'Off' "Real-time protection is off and no other antivirus is on, so new files aren't checked." 'Windows Security > Virus & threat protection > Manage settings: turn Real-time protection on.' }
    $out.Add($r)

    # Tamper protection
    $r = New-PxscCheck 'tamper' $C[0] 'Tamper protection' 2 'ms-settings:windowsdefender'
    if (-not $defenderInCharge) { $null = Get-PxscNotDefender $r $F }
    elseif ($d.Tamper) { $null = Set-PxscCheck $r 'Pass' 'On' "Programs can't switch Defender's protection off behind your back." }
    else { $null = Set-PxscCheck $r 'Warn' 'Off' "Tamper protection is off, so malware (or anyone with admin rights) can quietly turn Defender's protection off." 'Windows Security > Virus & threat protection > Manage settings: turn Tamper Protection on.' }
    $out.Add($r)

    # Virus definitions
    $r = New-PxscCheck 'signatures' $C[0] 'Virus definitions' 2 'ms-settings:windowsdefender'
    $fix = 'Windows Security > Virus & threat protection > Protection updates > Check for updates (or run Windows Update).'
    if (-not $defenderInCharge) { $null = Get-PxscNotDefender $r $F }
    elseif (-not $d.SignaturesUpdated) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Defender didn't say when its definitions were last updated." 'Windows Security > Virus & threat protection > Protection updates > Check for updates.' }
    else {
        $at = $d.SignaturesUpdated; $days = ($now - $at).TotalDays; $value = "Updated $(Get-PxscAgo $at $now)"; $whole = [int][math]::Floor($days)
        if ($days -gt 14) { $null = Set-PxscCheck $r 'Fail' $value "Defender's virus definitions are $whole days old, so it doesn't know about recent threats." $fix }
        elseif ($days -gt 7) { $null = Set-PxscCheck $r 'Warn' $value "Defender's virus definitions are $whole days old. They normally update every day." $fix }
        else { $null = Set-PxscCheck $r 'Pass' $value "Defender's virus definitions were updated $($at.ToString('yyyy-MM-dd')) ($(Get-PxscAgo $at $now))." }
    }
    $out.Add($r)

    # Last virus scan
    $r = New-PxscCheck 'scan' $C[0] 'Last virus scan' 1 'ms-settings:windowsdefender'
    $fix = 'Windows Security > Virus & threat protection > Quick scan. Defender normally scans by itself when the PC is idle.'
    if (-not $defenderInCharge) { $null = Get-PxscNotDefender $r $F }
    else {
        $last = $d.QuickScanEnd
        if ($d.FullScanEnd -and (-not $last -or $d.FullScanEnd -gt $last)) { $last = $d.FullScanEnd }
        if (-not $last) { $null = Set-PxscCheck $r 'Warn' 'None on record' 'Defender has no finished scan on record.' $fix }
        else {
            $kind = if ($d.FullScanEnd -and $last -eq $d.FullScanEnd) { 'full' } else { 'quick' }
            $text = "The last $kind scan finished $($last.ToString('yyyy-MM-dd')) ($(Get-PxscAgo $last $now))."
            if (($now - $last).TotalDays -gt 14) { $null = Set-PxscCheck $r 'Warn' (Get-PxscAgo $last $now) $text $fix } else { $null = Set-PxscCheck $r 'Pass' (Get-PxscAgo $last $now) $text }
        }
    }
    $out.Add($r)

    # Threats found
    $r = New-PxscCheck 'threats' $C[0] 'Threats found' 3 'ms-settings:windowsdefender'
    if ($null -eq $F.Threats) {
        if (-not $F.IsAdmin) { $r.adminNote = "Defender's detection history needs administrator rights on this PC."; $null = Set-PxscCheck $r 'Admin' 'Needs administrator' "Defender's list of detections couldn't be read without administrator rights." }
        elseif ($otherOn -and -not $d) { $null = Set-PxscCheck $r 'Info' 'Ask your antivirus' "$otherNames keeps its own list of what it found." }
        else { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read Defender's list of detections." 'Windows Security > Virus & threat protection > Protection history.' }
    } else {
        $all = @($F.Threats)
        $groups = @($all | Group-Object { $_.Name } | Sort-Object { ($_.Group | ForEach-Object { $_.When } | Measure-Object -Maximum).Maximum } -Descending)
        foreach ($g in $groups) {
            $lastOne = $g.Group | Sort-Object { $_.When } -Descending | Select-Object -First 1
            $r.details.Add("$($g.Name): $(if ($g.Count -gt 1) { "$($g.Count) times, last " })$($lastOne.When.ToString('yyyy-MM-dd')), $(Get-PxscThreatStatusName $lastOne.StatusId)")
        }
        $since = $now.AddDays(-30)
        $recent = @($all | Where-Object { $_.When -ge $since })
        $active = @($recent | Where-Object { $PxscActiveThreat -contains $_.StatusId } | ForEach-Object { $_.Name } | Select-Object -Unique)
        $recentNames = @($recent | ForEach-Object { $_.Name } | Select-Object -Unique)
        if ($active.Count) { $null = Set-PxscCheck $r 'Fail' "$($active.Count) not dealt with" "Defender found threats in the last 30 days that weren't removed: $(Join-PxscList $active)." 'Windows Security > Virus & threat protection > Current threats: remove them, then run a Full scan.' }
        elseif ($recent.Count) { $null = Set-PxscCheck $r 'Warn' "$($recentNames.Count) in the last 30 days" "Defender found and dealt with $(Join-PxscList $recentNames) in the last 30 days. Something on this PC (a download, a USB stick, an email) brought $(if ($recentNames.Count -eq 1) { 'it' } else { 'them' }) in." 'Look at Protection history in Windows Security to see where it came from, and run a Full scan.' }
        elseif ($all.Count) { $null = Set-PxscCheck $r 'Pass' 'None recently' "Nothing in the last 30 days ($(@($all | ForEach-Object { $_.Name } | Select-Object -Unique).Count) older, all dealt with)." }
        else { $null = Set-PxscCheck $r 'Pass' 'None' "Defender hasn't found any threats." }
    }
    $out.Add($r)

    # Firewall
    $r = New-PxscCheck 'firewall' $C[0] 'Firewall' 3 'ms-settings:windowsdefender'
    if ($null -eq $F.FirewallProfiles) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read Windows Firewall's settings." 'Windows Security > Firewall & network protection.' }
    else {
        foreach ($p in $F.FirewallProfiles) { $r.details.Add("$($p.Name) networks: $(if ($p.On) { 'on' } else { 'OFF' })") }
        $off = @($F.FirewallProfiles | Where-Object { -not $_.On } | ForEach-Object { $_.Name })
        $other = @($F.Firewalls | Where-Object { $_ -and (Test-PxscProductOn $_) -and -not (Test-PxscIsDefender $_) } | ForEach-Object { Get-PxscProductName $_ } | Select-Object -Unique)
        if (-not $off.Count) { $null = Set-PxscCheck $r 'Pass' 'On for every network' 'Windows Firewall is on for domain, private and public networks.' }
        elseif ($other.Count) { $null = Set-PxscCheck $r 'Pass' "$(Join-PxscList $other) is in charge" "Windows Firewall is off for $(Join-PxscList $off) networks, but $(Join-PxscList $other) is on and doing that job." }
        else { $null = Set-PxscCheck $r 'Fail' "Off for $(Join-PxscList $off)" "Windows Firewall is off for $(Join-PxscList $off) networks, so this PC accepts connections it should block there." 'Windows Security > Firewall & network protection: turn Microsoft Defender Firewall on for each kind of network.' }
    }
    $out.Add($r)

    # SmartScreen
    $r = New-PxscCheck 'smartscreen' $C[0] 'SmartScreen' 1 'ms-settings:windowsdefender'
    if ($F.SmartScreenPolicy -eq 0 -and $null -ne $F.SmartScreenPolicy) { $null = Set-PxscCheck $r 'Warn' 'Off (by policy)' "A policy turns SmartScreen off, so Windows won't warn before running unrecognised downloads." 'Ask whoever manages this PC, or remove the EnableSmartScreen policy.' }
    elseif ([string]$F.SmartScreen -eq 'Off') { $null = Set-PxscCheck $r 'Warn' 'Off' "SmartScreen's Check apps and files is off, so Windows won't warn before running unrecognised downloads." 'Windows Security > App & browser control > Reputation-based protection: turn on Check apps and files.' }
    else { $null = Set-PxscCheck $r 'Pass' 'On' "Windows warns before running apps and files it doesn't recognise." }
    $out.Add($r)

    # ---------- Updates and support ----------

    # Windows version support
    $r = New-PxscCheck 'support' $C[1] 'Windows version support' 3 'ms-settings:windowsupdate'
    $w = $F.Windows
    if (-not $w) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read which Windows this is." }
    else {
        $family = if ($w.InstallationType -match 'Server') { 'Windows Server' } elseif ($w.EditionId -match 'EnterpriseS') { 'LTSC' } elseif ($w.Build -ge 22000) { 'Windows 11' } else { 'Windows 10' }
        $rows = @($PxscReleases | Where-Object { $_[0] -eq $family } | Sort-Object { $_[1] })
        $rel = $rows | Where-Object { $_[1] -le $w.Build } | Select-Object -Last 1
        $newer = $rows.Count -and $w.Build -gt $rows[-1][1]
        $relName = if ($rel) { $rel[2] } else { '' }
        $shown = if ($family -eq 'LTSC') { 'Windows ' + $(if ($w.Build -ge 22000) { '11' } else { '10' }) + ' ' + $(if ($rel) { $rel[2] } else { 'LTSC' }) } else { "$family " + $(if ($w.DisplayVersion) { $w.DisplayVersion } else { $relName }) }
        $shown = $shown.Trim()
        $r.details.Add("$shown, $($w.EditionId), build $($w.Build).$($w.Ubr)")
        if ($newer) { $null = Set-PxscCheck $r 'Pass' "$shown (build $($w.Build))" "Build $($w.Build) is newer than any release this check knows about (a new release or an Insider build), so it's still supported." }
        elseif (-not $rel) { $null = Set-PxscCheck $r 'Fail' "Build $($w.Build)" "Build $($w.Build) is older than any supported Windows release." 'Upgrade to a supported version of Windows.' }
        else {
            $ent = $w.EditionId -match '^(Enterprise|Education|IoTEnterprise)'
            $end = ConvertTo-PxscDay $(if ($ent) { $rel[4] } else { $rel[3] })
            if ($family -eq 'LTSC' -and $w.EditionId -match '^IoT' -and $rel[1] -in 19044, 26100) { $end = ConvertTo-PxscDay $(if ($rel[1] -eq 19044) { '2032-01-13' } else { '2034-10-10' }) }
            $name = if ($family -eq 'Windows Server') { "Windows Server $($rel[2])" } else { $shown }
            $win10Last = $family -eq 'Windows 10' -and $rel[1] -eq 19045
            $fix = if ($win10Last) { 'Upgrade to Windows 11 if the PC can run it (Settings > Windows Update), or replace the PC.' } else { 'Settings > Windows Update: install the newest Windows version (the feature update).' }
            $endText = $end.ToString('yyyy-MM-dd')
            if ($end -lt $now) { $null = Set-PxscCheck $r 'Fail' "${name}: support ended" ("$name stopped getting security updates on $endText" + $(if ($win10Last) { ' (paid Extended Security Updates run longer on some PCs).' } else { '.' })) $fix }
            elseif (($end - $now).TotalDays -le 60) { $null = Set-PxscCheck $r 'Warn' "${name}: support ends $endText" "$name stops getting security updates on $endText, in $([int][math]::Ceiling(($end - $now).TotalDays)) days." $fix }
            else { $null = Set-PxscCheck $r 'Pass' "$name, supported until $endText" "$name gets security updates until $endText." }
        }
    }
    $out.Add($r)

    # Windows Update
    $r = New-PxscCheck 'updates' $C[1] 'Windows Update' 3 'ms-settings:windowsupdate'
    $fix = 'Settings > Windows Update > Check for updates, and install what it finds.'
    if ($F.UpdateServiceDisabled) { $null = Set-PxscCheck $r 'Fail' 'Update service disabled' 'The Windows Update service is disabled, so this PC gets no security fixes.' 'Set the Windows Update service (wuauserv) back to Manual in Services, then check for updates.' }
    elseif (-not $F.LastUpdate) { $null = Set-PxscCheck $r 'Warn' 'No update on record' "There's no record of an installed update on this PC." $fix }
    else {
        $at = $F.LastUpdate; $days = ($now - $at).TotalDays; $value = "Last update $(Get-PxscAgo $at $now)"; $whole = [int][math]::Floor($days)
        if ($days -gt 90) { $null = Set-PxscCheck $r 'Fail' $value "No update has installed for $whole days, so this PC is missing months of security fixes." $fix }
        elseif ($days -gt 45) { $null = Set-PxscCheck $r 'Warn' $value "No update has installed for $whole days. Windows normally installs fixes every month." $fix }
        else { $null = Set-PxscCheck $r 'Pass' $value "The last update installed $($at.ToString('yyyy-MM-dd')) ($(Get-PxscAgo $at $now))." }
    }
    $out.Add($r)

    # Restart waiting
    $r = New-PxscCheck 'restart' $C[1] 'Restart waiting' 1
    $why = @($F.PendingRestart)
    if (-not $why.Count) { $null = Set-PxscCheck $r 'Pass' 'No' 'Nothing is waiting for a restart.' }
    else { $null = Set-PxscCheck $r 'Warn' ('Yes: ' + (Join-PxscList $why)) "$(Join-PxscList $why) $(if ($why.Count -eq 1) { 'is' } else { 'are' }) waiting for a restart; until then some fixes aren't in effect." 'Save your work and restart the PC.' }
    $out.Add($r)

    # Windows activation
    $r = New-PxscCheck 'activation' $C[1] 'Windows activation' 1 'ms-settings:activation'
    if ($null -eq $F.LicenseStatus) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read Windows' activation status." 'Settings > System > Activation.' }
    elseif ($F.LicenseStatus -eq 1) { $null = Set-PxscCheck $r 'Pass' 'Activated' 'Windows is activated.' }
    else { $ln = Get-PxscLicenseName $F.LicenseStatus; $null = Set-PxscCheck $r 'Warn' ($ln.Substring(0, 1).ToUpperInvariant() + $ln.Substring(1)) "Windows is $ln. Unactivated copies nag, lose settings, and can be a sign of a tampered install." 'Settings > System > Activation.' }
    $out.Add($r)

    # Browsers up to date
    $r = New-PxscCheck 'browsers' $C[1] 'Browsers up to date' 2
    $bl = @($F.Browsers)
    if (-not $bl.Count) { $null = Set-PxscCheck $r 'Info' 'None found' 'No Chrome, Edge or Firefox was found.' }
    else {
        $old = @()
        foreach ($b in $bl) {
            $major = ConvertTo-PxscInt (($b.Version -split '\.')[0]); if ($null -eq $major) { $major = 0 }
            $behind = (Get-PxscExpectedMajor $b.Name $now) - $major
            $r.details.Add("$($b.Name) $($b.Version)" + $(if ($behind -gt 4) { " (about $behind versions behind)" } else { '' }))
            if ($behind -gt 4) { $old += "$($b.Name) $major" }
        }
        $value = Join-PxscList ($bl | ForEach-Object { "$($_.Name) $(($_.Version -split '\.')[0])" })
        if ($old.Count) { $null = Set-PxscCheck $r 'Warn' ('Out of date: ' + (Join-PxscList $old)) "$(Join-PxscList $old) $(if ($old.Count -eq 1) { 'is' } else { 'are' }) several versions behind, so $(if ($old.Count -eq 1) { "it's" } else { "they're" }) missing security fixes for websites that attack browsers." "Open the browser's menu > Help > About to update it, then restart it. (Firefox ESR is supported for longer; ignore this if that's what you use.)" }
        else { $null = Set-PxscCheck $r 'Pass' $value 'Every browser found is on a current version.' }
    }
    $out.Add($r)

    # ---------- Accounts and sign-in ----------

    # User Account Control
    $r = New-PxscCheck 'uac' $C[2] 'User Account Control' 3
    $fix = 'Start > type "Change User Account Control settings" > move the slider to the default (second from top), then restart.'
    if ($F.EnableLua -eq 0 -and $null -ne $F.EnableLua) { $null = Set-PxscCheck $r 'Fail' 'Off' 'UAC is off, so every program runs with full administrator rights without asking.' $fix }
    elseif ($F.ConsentPromptAdmin -eq 0 -and $null -ne $F.ConsentPromptAdmin) { $null = Set-PxscCheck $r 'Warn' 'Never notify' 'UAC never asks, so programs you run as an administrator can change Windows without a prompt.' $fix }
    elseif ($F.ConsentPromptAdmin -eq 2) { $null = Set-PxscCheck $r 'Pass' 'Always notify' 'Windows asks before anything gets administrator rights, even Windows settings.' }
    elseif ($F.PromptOnSecureDesktop -eq 0 -and $null -ne $F.PromptOnSecureDesktop) { $null = Set-PxscCheck $r 'Pass' "On (doesn't dim the desktop)" "Windows asks before programs get administrator rights. The prompt doesn't use the dimmed secure desktop, which is a little easier to fake." }
    else { $null = Set-PxscCheck $r 'Pass' 'On' 'Windows asks before programs get administrator rights.' }
    $out.Add($r)

    # Administrators
    $r = New-PxscCheck 'admins' $C[2] 'Administrators' 1 'ms-settings:otherusers'
    if ($null -eq $F.Admins) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't list the members of the Administrators group." }
    else {
        $al = @($F.Admins); foreach ($a in $al) { $r.details.Add([string]$a) }
        $n = $al.Count
        if ($F.BuiltinAdminEnabled -eq $true) { $null = Set-PxscCheck $r 'Warn' "$n (built-in Administrator on)" 'The built-in Administrator account is turned on. It never gets a UAC prompt and is the first account attackers try.' 'As administrator: net user Administrator /active:no (make sure another admin account works first).' }
        elseif ($n -gt 3) { $null = Set-PxscCheck $r 'Warn' "$n accounts" "$n accounts can change anything on this PC. Every extra administrator is another way in." "Settings > Accounts > Other users: change anyone who doesn't need it to a Standard account. Use a standard account day to day if you can." }
        else { $null = Set-PxscCheck $r 'Pass' $(if ($n -eq 1) { '1 account' } else { "$n accounts" }) "These can change anything on this PC: $(Join-PxscList $al)." }
    }
    $out.Add($r)

    # Guest account
    $r = New-PxscCheck 'guest' $C[2] 'Guest account' 2
    if ($null -eq $F.GuestEnabled) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read the Guest account." }
    elseif ($F.GuestEnabled) { $null = Set-PxscCheck $r 'Fail' 'On' 'The Guest account is on, so anyone can sign in to this PC without a password.' 'As administrator: net user guest /active:no' }
    else { $null = Set-PxscCheck $r 'Pass' 'Off' 'The Guest account is turned off.' }
    $out.Add($r)

    # Automatic sign-in
    $r = New-PxscCheck 'autologon' $C[2] 'Automatic sign-in' 2
    $where = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $on = $F.AutoAdminLogon -eq '1'
    if ($on -and $F.DefaultPasswordPresent) { $null = Set-PxscCheck $r 'Fail' 'On, password stored' 'Windows signs in by itself, and the password is stored in the registry in plain text (DefaultPassword), where programs can read it.' "Delete the DefaultPassword value and set AutoAdminLogon to 0 under $where. If you need automatic sign-in, Sysinternals Autologon stores the password encrypted." }
    elseif ($on) { $null = Set-PxscCheck $r 'Warn' 'On' 'Windows signs in by itself at start-up, so anyone who switches the PC on gets in.' "Set AutoAdminLogon to 0 under $where (or untick it in netplwiz)." }
    elseif ($F.DefaultPasswordPresent) { $null = Set-PxscCheck $r 'Warn' 'Off, but a password is stored' 'Automatic sign-in is off, but an old password is still stored in the registry in plain text (DefaultPassword).' "Delete the DefaultPassword value under $where." }
    else { $null = Set-PxscCheck $r 'Pass' 'Off' 'Windows asks for a sign-in at start-up.' }
    $out.Add($r)

    # Password policy
    $r = New-PxscCheck 'passwords' $C[2] 'Password policy' 1
    $p = $F.Passwords
    if (-not $p) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read the password policy." }
    else {
        $r.details.Add("Minimum length: $($p.MinLength)")
        $r.details.Add('Maximum age: ' + $(if ($p.MaxAgeDays -lt 0) { 'never expires' } else { "$($p.MaxAgeDays) days" }))
        $r.details.Add("History kept: $($p.History)")
        $r.details.Add('Lockout: ' + $(if ($p.LockoutThreshold -eq 0) { 'never' } else { "after $($p.LockoutThreshold) wrong tries" }))
        $value = "Min length $($p.MinLength), lockout " + $(if ($p.LockoutThreshold -eq 0) { 'never' } else { "after $($p.LockoutThreshold)" })
        $problems = @()
        if ($p.MinLength -lt 8) { $problems += $(if ($p.MinLength -eq 0) { 'local accounts may have no password at all' } else { "local account passwords can be as short as $($p.MinLength) characters" }) }
        if ($p.LockoutThreshold -eq 0) { $problems += 'accounts never lock after wrong guesses' }
        if ($problems.Count) {
            $text = $problems -join '; '
            $null = Set-PxscCheck $r 'Warn' $value ($text.Substring(0, 1).ToUpperInvariant() + $text.Substring(1) + '. (Microsoft accounts and Windows Hello PINs have their own rules.)') 'As administrator: net accounts /minpwlen:8 /lockoutthreshold:10, or set them in Local Security Policy > Account Policies.'
        } else { $null = Set-PxscCheck $r 'Pass' $value "Local passwords need at least $($p.MinLength) characters and accounts lock after $($p.LockoutThreshold) wrong tries." }
    }
    $out.Add($r)

    # ---------- Device security ----------

    # BitLocker
    $r = New-PxscCheck 'bitlocker' $C[3] 'Drive encryption (BitLocker)' 2 'ms-settings:deviceencryption'
    $drives = @($F.BitLocker | Where-Object { $_ })
    if (-not $drives.Count) {
        if (-not $F.IsAdmin) { $r.adminNote = "BitLocker's status needs administrator rights."; $null = Set-PxscCheck $r 'Admin' 'Needs administrator' "BitLocker's status couldn't be read without administrator rights." }
        else { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read BitLocker's status." 'Control Panel > BitLocker Drive Encryption.' }
    } else {
        if (-not $F.IsAdmin) { $r.adminNote = 'Read without administrator rights (from Explorer); the encryption method needs administrator.' }
        foreach ($dr in $drives) { $r.details.Add("$($dr.Drive) $(Get-PxscStateText $dr.State)$(if ($dr.IsSystem) { ' (the Windows drive)' })") }
        $sysd = $drives | Where-Object { $_.IsSystem } | Select-Object -First 1
        if (-not $sysd) { $sysd = $drives[0] }
        $others = @($drives | Where-Object { $_.Drive -ne $sysd.Drive -and $_.State -in 'Off', 'Waiting' } | ForEach-Object { $_.Drive })
        $isHome = $F.Windows -and $F.Windows.EditionId -like 'Core*'
        $fix = if ($isHome) { "Windows Home has no BitLocker: turn on Settings > Privacy & security > Device encryption if it's there. Save the recovery key somewhere safe first." } else { 'Control Panel > BitLocker Drive Encryption > Turn on BitLocker (or Settings > Privacy & security > Device encryption). Save the recovery key somewhere safe first.' }
        $also = if ($others.Count) { " Not encrypted: $(Join-PxscList $others)." } else { '' }
        $sd = $sysd.Drive
        switch ($sysd.State) {
            { $_ -in 'On', 'Locked' } { $null = Set-PxscCheck $r 'Pass' $(if ($others.Count) { "On for $sd; off for $(Join-PxscList $others)" } else { "On for $sd" }) "The Windows drive is encrypted, so its files can't be read if the PC is lost or stolen.$also"; break }
            'Encrypting' { $null = Set-PxscCheck $r 'Pass' "Encrypting $sd" "BitLocker is encrypting the Windows drive now.$also"; break }
            'Suspended' { $null = Set-PxscCheck $r 'Warn' "Suspended on $sd" "BitLocker is paused on the Windows drive, so it isn't protected until it resumes (usually after the next restart)." 'Restart the PC, or Control Panel > BitLocker Drive Encryption > Resume protection.'; break }
            'Decrypting' { $null = Set-PxscCheck $r 'Warn' "Decrypting $sd" 'BitLocker is being turned off on the Windows drive.' $fix; break }
            'NotAvailable' { $null = Set-PxscCheck $r 'Warn' 'Not available' $(if ($isHome) { "This is Windows Home, which has no BitLocker, and Device encryption isn't available." } else { "$sd can't use BitLocker." }) $fix; break }
            default { $null = Set-PxscCheck $r 'Warn' "Off for $sd" "The Windows drive ($sd) isn't encrypted. If the PC is lost or stolen, anyone can read its files by taking the drive out." $fix }
        }
    }
    $out.Add($r)

    # Secure Boot
    $r = New-PxscCheck 'secureboot' $C[3] 'Secure Boot' 2
    if ($F.SecureBoot -eq 1) { $null = Set-PxscCheck $r 'Pass' 'On' "The PC only starts a boot loader that's signed, which keeps boot-time malware (bootkits) out." }
    elseif ($F.SecureBoot -eq 0 -and $null -ne $F.SecureBoot) { $null = Set-PxscCheck $r 'Warn' 'Off' 'Secure Boot is off, so the PC would start a tampered boot loader (a bootkit) without complaint.' "Turn Secure Boot on in the PC's UEFI/BIOS setup (usually under Boot or Security). Windows 11 expects it." }
    else { $null = Set-PxscCheck $r 'Warn' 'Not supported (legacy BIOS)' 'This PC starts in legacy BIOS mode, which has no Secure Boot.' 'Switching to UEFI mode needs the drive converted to GPT first (mbr2gpt); only for the confident.' }
    $out.Add($r)

    # TPM
    $r = New-PxscCheck 'tpm' $C[3] 'TPM security chip' 2
    $t = $F.Tpm
    $fix = "Turn on the TPM (called TPM, fTPM or PTT) in the PC's UEFI/BIOS setup."
    if (-not $t) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't find out whether this PC has a TPM." }
    elseif (-not $t.Present) { $null = Set-PxscCheck $r 'Warn' 'None found' 'No TPM was found. BitLocker, Windows Hello and Windows 11 rely on it to keep keys safe.' $fix }
    elseif ($t.Version.StartsWith('1')) { $null = Set-PxscCheck $r 'Warn' "TPM $($t.Version)" 'This is an old TPM 1.2. Windows 11 and the newest protections need TPM 2.0.' 'Look for a firmware TPM 2.0 (fTPM/PTT) option in the UEFI/BIOS setup.' }
    elseif ($t.Ready -eq $false) { $null = Set-PxscCheck $r 'Warn' "TPM $($t.Version), not ready" "The TPM is there but not ready for use, so BitLocker and Windows Hello can't use it." 'Windows Security > Device security > Security processor details > Security processor troubleshooting.' }
    elseif ($null -eq $t.Ready) { $r.adminNote = 'Whether the TPM is ready needs administrator rights.'; $null = Set-PxscCheck $r 'Pass' "TPM $($t.Version)" "A TPM $($t.Version) security chip is present (whether it's ready needs administrator rights)." }
    else { $null = Set-PxscCheck $r 'Pass' "TPM $($t.Version), ready" "A TPM $($t.Version) security chip is present and ready." }
    $out.Add($r)

    # Core isolation (memory integrity)
    $r = New-PxscCheck 'hvci' $C[3] 'Core isolation (memory integrity)' 2 'ms-settings:windowsdefender'
    $fix = 'Windows Security > Device security > Core isolation details: turn Memory integrity on, then restart. It lists any old driver that blocks it.'
    if ($null -eq $F.DeviceGuardRunning -and $null -eq $F.HvciRegistry) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read Core isolation's settings." }
    elseif (@($F.DeviceGuardRunning) -contains 2) { $null = Set-PxscCheck $r 'Pass' 'On' "Memory integrity is on, so malicious or vulnerable drivers can't get into the core of Windows." }
    elseif (@($F.DeviceGuardConfigured) -contains 2 -or $F.HvciRegistry -eq 1) { $null = Set-PxscCheck $r 'Warn' 'On, but not running' "Memory integrity is turned on but isn't running yet: it needs a restart, or a driver or setting is blocking it." $fix }
    else { $null = Set-PxscCheck $r 'Warn' 'Off' 'Memory integrity is off. It stops malicious or vulnerable drivers getting into the core of Windows.' $fix }
    $out.Add($r)

    # LSA protection / Credential Guard
    $r = New-PxscCheck 'lsa' $C[3] 'LSA protection / Credential Guard' 1 'ms-settings:windowsdefender'
    $ppl = $F.RunAsPpl -in 1, 2
    $cg = @($F.DeviceGuardRunning) -contains 1
    $r.details.Add('LSA protection: ' + $(if ($ppl) { 'on' } else { 'off' }))
    $r.details.Add('Credential Guard: ' + $(if ($cg) { 'running' } elseif ($null -eq $F.DeviceGuardRunning) { 'unknown' } else { 'not running' }))
    if ($ppl -or $cg) { $null = Set-PxscCheck $r 'Pass' $(if ($ppl -and $cg) { 'Both on' } elseif ($ppl) { 'LSA protection on' } else { 'Credential Guard on' }) 'Saved sign-in secrets are shielded from programs that try to read them out of memory.' }
    else { $null = Set-PxscCheck $r 'Warn' 'Off' 'LSA protection is off, so a program with admin rights can read saved sign-in secrets out of memory (how password-stealing tools work).' 'Windows Security > Device security > Core isolation details: turn Local Security Authority protection on, then restart.' }
    $out.Add($r)

    # ---------- Network and sharing ----------

    # Remote Desktop
    $r = New-PxscCheck 'rdp' $C[4] 'Remote Desktop' 2 'ms-settings:remotedesktop'
    $fix = "If you don't use it: Settings > System > Remote Desktop: Off."
    if ($null -eq $F.RdpDeny) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't read whether Remote Desktop is on." }
    elseif ($F.RdpDeny -ne 0) { $null = Set-PxscCheck $r 'Pass' 'Off' "This PC doesn't accept Remote Desktop connections." }
    elseif ($F.RdpNla -eq 1) { $null = Set-PxscCheck $r 'Warn' 'On (with NLA)' 'This PC accepts Remote Desktop connections. Network Level Authentication is on, so callers must sign in before they get a session.' "$fix If you do, keep it behind a VPN rather than open to the internet." }
    else { $null = Set-PxscCheck $r 'Fail' 'On, without NLA' 'This PC accepts Remote Desktop connections without Network Level Authentication, so anyone who can reach it gets the sign-in screen to attack.' "$fix If you need it: Settings > System > Remote Desktop > Advanced settings: require Network Level Authentication." }
    $out.Add($r)

    # SMBv1
    $r = New-PxscCheck 'smb1' $C[4] 'SMBv1 file sharing' 2
    $on = $F.Smb1Server -eq $true -or $F.Smb1Feature -eq 1
    if (-not $on -and $null -eq $F.Smb1Server -and -not $F.FeaturesRead) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't tell whether SMBv1 is installed." }
    elseif ($on) { $null = Set-PxscCheck $r 'Warn' 'On' 'SMBv1 is an old file-sharing protocol with no defence against attacks like WannaCry.' 'Control Panel > Programs > Turn Windows features on or off: untick SMB 1.0/CIFS File Sharing Support, then restart.' }
    else { $null = Set-PxscCheck $r 'Pass' 'Off' 'The old SMBv1 file-sharing protocol is off.' }
    $out.Add($r)

    # Open ports
    $r = New-PxscCheck 'ports' $C[4] 'Open ports' 1
    if ($null -eq $F.Ports) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't list the ports this PC listens on." }
    else {
        $seen = @{}; $unique = @()
        foreach ($p in $F.Ports) { if (-not $seen.ContainsKey($p.Port)) { $seen[$p.Port] = $true; $unique += $p } }
        $unique = @($unique | Sort-Object { $_.Port })
        foreach ($p in $unique) { $r.details.Add("$($p.Port)  $($p.Process)" + $(if ($PxscRiskyPorts.ContainsKey($p.Port)) { "  ($($PxscRiskyPorts[$p.Port]))" } else { '' })) }
        $risky = @($unique | Where-Object { $PxscRiskyPorts.ContainsKey($_.Port) } | ForEach-Object { "$($PxscRiskyPorts[$_.Port]) $($_.Port) ($($_.Process))" })
        if ($risky.Count) { $null = Set-PxscCheck $r 'Warn' "$($risky.Count) worth a look" "Listening on every network connection: $(Join-PxscList $risky). The firewall decides who gets through, but each one is a way in that attackers look for." "Stop or uninstall what you don't use. For the rest, make sure the firewall only lets in your own network." }
        else { $null = Set-PxscCheck $r 'Pass' $(if ($unique.Count -eq 1) { '1 port, nothing risky' } else { "$($unique.Count) ports, nothing risky" }) $(if (-not $unique.Count) { 'Nothing listens on every network connection.' } else { 'None of the programs listening on every network connection are the remote-access or database kinds attackers look for first.' }) }
    }
    $out.Add($r)

    # PowerShell 2.0
    $r = New-PxscCheck 'psv2' $C[4] 'PowerShell 2.0' 1
    if ($F.PsV2 -eq 1) { $null = Set-PxscCheck $r 'Warn' 'Installed' 'PowerShell 2.0 skips modern script logging and antivirus scanning (AMSI), so attackers use it to slip past them.' 'Control Panel > Programs > Turn Windows features on or off: untick Windows PowerShell 2.0.' }
    elseif ($null -eq $F.PsV2 -and -not $F.FeaturesRead) { $null = Set-PxscCheck $r 'Unknown' "Couldn't read" "Couldn't tell whether PowerShell 2.0 is installed." }
    else { $null = Set-PxscCheck $r 'Pass' $(if ($null -eq $F.PsV2 -or $F.PsV2 -eq 3) { 'Not on this Windows' } else { 'Off' }) "The old PowerShell 2.0 engine isn't available." }
    $out.Add($r)

    # AutoPlay
    $r = New-PxscCheck 'autoplay' $C[4] 'AutoPlay' 1 'ms-settings:autoplay'
    if ($F.NoDriveTypeAutoRun -eq 255) { $null = Set-PxscCheck $r 'Pass' 'Off (by policy)' 'A policy turns AutoPlay off for every kind of drive.' }
    elseif ($F.DisableAutoplay -eq 1) { $null = Set-PxscCheck $r 'Pass' 'Off' "Windows doesn't offer to run anything when a USB stick or disc goes in." }
    else { $null = Set-PxscCheck $r 'Warn' 'On' "AutoPlay offers to open or run things from USB sticks and discs as soon as they're plugged in, which is one click from running something bad." 'Settings > Bluetooth & devices > AutoPlay: turn off Use AutoPlay for all media and devices.' }
    $out.Add($r)

    , $out.ToArray()
}

function Get-PxscScore($Results) {
    $earned = 0.0; $possible = 0.0; $pass = 0; $warn = 0; $fail = 0; $other = 0
    foreach ($r in $Results) {
        switch ($r.status) {
            'Pass' { $earned += $r.weight; $possible += $r.weight; $pass++ }
            'Warn' { $earned += $r.weight / 2.0; $possible += $r.weight; $warn++ }
            'Fail' { $possible += $r.weight; $fail++ }
            default { $other++ }
        }
    }
    $pct = if ($possible -eq 0) { 0 } else { [int][math]::Round(100 * $earned / $possible, [MidpointRounding]::AwayFromZero) }
    $grade = if ($pct -ge 90) { 'Well protected' } elseif ($pct -ge 75) { 'Mostly good' } elseif ($pct -ge 50) { 'Needs attention' } else { 'At risk' }
    @{ Percent = $pct; Grade = $grade; Pass = $pass; Warn = $warn; Fail = $fail; Other = $other }
}

function Get-PxscLabel([string]$Status) {
    switch ($Status) { 'Pass' { 'PASS' } 'Warn' { 'WARN' } 'Fail' { 'FAIL' } 'Info' { 'INFO' } 'Admin' { 'ADMIN' } default { '????' } }
}

# The same text as the app's Save report.
function Get-PxscReportText($F, $Results) {
    $s = Get-PxscScore $Results
    $sb = New-Object System.Text.StringBuilder
    $nl = "`r`n"
    [void]$sb.Append("pxd Security Check $PxscVersion$nl")
    [void]$sb.Append("Computer: $($F.Computer)    Checked: $($F.Now.ToString('yyyy-MM-dd HH:mm'))$nl")
    if ($F.SignedIn) { [void]$sb.Append("Signed in: $($F.SignedIn)$nl") }
    [void]$sb.Append('Run as: ' + $(if ($F.IsSystem) { 'SYSTEM' } elseif ($F.IsAdmin) { 'administrator' } else { 'standard user (some checks are limited)' }) + $nl)
    [void]$sb.Append("Score: $($s.Percent)/100 ($($s.Grade)): $($s.Pass) passed, $($s.Warn) warnings, $($s.Fail) failed, $($s.Other) not scored$nl")
    foreach ($cat in $PxscCategories) {
        [void]$sb.Append("$nl== $cat ==$nl")
        foreach ($r in $Results | Where-Object { $_.category -eq $cat }) {
            [void]$sb.Append("[$(Get-PxscLabel $r.status)] $($r.title): $($r.value)$nl")
            [void]$sb.Append("       $($r.reason)$nl")
            if ($r.fix) { [void]$sb.Append("       Fix: $($r.fix)$nl") }
            if ($r.adminNote) { [void]$sb.Append("       Note: $($r.adminNote)$nl") }
            foreach ($d in $r.details) { [void]$sb.Append("         - $d$nl") }
        }
    }
    $sb.ToString()
}

# ======================================================================================
#  Console
# ======================================================================================

function Get-PxscWidth { $w = 100; try { $w = $Host.UI.RawUI.WindowSize.Width } catch { }; if ($w -lt 60) { $w = 60 }; [Math]::Min($w, 140) }

# Writes $Text word-wrapped to the window, every line indented by $Indent spaces (the first after $Lead).
function Write-PxscWrap([string]$Text, [int]$Indent, [string]$Color = 'Gray', [string]$Lead = '', [string]$LeadColor = 'Gray') {
    $room = [Math]::Max(30, (Get-PxscWidth) - $Indent - 2)
    $line = ''; $first = $true
    $flush = {
        param($l)
        Write-Host (' ' * $Indent) -NoNewline
        if ($first -and $Lead) { Write-Host $Lead -NoNewline -ForegroundColor $LeadColor }
        Write-Host $l -ForegroundColor $Color
    }
    $roomFirst = $room - $Lead.Length
    foreach ($word in ($Text -split ' ')) {
        $limit = if ($first) { $roomFirst } else { $room }
        if ($line.Length -and ($line.Length + 1 + $word.Length) -gt $limit) { & $flush $line; $first = $false; $line = $word }
        elseif ($line.Length) { $line += ' ' + $word }
        else { $line = $word }
    }
    if ($line.Length -or $first) { & $flush $line }
}

function Show-PxscResults($F, $Results, [switch]$OnlyProblems) {
    $colors = @{ Pass = 'Green'; Warn = 'Yellow'; Fail = 'Red'; Info = 'Cyan'; Admin = 'Cyan'; Unknown = 'DarkGray' }
    $order = @{ Fail = 0; Warn = 1; Admin = 2; Unknown = 3; Pass = 4; Info = 5 }
    foreach ($cat in $PxscCategories) {
        $rs = @($Results | Where-Object { $_.category -eq $cat -and (-not $OnlyProblems -or $_.status -in 'Warn', 'Fail') } | Sort-Object { $order[$_.status] })
        if (-not $rs.Count) { continue }
        Write-Host ''
        Write-Host "  $($cat.ToUpperInvariant())" -ForegroundColor Cyan
        foreach ($r in $rs) {
            $c = $colors[$r.status]
            Write-Host '  ' -NoNewline
            Write-Host ('[' + (Get-PxscLabel $r.status) + ']').PadRight(8) -NoNewline -ForegroundColor $c
            Write-Host $r.title -NoNewline -ForegroundColor White
            Write-Host "  $($r.value)" -ForegroundColor $c
            Write-PxscWrap $r.reason 10 'Gray'
            if ($r.fix) { Write-PxscWrap $r.fix 10 'White' 'Fix: ' $c }
            if ($r.adminNote) { Write-PxscWrap $r.adminNote 10 'DarkCyan' 'Note: ' 'DarkCyan' }
            if ($r.status -ne 'Pass' -or $r.details.Count -le 4) { foreach ($d in $r.details) { Write-Host "            $d" -ForegroundColor DarkGray } }
            elseif ($r.details.Count) { Write-Host "            ($($r.details.Count) lines in the report: S saves it)" -ForegroundColor DarkGray }
        }
    }
    if ($OnlyProblems -and -not @($Results | Where-Object { $_.status -in 'Warn', 'Fail' }).Count) { Write-Host ''; Write-Host '  No problems found. Nice.' -ForegroundColor Green }

    $s = Get-PxscScore $Results
    $sc = if ($s.Percent -ge 90) { 'Green' } elseif ($s.Percent -ge 75) { 'Green' } elseif ($s.Percent -ge 50) { 'Yellow' } else { 'Red' }
    $barW = 30; $fill = [int][math]::Round($barW * $s.Percent / 100)
    Write-Host ''
    Write-Host '  Score  ' -NoNewline -ForegroundColor White
    Write-Host ('#' * $fill) -NoNewline -ForegroundColor $sc
    Write-Host ('.' * ($barW - $fill)) -NoNewline -ForegroundColor DarkGray
    Write-Host "  $($s.Percent)/100  $($s.Grade)" -ForegroundColor $sc
    Write-Host "         $($s.Pass) passed, $($s.Warn) warnings, $($s.Fail) failed$(if ($s.Other) { ", $($s.Other) not scored" })" -ForegroundColor Gray
    $limited = @($Results | Where-Object { $_.status -eq 'Admin' -or $_.adminNote } | ForEach-Object { $_.title })
    if (-not $F.IsAdmin -and $limited.Count) {
        Write-Host ''
        Write-PxscWrap "Not running as administrator, so these were read in a limited way: $($limited -join ', '). Everything else is complete." 2 'Yellow'
    }
    Write-Host "  Read only: nothing on this PC was changed." -ForegroundColor DarkGray
}

function Restart-PxscElevated {
    $self = $PSCommandPath
    $exe = (Get-Process -Id $PID).Path
    $set = if ($PxscInMemory) { "`$env:PXD_INMEMORY='1'; " } else { '' }   # the elevated window doesn't inherit this environment
    $arg = if ($self) { "-NoExit -ExecutionPolicy Bypass -Command `"$set& '$self'`"" }
    else { "-NoExit -ExecutionPolicy Bypass -Command `"$set& ([scriptblock]::Create((irm $PxscUrl)))`"" }
    try { Start-Process -FilePath $exe -ArgumentList $arg -Verb RunAs -ErrorAction Stop; $true } catch { Write-Host '  Not elevated (the prompt was cancelled).' -ForegroundColor Yellow; $false }
}

function Save-PxscReport($F, $Results) {
    $dir = ''
    foreach ($base in @($F.UserProfile, $env:USERPROFILE)) { if ($base -and (Test-Path -LiteralPath (Join-Path $base 'Desktop'))) { $dir = Join-Path $base 'Desktop'; break } }
    if (-not $dir) { $dir = [IO.Path]::GetTempPath() }
    $default = Join-Path $dir ("Security check $($F.Computer) $($F.Now.ToString('yyyy-MM-dd')).txt")
    $path = Read-Host "  Save to (Enter for $default)"
    if ($null -eq $path) { return }
    $path = $path.Trim().Trim('"'); if (-not $path) { $path = $default }
    try { [IO.File]::WriteAllText($path, (Get-PxscReportText $F $Results)); Write-Host "  Saved: $path" -ForegroundColor Green } catch { Write-Host "  Couldn't save it: $($_.Exception.Message)" -ForegroundColor Yellow }
}

# ---- PD header ---------------------------------------------------------------------------------------------------
# The pxd logo beside the tool's name, shown when a pxdtek CLI tool starts. The master copy is cli/PdHeader.ps1 in the
# pxdtek repo; each tool carries a copy (they run through irm | iex, so they can't load it). tools/sync-header.ps1
# copies it into them.
# Ten drawings of the logo, from tools/pdlogos.mjs: solid blocks, braille dots, shades and plain ASCII, tilted like the
# logo or upright, the pxd in white and the ring in cyan. They're stored as gzip + base64 so this stays ASCII and
# irm | iex never trips on encoding. Each time, one is picked at random from those that fit the window (braille only
# in Windows Terminal or VS Code, whose fonts have the dots); a window too narrow for any gets a one-line header.
# Nothing is kept between runs: under irm | iex the script scope is the caller's own session.

# A random logo no wider than $Room (@{ Style; Width; Text = lines; Color = lines }), or $null if none fits.
function Get-PdLogo([int]$Room = [int]::MaxValue) {
    $logos = @(
        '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'
    ) -join ''
    $all = @()
    try {
        $gz = New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(, [Convert]::FromBase64String($logos))), ([IO.Compression.CompressionMode]::Decompress))
        $body = (New-Object IO.StreamReader($gz, [Text.Encoding]::UTF8)).ReadToEnd()
        foreach ($chunk in ($body -split "`n~`n")) {
            $l = $chunk -split "`n"
            $head = $l[0] -split ' '
            $n = [int]$head[2]
            $all += @{ Style = $head[0]; Width = [int]$head[1]; Text = $l[1..$n]; Color = $l[($n + 1)..(2 * $n)] }
        }
    } catch { return $null }
    $dots = [bool]($env:WT_SESSION -or $env:TERM_PROGRAM -eq 'vscode')
    $fit = @($all | Where-Object { ($dots -or $_.Style -ne 'd') -and $_.Width -le $Room })
    if (-not $fit.Count) { return $null }
    $fit[(Get-Random -Maximum $fit.Count)]
}

# Line $Row of a logo in its colours (W the pxd, C the ring, D its faint edge), no newline; -Pad fills it to the
# logo's width. A row past the logo's end writes only the padding.
function Write-PdLogoLine($Logo, [int]$Row, [switch]$Pad) {
    $line = ''; $mask = ''
    if ($Row -ge 0 -and $Row -lt $Logo.Text.Count) { $line = [string]$Logo.Text[$Row]; $mask = [string]$Logo.Color[$Row] }
    $colors = @{ 'W' = 'White'; 'C' = 'Cyan'; 'D' = 'DarkCyan' }
    # one colour run at a time; spaces join whichever run they're in
    $run = ''; $col = 'Cyan'
    for ($k = 0; $k -lt $line.Length; $k++) {
        $c = $col
        if ($line[$k] -ne ' ' -and $k -lt $mask.Length -and $colors.ContainsKey([string]$mask[$k])) { $c = $colors[[string]$mask[$k]] }
        if ($c -ne $col -and $run) { Write-Host $run -NoNewline -ForegroundColor $col; $run = '' }
        $col = $c; $run += $line[$k]
    }
    if ($run) { Write-Host $run -NoNewline -ForegroundColor $col }
    if ($Pad -and $line.Length -lt $Logo.Width) { Write-Host (' ' * ($Logo.Width - $line.Length)) -NoNewline }
}

function Show-PdHeader {
    param([string]$Name, [string]$Version = '', [string[]]$About = @(), [string]$Command = '')
    $text = New-Object System.Collections.Generic.List[object]
    $text.Add(@($Name, 'White'))
    $text.Add(@(((@($Version, 'pxdtek.com') | Where-Object { $_ }) -join '  -  '), 'DarkGray'))
    if ($About) { $text.Add(@('', 'Gray')); foreach ($a in $About) { $text.Add(@($a, 'Gray')) } }
    if ($Command) { $text.Add(@('', 'Gray')); $text.Add(@($Command, 'DarkCyan')) }
    $textWidth = ($text | ForEach-Object { $_[0].Length } | Measure-Object -Maximum).Maximum

    $w = 0
    try { $w = $Host.UI.RawUI.WindowSize.Width } catch {}
    $logo = Get-PdLogo $(if ($w -gt 0) { $w - $textWidth - 7 } else { [int]::MaxValue })

    Write-Host ''
    if (-not $logo) {
        Write-Host '  (pd) ' -NoNewline -ForegroundColor Cyan
        Write-Host $Name -NoNewline -ForegroundColor White
        Write-Host $(if ($Version) { "  $Version" } else { '' }) -ForegroundColor DarkGray
        Write-Host ''
        return
    }
    $rows = $logo.Text.Count
    $top = [Math]::Max(0, [Math]::Floor(($rows - $text.Count) / 2))
    for ($i = 0; $i -lt [Math]::Max($rows, $top + $text.Count); $i++) {
        $j = $i - $top
        $say = $j -ge 0 -and $j -lt $text.Count -and $text[$j][0]
        Write-Host '  ' -NoNewline
        Write-PdLogoLine $logo $i -Pad:$say
        if ($say) { Write-Host ('    ' + $text[$j][0]) -NoNewline -ForegroundColor $text[$j][1] }
        Write-Host ''
    }
    Write-Host ''
}
# ---- end of PD header --------------------------------------------------------------------------------------------

# ======================================================================================
#  Entry
# ======================================================================================

if ($env:OS -ne 'Windows_NT') { Write-Host 'pxd Security Check checks Windows, so it runs on Windows only.' -ForegroundColor Yellow; return }

if (-not $Quiet) {
    Show-PdHeader -Name 'Security Check' -Version '1.0.0' -Command 'irm pxdtek.com/sc|iex'
    if ($PxscInMemory) { Write-Host '  In-memory: nothing is saved on this PC unless you ask.' -ForegroundColor DarkGray }
    Write-Host '  Checking this PC (read only)...' -ForegroundColor DarkCyan
}
$ProgressPreference = 'SilentlyContinue'
$pxscFacts = Read-PxscFacts
$pxscResults = Get-PxscResults $pxscFacts
if (-not $Quiet) { Show-PxscResults $pxscFacts $pxscResults -OnlyProblems:$ProblemsOnly }

if ($Report) {
    [IO.File]::WriteAllText($Report, (Get-PxscReportText $pxscFacts $pxscResults))
    if (-not $Quiet) { Write-Host "  Report saved: $Report" -ForegroundColor Green }
}
if ($Json) {
    $s = Get-PxscScore $pxscResults
    $doc = [ordered]@{
        tool = "pxd Security Check $PxscVersion"; computer = $pxscFacts.Computer; at = $pxscFacts.Now.ToString('o'); admin = $pxscFacts.IsAdmin; system = $pxscFacts.IsSystem
        score = $s.Percent; grade = $s.Grade
        checks = @($pxscResults | ForEach-Object { [ordered]@{ id = $_.id; category = $_.category; title = $_.title; weight = $_.weight; status = $_.status; value = $_.value; reason = $_.reason; fix = $_.fix; details = @($_.details); setting = $_.setting; adminNote = $_.adminNote } })
        errors = @($pxscFacts.Errors)
    }
    [IO.File]::WriteAllText($Json, ($doc | ConvertTo-Json -Depth 6))
    if (-not $Quiet) { Write-Host "  JSON saved: $Json" -ForegroundColor Green }
}

# At the end of an interactive run: save the report, restart as administrator, or finish.
if (-not $Quiet -and -not $Report -and -not $Json -and [Environment]::UserInteractive -and -not ([Environment]::GetCommandLineArgs() -match '^-NonI')) {
    while ($true) {
        Write-Host ''
        $opts = '  S save the report to a file   P ' + $(if ($ProblemsOnly) { 'show everything' } else { 'problems only' }) + $(if (-not $pxscFacts.IsAdmin) { '   A run again as administrator' }) + '   Enter to finish'
        Write-Host $opts -ForegroundColor DarkGray
        try { $k = Read-Host '  Choose' } catch { break }
        if ($null -eq $k) { break }
        $k = $k.Trim()
        if ($k -match '^(?i)s$') { Save-PxscReport $pxscFacts $pxscResults }
        elseif ($k -match '^(?i)p$') { $ProblemsOnly = -not $ProblemsOnly; Show-PxscResults $pxscFacts $pxscResults -OnlyProblems:$ProblemsOnly }
        elseif ($k -match '^(?i)a$' -and -not $pxscFacts.IsAdmin) { if (Restart-PxscElevated) { Write-Host '  Opened an elevated window; this one can be closed.' -ForegroundColor Green } }
        else { break }
    }
}
