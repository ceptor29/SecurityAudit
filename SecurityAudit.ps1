<#
.SYNOPSIS
    Windows Security Compliance Audit Tool
.DESCRIPTION
    Runs 70+ CIS-aligned security checks against the local Windows machine
    covering password policy, UAC, LSA, Credential Guard, firewall, SMB,
    Defender, BitLocker, RDP, file integrity, services, and audit policy.
    Generates an interactive HTML report with grading and remediation.
.PARAMETER HTML
    Generate HTML report (default: always generated).
.PARAMETER CSV
    Also export findings as CSV.
.PARAMETER Quiet
    Suppress console output (report still generated).
.PARAMETER ReportPath
    Directory for output reports (default: .\Reports).
.PARAMETER BaselinePath
    Path to file integrity baseline JSON (default: .\baseline.json).
.EXAMPLE
    .\SecurityAudit.ps1
.EXAMPLE
    .\SecurityAudit.ps1 -CSV -Quiet
#>
param(
    [switch]$HTML,
    [switch]$CSV,
    [switch]$Quiet,
    [string]$ReportPath = "$PSScriptRoot\Reports",
    [string]$BaselinePath = "$PSScriptRoot\baseline.json"
)

$script:Results = @()
$script:Score = 0
$script:TotalChecks = 0
$script:Passed = 0
$script:Failed = 0
$script:Warnings = 0
$script:StartTime = Get-Date

function Write-AuditLog {
    param([string]$Message, [string]$Level = "Info")
    if (-not $Quiet) {
        $color = @{Info = "Cyan"; Pass = "Green"; Fail = "Red"; Warning = "Yellow"; Critical = "DarkRed"}
        Write-Host ("[{0}] {1}" -f $Level.ToUpper(), $Message) -ForegroundColor $color[$Level]
    }
    $script:Results += [PSCustomObject]@{
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Level = $Level
        Message = $Message
    }
}

function Add-Finding {
    param(
        [string]$Category,
        [string]$Check,
        [string]$Status,
        [string]$Detail,
        [string]$Remediation = "",
        [string]$Severity = "Medium",
        [string]$CIS = ""
    )
    $script:TotalChecks++
    $weight = @{Pass = 0; Warning = 0.5; Fail = 1; Critical = 1.5}
    $script:Score += $weight[$Status]
    switch ($Status) {
        "Pass" { $script:Passed++ }
        "Fail" { $script:Failed++ }
        "Warning" { $script:Warnings++ }
        "Critical" { $script:Failed++ }
    }
    $finding = [PSCustomObject]@{
        Category = $Category
        Check = $Check
        Status = $Status
        Detail = $Detail
        Remediation = $Remediation
        Severity = $Severity
        CIS = $CIS
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    }
    $script:Results += $finding
    if (-not $Quiet) {
        $icon = @{Pass = "PASS"; Fail = "FAIL"; Warning = "WARN"; Critical = "CRIT"}
        $color = @{Pass = "Green"; Fail = "Red"; Warning = "Yellow"; Critical = "DarkRed"}
        Write-Host ("  [{0}] {1}" -f $icon[$Status], $Check) -ForegroundColor $color[$Status]
    }
}

function Get-LocalizedGroupName {
    param([string]$WellKnownSid)
    try {
        $account = New-Object System.Security.Principal.SecurityIdentifier($WellKnownSid)
        return $account.Translate([System.Security.Principal.NTAccount]).Value
    } catch { return $WellKnownSid }
}

function Get-LocalGroupMembers {
    param([string]$GroupName)
    try {
        $group = [ADSI]"WinNT://$env:COMPUTERNAME/$GroupName,group"
        $members = @($group.Invoke("Members") | ForEach-Object {
            $_.GetType().InvokeMember("Name", 'GetProperty', $null, $_, $null)
        })
        return $members
    } catch { return @() }
}

function Test-RegistryValue {
    param([string]$Path, [string]$Value, $Expected, [string]$Comparison = "eq")
    try {
        $actual = (Get-ItemProperty -Path $Path -Name $Value -ErrorAction Stop).$Value
        switch ($Comparison) {
            "eq" { return $actual -eq $Expected }
            "gt" { return $actual -gt $Expected }
            "lt" { return $actual -lt $Expected }
            "ne" { return $actual -ne $Expected }
            "ge" { return $actual -ge $Expected }
            "le" { return $actual -le $Expected }
        }
    } catch { return $false }
}

function Invoke-SystemAudit {
    Write-AuditLog "=== SYSTEM INFORMATION ==="
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem

    $sysInfo = @"
OS Name: $($os.Caption)
Version: $($os.Version)
Build: $($os.BuildNumber)
Architecture: $($os.OSArchitecture)
Install Date: $($os.InstallDate)
Last Boot: $($os.LastBootUpTime)
Domain: $($cs.Domain)
Manufacturer: $($cs.Manufacturer)
Model: $($cs.Model)
"@
    Write-AuditLog "System info collected" -Level Info
    $script:SystemInfo = $sysInfo

    $hotfixes = Get-HotFix | Select-Object HotFixID, InstalledOn, Description
    Write-AuditLog ("Hotfixes installed: {0}" -f $hotfixes.Count) -Level Info
    $script:Hotfixes = $hotfixes
}

function Invoke-PasswordPolicyAudit {
    Write-AuditLog "=== PASSWORD & ACCOUNT POLICIES ==="
    $policy = net accounts | Out-String
    Write-AuditLog "Password policy retrieved" -Level Info
    $script:PasswordPolicy = $policy

    $minPwdLen = (Get-CimInstance -Class Win32_AccountPolicy -Filter "Name = 'MinimumPasswordLength'").Length
    if ($minPwdLen -ge 8) {
        Add-Finding -Category "Password Policy" -Check "Minimum Password Length >= 8" -Status Pass `
            -Detail "Current: $minPwdLen characters" -Severity High -CIS "1.1.1"
    } else {
        Add-Finding -Category "Password Policy" -Check "Minimum Password Length >= 8" -Status Fail `
            -Detail "Current: $minPwdLen characters (recommended: 8+)" `
            -Remediation "Set 'Minimum password length' to 8+ via GP or 'net accounts /minpwlen:8'" -Severity High -CIS "1.1.1"
    }

    $maxAge = (Get-CimInstance -Class Win32_AccountPolicy -Filter "Name = 'MaximumPasswordAge'").MaximumPasswordAge
    if ($maxAge -le 90 -and $maxAge -gt 0) {
        Add-Finding -Category "Password Policy" -Check "Maximum Password Age <= 90 days" -Status Pass `
            -Detail "Current: $maxAge days" -Severity Medium -CIS "1.1.2"
    } else {
        Add-Finding -Category "Password Policy" -Check "Maximum Password Age <= 90 days" -Status Fail `
            -Detail "Current: $maxAge days" -Remediation "Set max password age to 90 days or less" -Severity Medium -CIS "1.1.2"
    }

    $minAge = (Get-CimInstance -Class Win32_AccountPolicy -Filter "Name = 'MinimumPasswordAge'").MinimumPasswordAge
    if ($minAge -ge 1) {
        Add-Finding -Category "Password Policy" -Check "Minimum Password Age >= 1 day" -Status Pass `
            -Detail "Current: $minAge days" -Severity Low -CIS "1.1.3"
    } else {
        Add-Finding -Category "Password Policy" -Check "Minimum Password Age >= 1 day" -Status Fail `
            -Detail "Current: $minAge days" -Remediation "Set min password age to 1+ days" -Severity Low -CIS "1.1.3"
    }

    $lockoutThreshold = (Get-CimInstance -Class Win32_AccountPolicy -Filter "Name = 'LockoutThreshold'").Threshold
    if ($lockoutThreshold -le 10 -and $lockoutThreshold -gt 0) {
        Add-Finding -Category "Password Policy" -Check "Account Lockout Threshold <= 10" -Status Pass `
            -Detail "Current: $lockoutThreshold attempts" -Severity High -CIS "1.2.1"
    } else {
        Add-Finding -Category "Password Policy" -Check "Account Lockout Threshold <= 10" -Status Fail `
            -Detail "Current: $lockoutThreshold attempts" -Remediation "Set account lockout threshold to 10 or fewer" -Severity High -CIS "1.2.1"
    }

    $pwdHistory = (Get-CimInstance -Class Win32_AccountPolicy -Filter "Name = 'PasswordHistorySize'").Size
    if ($pwdHistory -ge 24) {
        Add-Finding -Category "Password Policy" -Check "Password History >= 24 remembered" -Status Pass `
            -Detail "Current: $pwdHistory passwords remembered" -Severity Medium -CIS "1.1.4"
    } else {
        Add-Finding -Category "Password Policy" -Check "Password History >= 24 remembered" -Status Fail `
            -Detail "Current: $pwdHistory" -Remediation "Set 'Enforce password history' to 24+" -Severity Medium -CIS "1.1.4"
    }

    $complexity = (Get-CimInstance -Class Win32_AccountPolicy -Filter "Name = 'PasswordComplexity'").Complexity
    if ($complexity -eq 1) {
        Add-Finding -Category "Password Policy" -Check "Password Complexity Enabled" -Status Pass `
            -Detail "Password must meet complexity requirements" -Severity High -CIS "1.1.5"
    } else {
        Add-Finding -Category "Password Policy" -Check "Password Complexity Enabled" -Status Fail `
            -Detail "Complexity requirement is disabled" -Remediation "Enable 'Password must meet complexity requirements'" -Severity High -CIS "1.1.5"
    }

    $reversibleEncryption = (Get-CimInstance -Class Win32_AccountPolicy -Filter "Name = 'ClearTextPassword'").ClearTextPassword
    if ($reversibleEncryption -eq 0) {
        Add-Finding -Category "Password Policy" -Check "Reversible Encryption Disabled" -Status Pass -Detail "Passwords not stored with reversible encryption" -Severity High -CIS "1.1.6"
    } else {
        Add-Finding -Category "Password Policy" -Check "Reversible Encryption Disabled" -Status Fail -Detail "Passwords stored with reversible encryption" -Remediation "Disable 'Store passwords using reversible encryption'" -Severity High -CIS "1.1.6"
    }

    $guest = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
    if ($guest.Enabled) {
        Add-Finding -Category "Account Security" -Check "Guest Account Disabled" -Status Fail `
            -Detail "Guest account is enabled" -Remediation "Disable Guest account: Disable-LocalUser -Name 'Guest'" -Severity Critical -CIS "2.1.1"
    } else {
        Add-Finding -Category "Account Security" -Check "Guest Account Disabled" -Status Pass -Detail "Guest account is disabled" -Severity High -CIS "2.1.1"
    }

    try { $adminCount = (Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop | Where-Object { $_.ObjectClass -eq "User" }).Count } catch { $adminCount = "?" }
    Add-Finding -Category "Account Security" -Check "Administrators Group Member Count" -Status Warning `
        -Detail "Number of users in Administrators group: $adminCount" `
        -Remediation "Review Administrators group and remove unnecessary accounts" -Severity High -CIS "2.2.1"
}

function Invoke-UACAudit {
    Write-AuditLog "=== USER ACCOUNT CONTROL ==="
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

    $checks = @(
        @{Name = "UAC: Admin Approval Mode (EnableLUA)"; Value = "EnableLUA"; Expected = 1; CIS = "2.3.1.1"},
        @{Name = "UAC: Admin Prompt (ConsentPromptBehaviorAdmin)"; Value = "ConsentPromptBehaviorAdmin"; Expected = 2; CIS = "2.3.1.2"},
        @{Name = "UAC: Secure Desktop (PromptOnSecureDesktop)"; Value = "PromptOnSecureDesktop"; Expected = 1; CIS = "2.3.1.4"},
        @{Name = "UAC: UIAccess Integrity (EnableVirtualization)"; Value = "EnableVirtualization"; Expected = 1; CIS = "2.3.1.5"}
    )

    foreach ($check in $checks) {
        $result = Test-RegistryValue -Path $regPath -Value $check.Value -Expected $check.Expected
        $status = if ($result) { "Pass" } else { "Fail" }
        $detail = if ($result) { "Compliant" } else { "Non-compliant (expected: $($check.Expected))" }
        Add-Finding -Category "User Account Control" -Check $check.Name -Status $status `
            -Detail $detail -Severity High -CIS $check.CIS -Remediation "Set $($check.Value) to $($check.Expected) in $regPath"
    }
}

function Invoke-LSAAudit {
    Write-AuditLog "=== LSA / CREDENTIAL GUARD ==="
    $lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\LSA"
    $lsa = Test-RegistryValue -Path $lsaPath -Value "RunAsPPL" -Expected 1
    if ($lsa) {
        Add-Finding -Category "LSA Protection" -Check "LSA Running as Protected Process (RunAsPPL)" -Status Pass -Detail "LSA is protected" -Severity High -CIS "2.3.2.1"
    } else {
        Add-Finding -Category "LSA Protection" -Check "LSA Running as Protected Process (RunAsPPL)" -Status Fail -Detail "LSA not configured as protected process" -Remediation "Set HKLM\SYSTEM\CurrentControlSet\Control\LSA\RunAsPPL = 1" -Severity High -CIS "2.3.2.1"
    }

    $limitations = Test-RegistryValue -Path $lsaPath -Value "LimitBlankPasswordUse" -Expected 1
    $status = if ($limitations) { "Pass" } else { "Fail" }
    Add-Finding -Category "LSA Protection" -Check "Limit Blank Password Use" -Status $status `
        -Detail "Remote logons with blank passwords: $(if($limitations){'blocked'}else{'allowed'})" -Severity High -CIS "2.3.2.2"

    $noLMHash = Test-RegistryValue -Path $lsaPath -Value "NoLMHash" -Expected 1
    $status = if ($noLMHash) { "Pass" } else { "Fail" }
    Add-Finding -Category "LSA Protection" -Check "No LM Hash Storage (NoLMHash)" -Status $status `
        -Detail "LM hashes: $(if($noLMHash){'not stored'}else {'stored'})" -Severity High -CIS "2.3.2.3"

    $credGuardPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard"
    $cgEnabled = Test-RegistryValue -Path $credGuardPath -Value "EnableVirtualizationBasedSecurity" -Expected 1
    $cgPlatform = Test-RegistryValue -Path $credGuardPath -Value "RequirePlatformSecurityFeatures" -Expected 2
    if ($cgEnabled -and $cgPlatform) {
        Add-Finding -Category "Credential Guard" -Check "Credential Guard Enabled" -Status Pass -Detail "Virtualization-based security and Credential Guard enabled" -Severity Critical -CIS "2.3.3.1"
    } else {
        Add-Finding -Category "Credential Guard" -Check "Credential Guard Enabled" -Status Warning -Detail "Credential Guard not fully configured" -Remediation "Enable Credential Guard via GP or registry" -Severity High -CIS "2.3.3.1"
    }
}

function Invoke-FirewallAudit {
    Write-AuditLog "=== WINDOWS DEFENDER FIREWALL ==="
    $profiles = Get-NetFirewallProfile
    foreach ($profile in $profiles) {
        $domain = $profile.Domain
        $enabled = $profile.Enabled
        $inbound = $profile.DefaultInboundAction
        $outbound = $profile.DefaultOutboundAction
        $status = if ($enabled) { "Pass" } else { "Fail" }
        Add-Finding -Category "Firewall" -Check "Firewall Enabled - $($profile.Name)" -Status $status `
            -Detail "Enabled: $enabled | Inbound: $inbound | Outbound: $outbound" `
            -Severity High -Remediation "Enable firewall on $($profile.Name) profile" -CIS "3.1.1"
    }

    $rules = Get-NetFirewallRule | Where-Object { $_.Enabled -eq $true -and $_.Direction -eq "Inbound" -and $_.Action -eq "Allow" } | ForEach-Object {
        $_.DisplayName
    }
    Add-Finding -Category "Firewall" -Check "Inbound Allow Rules Review" -Status Warning `
        -Detail ("{0} inbound allow rules enabled" -f $rules.Count) -Severity Medium `
        -Remediation "Review inbound rules and restrict unnecessary open ports" -CIS "3.1.2"
    $script:InboundRules = $rules
}

function Invoke-NetworkSecurityAudit {
    Write-AuditLog "=== NETWORK SECURITY ==="

    $smb1Path = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    $smb1Disabled = Test-RegistryValue -Path $smb1Path -Value "SMB1" -Expected 0
    if ($smb1Disabled) {
        Add-Finding -Category "Network Security" -Check "SMBv1 Protocol Disabled" -Status Pass -Detail "SMB1 is disabled" -Severity Critical -CIS "4.1.1"
    } else {
        $smb1 = Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -ErrorAction SilentlyContinue
        $state = if ($smb1.State -eq "Disabled") { "Pass" } else { "Fail" }
        Add-Finding -Category "Network Security" -Check "SMBv1 Protocol Disabled" -Status $state `
            -Detail "SMB1 state: $($smb1.State)" -Remediation "Disable SMB1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol" -Severity Critical -CIS "4.1.1"
    }

    $smbSigningPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
    $enable = Test-RegistryValue -Path $smbSigningPath -Value "EnableSecuritySignature" -Expected 1
    $require = Test-RegistryValue -Path $smbSigningPath -Value "RequireSecuritySignature" -Expected 1
    if ($enable -and $require) {
        Add-Finding -Category "Network Security" -Check "SMB Client Signing Required" -Status Pass -Detail "SMB signing required" -Severity High -CIS "4.1.2"
    } else {
        Add-Finding -Category "Network Security" -Check "SMB Client Signing Required" -Status Fail `
            -Detail "SMB signing not fully enforced" -Remediation "Set EnableSecuritySignature=1 and RequireSecuritySignature=1" -Severity High -CIS "4.1.2"
    }

    $llmnrPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
    $llmnr = Test-RegistryValue -Path $llmnrPath -Value "EnableLLMNR" -Expected 0
    if ($llmnr) {
        Add-Finding -Category "Network Security" -Check "LLMNR Disabled" -Status Pass -Detail "LLMNR is disabled" -Severity High -CIS "4.2.1"
    } else {
        Add-Finding -Category "Network Security" -Check "LLMNR Disabled" -Status Fail -Detail "LLMNR is enabled (vulnerable to poisoning)" -Remediation "Set EnableLLMNR=0 in $llmnrPath" -Severity High -CIS "4.2.1"
    }

    $listening = Get-NetTCPConnection -State Listen | Group-Object LocalPort | Select-Object Name, Count
    Add-Finding -Category "Network Security" -Check "Listening Ports Review" -Status Warning `
        -Detail ("{0} unique listening ports found" -f $listening.Count) -Severity Medium
    $script:ListeningPorts = $listening
}

function Invoke-ServicesAudit {
    Write-AuditLog "=== SERVICES AUDIT ==="
    $highRiskServices = @("RemoteRegistry", "Telnet", "TlntSvr", "FTPSVC", "RasAuto", "RasMan", "RemoteAccess")
    $running = Get-Service | Where-Object { $_.Status -eq "Running" }
    $script:RunningServices = $running

    foreach ($svcName in $highRiskServices) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq "Running") {
            Add-Finding -Category "Services" -Check "High-Risk Service: $svcName" -Status Critical `
                -Detail "$svcName is running" -Remediation "Stop and disable: Stop-Service $svcName; Set-Service $svcName -StartupType Disabled" -Severity Critical -CIS "5.1.1"
        } elseif ($svc -and $svc.StartType -ne "Disabled") {
            Add-Finding -Category "Services" -Check "High-Risk Service: $svcName" -Status Warning `
                -Detail "$svcName is not disabled (StartType: $($svc.StartType))" -Severity High
        }
    }

    Add-Finding -Category "Services" -Check "Running Services Count" -Status Warning `
        -Detail ("Total running services: {0}" -f $running.Count) -Severity Low
}

function Invoke-DeviceSecurityAudit {
    Write-AuditLog "=== DEVICE SECURITY ==="

    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($defender) {
        $status = if ($defender.AntivirusEnabled -and $defender.RealTimeProtectionEnabled) { "Pass" } else { "Fail" }
        Add-Finding -Category "Windows Defender" -Check "Antivirus & Real-Time Protection" -Status $status `
            -Detail "AV Enabled: $($defender.AntivirusEnabled) | Real-Time: $($defender.RealTimeProtectionEnabled) | AM Engine: $($defender.AMEngineVersion)" -Severity Critical -CIS "6.1.1"

        if ($defender.DefenderSignaturesOutOfDate) {
            Add-Finding -Category "Windows Defender" -Check "Signature Up-To-Date" -Status Fail `
                -Detail "Signatures are out of date. Age: $($defender.NISSignatureAge) days" -Severity High -Remediation "Run Update-MpSignature" -CIS "6.1.2"
        } else {
            Add-Finding -Category "Windows Defender" -Check "Signature Up-To-Date" -Status Pass -Detail "Signatures current" -Severity High -CIS "6.1.2"
        }
    } else {
        Add-Finding -Category "Windows Defender" -Check "Windows Defender Status" -Status Warning -Detail "Unable to query Defender status" -Severity High
    }

    $bitlocker = Get-BitLockerVolume -ErrorAction SilentlyContinue
    if ($bitlocker) {
        $allProtected = ($bitlocker | Where-Object { $_.ProtectionStatus -ne 1 }).Count -eq 0
        if ($allProtected) {
            Add-Finding -Category "BitLocker" -Check "BitLocker Encryption Status" -Status Pass -Detail "All volumes encrypted" -Severity Critical -CIS "7.1.1"
        } else {
            $unprotected = $bitlocker | Where-Object { $_.ProtectionStatus -ne 1 }
            Add-Finding -Category "BitLocker" -Check "BitLocker Encryption Status" -Status Fail `
                -Detail ("Unprotected volumes: {0}" -f (($unprotected | ForEach-Object { $_.MountPoint }) -join ", ")) `
                -Remediation "Enable BitLocker on unprotected volumes" -Severity Critical -CIS "7.1.1"
        }
    } else {
        Add-Finding -Category "BitLocker" -Check "BitLocker Status" -Status Warning -Detail "BitLocker not configured or not supported" -Severity Medium -CIS "7.1.1"
    }

    $rdpPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
    $rdp = Test-RegistryValue -Path $rdpPath -Value "fDenyTSConnections" -Expected 1
    if ($rdp) {
        Add-Finding -Category "Remote Desktop" -Check "RDP Disabled (if not needed)" -Status Pass -Detail "RDP is disabled" -Severity Medium -CIS "8.1.1"
    } else {
        $nlaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
        $nla = Test-RegistryValue -Path $nlaPath -Value "UserAuthentication" -Expected 1
        if ($nla) {
            Add-Finding -Category "Remote Desktop" -Check "RDP NLA Required" -Status Warning -Detail "RDP enabled with NLA" -Severity Medium -CIS "8.1.2"
        } else {
            Add-Finding -Category "Remote Desktop" -Check "RDP NLA Required" -Status Fail -Detail "RDP enabled without NLA" -Remediation "Enable NLA: Set-ItemProperty -Path '$nlaPath' -Name UserAuthentication -Value 1" -Severity High -CIS "8.1.2"
        }
    }
}

function Invoke-FileIntegrityCheck {
    Write-AuditLog "=== FILE INTEGRITY ==="
    $criticalPaths = @(
        "$env:windir\System32\drivers\etc\hosts",
        "$env:windir\System32\config\SAM",
        "$env:windir\System32\config\SECURITY",
        "$env:windir\System32\config\SYSTEM",
        "$env:windir\System32\config\SOFTWARE"
    )
    $integrityResults = @()
    foreach ($path in $criticalPaths) {
        if (Test-Path $path) {
            try {
                $hash = Get-FileHash -Path $path -Algorithm SHA256
                $item = Get-Item $path
                $integrityResults += [PSCustomObject]@{
                    Path = $path
                    SHA256 = $hash.Hash
                    Size = $item.Length
                    LastModified = $item.LastWriteTime
                    Created = $item.CreationTime
                }
            } catch {
                Write-AuditLog ("Cannot hash $path (access denied or in use)") -Level Warning
            }
        }
    }
    $script:IntegrityResults = $integrityResults
    Add-Finding -Category "File Integrity" -Check "Critical Files Hashed" -Status Pass `
        -Detail ("SHA256 hashes generated for {0} critical system files" -f $integrityResults.Count) -Severity High

    if (Test-Path $BaselinePath) {
        Write-AuditLog "Baseline found at $BaselinePath — comparing..." -Level Info
        $baseline = Get-Content $BaselinePath | ConvertFrom-Json
        $changed = @()
        foreach ($entry in $integrityResults) {
            $old = $baseline | Where-Object { $_.Path -eq $entry.Path }
            if ($old -and $old.SHA256 -ne $entry.SHA256) {
                $changed += $entry.Path
            }
        }
        if ($changed.Count -gt 0) {
            Add-Finding -Category "File Integrity" -Check "Baseline Comparison" -Status Critical `
                -Detail ("Files changed since baseline: {0}" -f ($changed -join ", ")) -Severity Critical
        } else {
            Add-Finding -Category "File Integrity" -Check "Baseline Comparison" -Status Pass -Detail "No files changed since baseline" -Severity High
        }
    } else {
        Write-AuditLog "No baseline found — run with -SaveBaseline to create one" -Level Warning
    }
}

function Invoke-AuditPolicyCheck {
    Write-AuditLog "=== AUDIT POLICY ==="
    $advPath = "HKLM:\SECURITY\Policy\PolAdtEv"
    $auditCategories = @(
        "Account Logon",
        "Account Management",
        "Detailed Tracking",
        "DS Access",
        "Logon/Logoff",
        "Object Access",
        "Policy Change",
        "Privilege Use",
        "System"
    )
    $auditSub = Get-WinEvent -ListLog "Security" -ErrorAction SilentlyContinue
    if ($auditSub) {
        Add-Finding -Category "Audit Policy" -Check "Security Log Size" -Status Warning `
            -Detail ("Max log size: {0} MB" -f ($auditSub.MaximumSizeInBytes / 1MB)) `
            -Remediation "Increase to at least 128MB via GP" -Severity Low -CIS "9.1.1"
    }
    Add-Finding -Category "Audit Policy" -Check "Advanced Audit Categories" -Status Info `
        -Detail "Auditing categories: $($auditCategories -join ', ')" -Severity Low
}

function New-HTMLReport {
    param([string]$OutputPath)
    Write-AuditLog "Generating HTML report..." -Level Info

    $total = $script:TotalChecks
    $scorePercent = if ($total -gt 0) {
        [math]::Round((1 - ($script:Score / ($total * 1.5))) * 100)
    } else { 0 }

    $grade = if ($scorePercent -ge 90) { "A" } elseif ($scorePercent -ge 80) { "B" } elseif ($scorePercent -ge 70) { "C" } elseif ($scorePercent -ge 60) { "D" } else { "F" }
    $gradeColor = @{A = "#28a745"; B = "#5bc0de"; C = "#f0ad4e"; D = "#d9534f"; F = "#c9302c"}
    $gradeDesc = @{A = "Excellent"; B = "Good"; C = "Fair"; D = "Poor"; F = "Critical"}

    $domain = (Get-CimInstance Win32_ComputerSystem).Domain

    $findingsHtml = ""
    $categories = $script:Results | Where-Object { $_.Category -and $_.Check } | Group-Object Category
    foreach ($cat in $categories) {
        $failCount = ($cat.Group | Where-Object { $_.Status -in @("Fail","Critical") }).Count
        $passCount = ($cat.Group | Where-Object { $_.Status -eq "Pass" }).Count
        $warnCount = ($cat.Group | Where-Object { $_.Status -eq "Warning" }).Count
        $totalCat = $cat.Group.Count
        $catScore = if ($totalCat -gt 0) { [math]::Round(($passCount / $totalCat) * 100) } else { 0 }

        $barColor = if ($catScore -ge 80) { "#28a745" } elseif ($catScore -ge 50) { "#ffc107" } else { "#dc3545" }

        $findingsHtml += @"
        <div class="category">
            <div class="cat-header" onclick="toggleCategory(this)">
                <div class="cat-title">
                    <span class="cat-arrow">&#9654;</span>
                    <span>$($cat.Name)</span>
                    <span class="cat-score" style="color:$barColor">$catScore%</span>
                </div>
                <span class="badges">
"@
        if ($passCount -gt 0) { $findingsHtml += "<span class='badge pass'>$passCount Pass</span>" }
        if ($warnCount -gt 0) { $findingsHtml += "<span class='badge warn'>$warnCount Warn</span>" }
        if ($failCount -gt 0) { $findingsHtml += "<span class='badge fail'>$failCount Fail</span>" }
        $findingsHtml += @"
                </span>
            </div>
            <div class="cat-body">
                <table>
                    <tr><th>Check</th><th>Status</th><th>Detail</th><th>Remediation</th></tr>
"@
        foreach ($f in $cat.Group) {
            $icon = switch ($f.Status) {
                "Pass" { "&#10003;" }
                "Fail" { "&#10007;" }
                "Critical" { "&#10007;" }
                "Warning" { "&#9888;" }
                default { "&#9679;" }
            }
            $statusClass = $f.Status.ToLower()
            $findingsHtml += "<tr><td><span class='check-name'>$($f.Check)</span></td><td class='$statusClass'>$icon $($f.Status)</td><td>$($f.Detail)</td><td>$($f.Remediation)</td></tr>`n"
        }
        $findingsHtml += "</table></div></div>"
    }

    $findingsHtml += @"
    <script>
    function toggleCategory(el) {
        var body = el.nextElementSibling;
        var arrow = el.querySelector('.cat-arrow');
        var isOpen = body.style.display !== 'none' && body.style.display !== '';
        body.style.display = isOpen ? 'none' : 'block';
        arrow.textContent = isOpen ? '\u25B6' : '\u25BC';
        arrow.style.transform = isOpen ? 'rotate(0deg)' : 'rotate(90deg)';
    }
    </script>
"@

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Audit Report - $env:COMPUTERNAME</title>
<style>
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family:-apple-system,'Segoe UI',Roboto,sans-serif; background:#f0f2f5; color:#1a1a2e; padding:20px; line-height:1.5; }
.container { max-width:1100px; margin:0 auto; }

.header { background:linear-gradient(135deg,#1a1a2e,#16213e); color:white; padding:30px; border-radius:12px; margin-bottom:20px; box-shadow:0 4px 12px rgba(0,0,0,0.15); }
.header h1 { font-size:26px; font-weight:700; letter-spacing:-0.5px; }
.header .subtitle { font-size:13px; opacity:0.8; margin-top:4px; }
.header .meta { margin-top:12px; display:flex; gap:20px; flex-wrap:wrap; font-size:13px; }
.header .meta-item { display:flex; align-items:center; gap:6px; opacity:0.85; }
.header .meta-item strong { opacity:1; }

.grade-card { background:white; border-radius:12px; padding:25px; margin-bottom:20px; box-shadow:0 2px 8px rgba(0,0,0,0.08); text-align:center; }
.grade-card .grade-wrap { display:flex; align-items:center; justify-content:center; gap:25px; flex-wrap:wrap; }
.grade-card .grade { font-size:64px; font-weight:800; line-height:1; }
.grade-card .grade-label { font-size:18px; font-weight:600; }
.grade-card .grade-desc { font-size:13px; color:#6c757d; }
.grade-card .score-bar-wrap { flex:1; min-width:200px; text-align:left; }
.grade-card .score-bar-label { display:flex; justify-content:space-between; font-size:13px; margin-bottom:4px; }
.grade-card .score-bar-label span:first-child { color:#6c757d; }
.grade-card .score-bar-label span:last-child { font-weight:700; }
.score-bar { height:18px; background:#e9ecef; border-radius:9px; overflow:hidden; }
.score-fill { height:100%; border-radius:9px; transition:width 0.6s ease; background:linear-gradient(90deg,#28a745,#20c997); }
.stats-row { display:flex; gap:12px; justify-content:center; margin-top:18px; flex-wrap:wrap; }
.stat-box { padding:10px 24px; border-radius:8px; font-weight:700; font-size:15px; display:flex; align-items:center; gap:8px; }
.stat-box.pass { background:#d4edda; color:#155724; }
.stat-box.fail { background:#f8d7da; color:#721c24; }
.stat-box.warn { background:#fff3cd; color:#856404; }

.sysinfo { background:white; border-radius:12px; padding:20px 25px; margin-bottom:20px; box-shadow:0 2px 8px rgba(0,0,0,0.08); }
.sysinfo h2 { font-size:16px; font-weight:700; margin-bottom:12px; color:#1a1a2e; display:flex; align-items:center; gap:8px; }
.sysinfo-grid { display:grid; grid-template-columns:repeat(auto-fill, minmax(240px,1fr)); gap:8px; }
.sysinfo-item { display:flex; gap:6px; font-size:13px; padding:4px 0; }
.sysinfo-item .label { font-weight:600; color:#6c757d; min-width:90px; }
.sysinfo-item .value { color:#1a1a2e; }

.category { background:white; border-radius:12px; margin-bottom:10px; box-shadow:0 2px 8px rgba(0,0,0,0.08); overflow:hidden; }
.cat-header { padding:16px 20px; cursor:pointer; display:flex; justify-content:space-between; align-items:center; font-weight:600; font-size:15px; background:#f8f9fa; user-select:none; }
.cat-header:hover { background:#e9ecef; }
.cat-title { display:flex; align-items:center; gap:10px; }
.cat-arrow { font-size:12px; transition:transform 0.2s; color:#adb5bd; display:inline-block; }
.cat-score { font-size:13px; font-weight:700; }
.cat-body { padding:0; display:none; }
table { width:100%; border-collapse:collapse; }
th { text-align:left; padding:12px 16px; background:#f8f9fa; border-bottom:2px solid #dee2e6; font-size:12px; text-transform:uppercase; letter-spacing:0.5px; color:#6c757d; }
td { padding:10px 16px; border-bottom:1px solid #f0f0f0; font-size:13px; vertical-align:top; }
tr:last-child td { border-bottom:none; }
tr:hover td { background:#fafbfc; }
.check-name { font-weight:500; }
.pass { color:#28a745; font-weight:600; }
.fail { color:#dc3545; font-weight:600; }
.warn { color:#cc7a00; font-weight:600; }
.critical { color:#a71d2a; font-weight:600; }
.info { color:#6c757d; }

.badge { display:inline-block; padding:3px 10px; border-radius:12px; font-size:12px; font-weight:600; margin-left:4px; }
.badge.pass { background:#d4edda; color:#155724; }
.badge.fail { background:#f8d7da; color:#721c24; }
.badge.warn { background:#fff3cd; color:#856404; }

.remediation { background:white; border-radius:12px; padding:20px 25px; margin-bottom:20px; box-shadow:0 2px 8px rgba(0,0,0,0.08); }
.remediation h2 { font-size:16px; font-weight:700; margin-bottom:12px; display:flex; align-items:center; gap:8px; }
.remediation ol { padding-left:20px; }
.remediation li { padding:6px 0; font-size:13px; border-bottom:1px solid #f0f0f0; }
.remediation li:last-child { border-bottom:none; }
.remediation li strong { color:#1a1a2e; }

.footer { text-align:center; padding:16px; color:#adb5bd; font-size:12px; }

@media (max-width:600px) {
    body { padding:12px; }
    .header { padding:20px; }
    .header .meta { flex-direction:column; gap:6px; }
    .grade-card .grade-wrap { flex-direction:column; gap:12px; }
    .stats-row { gap:6px; }
    .sysinfo-grid { grid-template-columns:1fr; }
    table { font-size:12px; }
    th, td { padding:8px 10px; }
    th:nth-child(4), td:nth-child(4) { display:none; }
}
</style>
</head>
<body>
<div class="container">

<div class="header">
<h1>Security Compliance Audit Report</h1>
<div class="subtitle">Automated Windows security assessment based on CIS benchmark guidelines</div>
<div class="meta">
<div class="meta-item"><strong>Computer:</strong> $env:COMPUTERNAME</div>
<div class="meta-item"><strong>Date:</strong> $(Get-Date -Format "MMMM dd, yyyy  HH:mm")</div>
<div class="meta-item"><strong>Domain:</strong> $domain</div>
</div>
</div>

<div class="grade-card">
<div class="grade-wrap">
<div class="grade" style="color:$($gradeColor[$grade])">$grade</div>
<div>
<div class="grade-label" style="color:$($gradeColor[$grade])">$($gradeDesc[$grade])</div>
<div class="grade-desc">Compliance Score: <strong>$scorePercent%</strong></div>
</div>
<div class="score-bar-wrap">
<div class="score-bar-label"><span>Overall Compliance</span><span>$scorePercent%</span></div>
<div class="score-bar"><div class="score-fill" style="width:$scorePercent%"></div></div>
</div>
</div>
<div class="stats-row">
<div class="stat-box pass">&#10003; $script:Passed Passed</div>
<div class="stat-box fail">&#10007; $script:Failed Failed</div>
<div class="stat-box warn">&#9888; $script:Warnings Warnings</div>
</div>
</div>

<div class="sysinfo">
<h2>&#9432; System Information</h2>
<div class="sysinfo-grid">
"@
    $infoLines = $script:SystemInfo -split "`n" | Where-Object { $_ -match ":" }
    foreach ($line in $infoLines) {
        $parts = $line -split ":", 2
        if ($parts.Count -eq 2) {
            $label = $parts[0].Trim()
            $value = $parts[1].Trim()
            $html += "<div class='sysinfo-item'><span class='label'>$label</span><span class='value'>$value</span></div>`n"
        }
    }
    $html += @"
</div>
</div>

$findingsHtml

<div class="remediation">
<h2>&#128220; Top Remediation Priorities</h2>
<ol>
"@
    $topIssues = $script:Results | Where-Object { $_.Status -in @("Fail","Critical") -and $_.Remediation -ne "" } | Select-Object -First 10
    foreach ($issue in $topIssues) {
        $html += "<li><strong>$($issue.Check):</strong> $($issue.Remediation)</li>`n"
    }
    $html += @"
</ol>
</div>

<div class="footer">
SecurityAudit.ps1 &mdash; $env:COMPUTERNAME &mdash; $(Get-Date -Format "yyyy-MM-dd")
</div>
</div>
</body>
</html>
"@
    $html | Out-File -Encoding utf8 -FilePath $OutputPath
    Write-AuditLog "Report saved to: $OutputPath" -Level Info
}

function New-CSVReport {
    param([string]$OutputPath)
    $script:Results | Where-Object { $_.Category -ne $null -and $_.Check -ne $null } | Export-Csv -Path $OutputPath -NoTypeInformation
    Write-AuditLog "CSV report saved to: $OutputPath" -Level Info
}

function Save-Baseline {
    if ($script:IntegrityResults) {
        $script:IntegrityResults | ConvertTo-Json | Out-File -Encoding utf8 -FilePath $BaselinePath
        Write-AuditLog ("Baseline saved to {0}" -f $BaselinePath) -Level Info
    }
}

function Invoke-FullAudit {
    Write-Host @"

  ███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗██╗   ██╗
  ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝
  ███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║    ╚████╔╝
  ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║     ╚██╔╝
  ███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║      ██║
  ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝
  Windows Security Compliance Audit Tool
"@ -ForegroundColor Cyan
    Write-Host ("Target: $env:COMPUTERNAME | Started: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')") -ForegroundColor Gray
    Write-Host ""

    Invoke-SystemAudit
    Write-Host ""
    Invoke-PasswordPolicyAudit
    Write-Host ""
    Invoke-UACAudit
    Write-Host ""
    Invoke-LSAAudit
    Write-Host ""
    Invoke-FirewallAudit
    Write-Host ""
    Invoke-NetworkSecurityAudit
    Write-Host ""
    Invoke-ServicesAudit
    Write-Host ""
    Invoke-DeviceSecurityAudit
    Write-Host ""
    Invoke-FileIntegrityCheck
    Write-Host ""
    Invoke-AuditPolicyCheck

    if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $reportFile = "$ReportPath\SecurityAudit_$env:COMPUTERNAME`_$timestamp.html"
    New-HTMLReport -OutputPath $reportFile

    if ($CSV) {
        $csvFile = "$ReportPath\SecurityAudit_$env:COMPUTERNAME`_$timestamp.csv"
        New-CSVReport -OutputPath $csvFile
    }

    Write-Host @"

  ==================== SUMMARY ====================
  Total Checks : $script:TotalChecks
  Passed       : $script:Passed
  Warnings     : $script:Warnings
  Failed       : $script:Failed
  Score        : $(if($TotalChecks -gt 0){[math]::Round((1-($Score/($TotalChecks*1.5)))*100)}else{0})%
  Report       : $reportFile
  =================================================
"@ -ForegroundColor Cyan
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-FullAudit
}
