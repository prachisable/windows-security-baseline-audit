# Windows Security Baseline Audit - read-only PowerShell checks
$Results = @()

function Add-AuditResult {
    param([string]$Check, [string]$Value, [string]$Status, [string]$Details)
    $script:Results += [PSCustomObject]@{
        Check = $Check; Value = $Value; Status = $Status; Details = $Details
    }
}

Write-Host "`n=== WINDOWS SECURITY BASELINE AUDIT ===`n" -ForegroundColor Cyan

# 1. Firewall profiles
try {
    $profiles = @(Get-NetFirewallProfile)
    $disabled = @($profiles | Where-Object { $_.Enabled -ne $true })
    if ($disabled.Count -eq 0) {
        Add-AuditResult "Windows Firewall" "All profiles enabled" "PASS" "Domain, Private and Public profiles are enabled."
    } else {
        Add-AuditResult "Windows Firewall" "Some profiles disabled" "WARNING" ("Disabled: " + ($disabled.Name -join ", "))
    }
} catch { Add-AuditResult "Windows Firewall" "Unavailable" "ERROR" $_.Exception.Message }

# 2. Microsoft Defender
try {
    $d = Get-MpComputerStatus
    if ($d.AntivirusEnabled -and $d.RealTimeProtectionEnabled) {
        Add-AuditResult "Microsoft Defender" "Antivirus and real-time protection enabled" "PASS" "Both queried properties are enabled."
    } else {
        Add-AuditResult "Microsoft Defender" "Protection not fully enabled" "WARNING" "Review AntivirusEnabled and RealTimeProtectionEnabled."
    }
} catch { Add-AuditResult "Microsoft Defender" "Unavailable" "ERROR" $_.Exception.Message }

# 3. Windows Update service
try {
    $u = Get-CimInstance Win32_Service -Filter "Name='wuauserv'"
    if ($null -eq $u) {
        Add-AuditResult "Windows Update" "Service not found" "ERROR" "Windows Update service was not found."
    } elseif ($u.StartMode -eq "Disabled") {
        Add-AuditResult "Windows Update" "Startup disabled; state $($u.State)" "WARNING" "Service startup is disabled."
    } else {
        Add-AuditResult "Windows Update" "Startup $($u.StartMode); state $($u.State)" "PASS" "Service is not disabled; stopped state alone is not necessarily a fault."
    }
} catch { Add-AuditResult "Windows Update" "Unavailable" "ERROR" $_.Exception.Message }

# 4. UAC
try {
    $uac = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name EnableLUA
    if ($uac.EnableLUA -eq 1) {
        Add-AuditResult "User Account Control" "Enabled" "PASS" "EnableLUA is set to 1."
    } else {
        Add-AuditResult "User Account Control" "Disabled" "WARNING" "EnableLUA is not set to 1."
    }
} catch { Add-AuditResult "User Account Control" "Unavailable" "ERROR" $_.Exception.Message }

# 5. Remote Desktop
try {
    $rdp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections
    if ($rdp.fDenyTSConnections -eq 1) {
        Add-AuditResult "Remote Desktop" "Disabled" "PASS" "Incoming Remote Desktop connections are disabled by this setting."
    } else {
        Add-AuditResult "Remote Desktop" "Enabled" "WARNING" "Review whether Remote Desktop access is required and secured."
    }
} catch { Add-AuditResult "Remote Desktop" "Unavailable" "ERROR" $_.Exception.Message }

# 6. Built-in Guest account (SID ending in -501)
try {
    $guest = Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' } | Select-Object -First 1
    if ($null -eq $guest) {
        Add-AuditResult "Guest Account" "Not found" "ERROR" "Built-in Guest account could not be identified."
    } elseif (-not $guest.Enabled) {
        Add-AuditResult "Guest Account" "Disabled" "PASS" "Built-in Guest account is disabled."
    } else {
        Add-AuditResult "Guest Account" "Enabled" "WARNING" "Built-in Guest account is enabled."
    }
} catch { Add-AuditResult "Guest Account" "Unavailable" "ERROR" $_.Exception.Message }

Write-Host "`nAUDIT RESULTS" -ForegroundColor Yellow
$Results | Format-Table Check, Value, Status, Details -AutoSize -Wrap

$csv = Join-Path $PSScriptRoot "security_report.csv"
$Results | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8

$pass = @($Results | Where-Object Status -eq "PASS").Count
$warn = @($Results | Where-Object Status -eq "WARNING").Count
$err = @($Results | Where-Object Status -eq "ERROR").Count
Write-Host "`nSUMMARY: PASS=$pass  WARNING=$warn  ERROR=$err" -ForegroundColor Cyan
Write-Host "CSV saved to: $csv" -ForegroundColor Green
Write-Host "Audit complete. No settings were changed." -ForegroundColor Green
