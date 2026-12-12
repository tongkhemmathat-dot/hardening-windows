<#
.SYNOPSIS
Applies the exceptions to the CIS Windows Server 2022 v3.0.0 L1 baseline (local policy, Windows Server 2022 tool).
The exceptions are the same as in the Windows Server 2025 tool.

.DESCRIPTION
Run AFTER Baseline-LocalInstall.ps1 -WSMember (or -WSNonDomainJoined).
 1. Windows Firewall: removed from policy (not configured) - not managed by the baseline.
 2. Deny access from network / Deny log on through RDS: Guests only
    (local accounts and Administrators are allowed to log on).
 3. Logon banner: title "Warning!!!" and the standard message text.
 4. Passwords never expire (Maximum password age = -1) and account lockout: duration 30 min, reset counter 30 min.
 5. RDP drive redirection allowed (fDisableCdm reverted to not configured).
 6. Advanced audit: Audit Kernel Object = Success and Failure.
 7. Change the time zone: Administrators, LOCAL SERVICE and Users (CIS: Administrators, LOCAL SERVICE),
    so the time zone can be changed from Settings.
Requires LGPO.exe in .\Tools or in PATH. Run from an elevated PowerShell.
Not supported on a domain controller (use a GPO there).
#>
param([switch]$SkipOSCheck)

# This tool is for Windows Server 2022 (build 20348) only.
$os = Get-WmiObject Win32_OperatingSystem
if (-not $SkipOSCheck -and ([int]$os.BuildNumber -ne 20348 -or [int]$os.ProductType -ne 3)) {
    Write-Error ("This tool is for Windows Server 2022 (build 20348, member or stand-alone server). This machine is '{0}' build {1}. Use the tool of the matching Windows version. Exiting." -f $os.Caption, $os.BuildNumber)
    return
}

$rootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ($null -eq (Get-Command LGPO.exe -ErrorAction Ignore)) {
    if (Test-Path "$rootDir\Tools\LGPO.exe") { $env:Path = "$rootDir\Tools;" + $env:Path }
    else { Write-Error "LGPO.exe not found (put it in $rootDir\Tools)"; return }
}
Push-Location $rootDir
$log = "$rootDir\Exceptions-" + (Get-Date -Format "yyyyMMdd-HHmm-ss") + ".log"
Write-Host "Logging to $log ..." -ForegroundColor Cyan
cmd.exe /c "LGPO.exe /v /s ConfigFiles\DeltaForExceptions.inf /t ConfigFiles\DeltaForExceptions.txt /a ConfigFiles\DeltaForExceptions.audit.csv 2>&1" | Tee-Object -FilePath $log

# LGPO /a only calls "auditpol /restore" (live system); it does NOT write the local GPO audit.csv, so the
# following gpupdate /force re-applies the GPO's audit.csv and wipes the exception audit rows.
# Merge the exception rows into the local GPO audit.csv so they persist.
$gpAudit = Join-Path $env:windir 'System32\GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv'
$excAudit = Join-Path $rootDir 'ConfigFiles\DeltaForExceptions.audit.csv'
if ((Test-Path $gpAudit) -and (Test-Path $excAudit)) {
    $exc = @(Import-Csv $excAudit)
    $guids = @($exc | ForEach-Object { $_.'Subcategory GUID'.ToLower() })
    $keep = @(Import-Csv $gpAudit | Where-Object { $guids -notcontains $_.'Subcategory GUID'.ToLower() })
    @($keep) + @($exc) | ConvertTo-Csv -NoTypeInformation |
        ForEach-Object { $_ -replace '"', '' } | Set-Content $gpAudit -Encoding ASCII
    Write-Host "Merged $($exc.Count) exception audit row(s) into local GPO audit.csv" -ForegroundColor Cyan
} else {
    Write-Warning 'Local GPO audit.csv not found - exception audit rows will not persist across gpupdate.'
}
gpupdate /force | Out-Null
# Re-apply live as a safeguard
auditpol /restore "/file:$excAudit" | Out-Null
Pop-Location
Write-Host "Done. Restart the server, then verify with Audit-Baseline.ps1." -ForegroundColor Cyan
