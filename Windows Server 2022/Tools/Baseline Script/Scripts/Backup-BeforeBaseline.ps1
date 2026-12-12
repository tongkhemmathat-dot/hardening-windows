<#
.SYNOPSIS
Takes a full backup of the local policy state BEFORE applying the baseline,
so that Rollback-Baseline.ps1 can restore it.

.DESCRIPTION
Run from an elevated PowerShell, BEFORE Baseline-LocalInstall.ps1.
Creates <BackupRoot>\<COMPUTERNAME>-<timestamp>\ containing:
  GroupPolicy\ , GroupPolicyUsers\   copy of %windir%\System32\GroupPolicy* (local GPO files)
  LGPO\                              LGPO.exe /b export (reference copy)
  security.inf                       secedit /export (security settings, user rights, registry values)
  audit.csv                          auditpol /backup (advanced audit policy)
  registry-snapshot.json             current value of every registry value the baseline will write
  admx-added.json                    (filled at rollback) templates that did not exist before
  manifest.json
Keep this folder until the baseline has been accepted. Take a VM snapshot as well when possible.

.PARAMETER BackupRoot
Root folder for backups. Default C:\Baseline_Rollback
#>
param([string]$BackupRoot = 'C:\Baseline_Rollback')

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $root 'Rollback-Common.ps1')

if (-not (Test-IsAdmin)) { Write-Error 'Run this script from an elevated (Administrator) PowerShell.'; return }
$lgpo = Resolve-Lgpo $root

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dir = Join-Path $BackupRoot ("{0}-{1}" -f $env:COMPUTERNAME, $stamp)
New-Item -ItemType Directory -Path $dir -Force | Out-Null
Write-Host "Backup folder: $dir" -ForegroundColor Cyan

# 1. Local GPO files
foreach ($n in 'GroupPolicy', 'GroupPolicyUsers') {
    $src = Join-Path $env:windir "System32\$n"
    if (Test-Path $src) {
        robocopy $src (Join-Path $dir $n) /E /COPY:DAT /R:1 /W:1 /NFL /NDL /NJH /NJS | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy failed for $n (exit $LASTEXITCODE)" }
        'present' | Out-File (Join-Path $dir "$n.state") -Encoding ascii
    } else {
        'absent' | Out-File (Join-Path $dir "$n.state") -Encoding ascii
    }
}
$global:LASTEXITCODE = 0

# 2. LGPO export (reference copy)
New-Item -ItemType Directory -Path (Join-Path $dir 'LGPO') -Force | Out-Null
# Reference copy only (rollback does not use it) - a failure here must not abort the backup.
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$lgpoOut = & $lgpo /b (Join-Path $dir 'LGPO') /n 'Before security baseline' 2>&1
$lgpoExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
$global:LASTEXITCODE = 0
if ($lgpoExit -ne 0 -or -not (Get-ChildItem (Join-Path $dir 'LGPO') -Recurse -File -ErrorAction SilentlyContinue)) {
    Write-Warning "LGPO reference backup failed (exit $lgpoExit) - continuing. The backup is still valid for rollback."
}

# 3. Security settings and audit policy
secedit /export /cfg (Join-Path $dir 'security.inf') /quiet | Out-Null
$auditFile = Join-Path $dir 'audit.csv'
auditpol /backup "/file:$auditFile" | Out-Null
if (-not (Test-Path (Join-Path $dir 'security.inf'))) { throw 'secedit export failed' }
if (-not (Test-Path (Join-Path $dir 'audit.csv')))    { throw 'auditpol backup failed' }

# 4. Registry values that the baseline will write
$targets = Get-BaselineRegistryTargets -ScriptRoot $root -LgpoExe $lgpo
$snap = Get-RegistrySnapshot $targets
$snap | ConvertTo-Json -Depth 4 | Out-File (Join-Path $dir 'registry-snapshot.json') -Encoding utf8
Write-Host ("Registry values snapshotted: {0} (existing: {1})" -f $snap.Count, @($snap | Where-Object Exists).Count)

# 5. Which baseline templates already exist (so rollback only removes what the baseline added)
$pd = Join-Path $env:windir 'PolicyDefinitions'
$pre = @()
Get-ChildItem (Join-Path $root '..\Templates') -Filter *.admx -ErrorAction SilentlyContinue | ForEach-Object {
    if (Test-Path (Join-Path $pd $_.Name)) { $pre += $_.Name }
}
$pre | ConvertTo-Json | Out-File (Join-Path $dir 'admx-preexisting.json') -Encoding ascii

# 6. Manifest
[pscustomobject]@{
    Computer = $env:COMPUTERNAME
    Created  = (Get-Date).ToString('s')
    OS       = (Get-CimInstance Win32_OperatingSystem).Caption
    Build    = [Environment]::OSVersion.Version.ToString()
    Baseline = 'CIS WS2022 v3.0.0 L1 + exceptions (Windows Server 2022 tool)'
} | ConvertTo-Json | Out-File (Join-Path $dir 'manifest.json') -Encoding utf8

Write-Host 'Backup completed.' -ForegroundColor Green
Write-Host "To roll back later:  .\Rollback-Baseline.ps1 -BackupPath `"$dir`"" -ForegroundColor Green
