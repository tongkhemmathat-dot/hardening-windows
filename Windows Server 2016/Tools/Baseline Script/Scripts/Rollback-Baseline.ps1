<#
.SYNOPSIS
Rolls the local policy back to the state captured by Backup-BeforeBaseline.ps1.

.DESCRIPTION
Run from an elevated PowerShell. Restores:
  1. Local GPO files (registry.pol, security template, audit.csv, gpt.ini) - mirrored from the backup
  2. Security settings, user rights and security-option registry values (secedit /configure)
  3. Advanced audit policy (auditpol /restore)
  4. Every registry value the baseline wrote: restored to its old value, or deleted if it did not exist
  5. Custom ADMX/ADML templates that the baseline copied into PolicyDefinitions (only if they did not exist before)
Then runs gpupdate /force. A restart is required afterwards.

NOT covered (manual): Credential Guard is configured by the baseline with UEFI lock
(LsaCfgFlags = 1). Removing the policy values does not remove the UEFI lock; follow Microsoft's
"Manage Credential Guard - Disable Credential Guard" procedure if the lock must be removed.

.PARAMETER BackupPath
Folder created by Backup-BeforeBaseline.ps1 (<BackupRoot>\<COMPUTER>-<timestamp>).
.PARAMETER Force
Do not ask for confirmation.
#>
param(
    [Parameter(Mandatory = $true)][string]$BackupPath,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $root 'Rollback-Common.ps1')

if (-not (Test-IsAdmin)) { Write-Error 'Run this script from an elevated (Administrator) PowerShell.'; return }
foreach ($f in 'manifest.json', 'security.inf', 'audit.csv', 'registry-snapshot.json') {
    if (-not (Test-Path (Join-Path $BackupPath $f))) { Write-Error "Not a valid backup folder (missing $f): $BackupPath"; return }
}
$man = Get-Content (Join-Path $BackupPath 'manifest.json') -Raw | ConvertFrom-Json
if ($man.Computer -ne $env:COMPUTERNAME) {
    Write-Error "This backup was taken on '$($man.Computer)', not on '$env:COMPUTERNAME'. Aborting."; return
}
Write-Host "Backup taken: $($man.Created) on $($man.Computer)" -ForegroundColor Cyan
if (-not $Force) {
    $a = Read-Host 'Roll back local policy to this backup? Type YES to continue'
    if ($a -ne 'YES') { Write-Host 'Cancelled.'; return }
}

$log = Join-Path $root ("Rollback-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
Start-Transcript -Path $log | Out-Null
try {
    # 1. Local GPO files
    foreach ($n in 'GroupPolicy', 'GroupPolicyUsers') {
        $state = (Get-Content (Join-Path $BackupPath "$n.state") -ErrorAction SilentlyContinue)
        $dst = Join-Path $env:windir "System32\$n"
        Write-Host "[1] $n ($state)" -ForegroundColor Cyan
        if ($state -eq 'present') {
            robocopy (Join-Path $BackupPath $n) $dst /MIR /COPY:DAT /R:1 /W:1 /NFL /NDL /NJH /NJS | Out-Null
            if ($LASTEXITCODE -ge 8) { throw "robocopy restore failed for $n (exit $LASTEXITCODE)" }
        } elseif (Test-Path $dst) {
            Remove-Item $dst -Recurse -Force
        }
    }
    $global:LASTEXITCODE = 0

    # 2. Security settings / user rights / security options
    Write-Host '[2] secedit /configure' -ForegroundColor Cyan
    $sdb = Join-Path $env:TEMP 'baseline-rollback.sdb'
    secedit /configure /db $sdb /cfg (Join-Path $BackupPath 'security.inf') /overwrite /quiet | Out-Null

    # 4. Registry values written by the baseline
    Write-Host '[4] registry values' -ForegroundColor Cyan
    $snap = Get-Content (Join-Path $BackupPath 'registry-snapshot.json') -Raw | ConvertFrom-Json
    Restore-RegistrySnapshot $snap

    # 5. ADMX/ADML copied by the baseline
    Write-Host '[5] custom templates' -ForegroundColor Cyan
    $preFile = Join-Path $BackupPath 'admx-preexisting.json'
    $pre = @()
    if (Test-Path $preFile) { $pre = @(Get-Content $preFile -Raw | ConvertFrom-Json) }
    $pd = Join-Path $env:windir 'PolicyDefinitions'
    Get-ChildItem (Join-Path $root '..\Templates') -Filter *.admx -ErrorAction SilentlyContinue | ForEach-Object {
        if ($pre -notcontains $_.Name) {
            Remove-Item (Join-Path $pd $_.Name) -Force -ErrorAction SilentlyContinue
            $adml = $_.BaseName + '.adml'
            Remove-Item (Join-Path $pd "en-US\$adml") -Force -ErrorAction SilentlyContinue
            Write-Host "    removed $($_.Name)"
        }
    }

    Write-Host '[6] gpupdate /force' -ForegroundColor Cyan
    gpupdate /force | Out-Null

    # 3. Audit policy - restored AFTER gpupdate, otherwise the local GPO refresh overwrites it
    Write-Host '[3] auditpol /restore (after gpupdate)' -ForegroundColor Cyan
    auditpol /clear /y | Out-Null
    $auditFile = Join-Path $BackupPath 'audit.csv'
    $out = auditpol /restore "/file:$auditFile" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol /restore failed (exit $LASTEXITCODE): $out" }
    Write-Host 'Rollback completed. RESTART the server, then verify with Audit-Baseline.ps1.' -ForegroundColor Green
    Write-Host 'Credential Guard UEFI lock (if it was enabled) must be removed manually - see script help.' -ForegroundColor Yellow
}
finally {
    Stop-Transcript | Out-Null
    Write-Host "Log: $log"
}
