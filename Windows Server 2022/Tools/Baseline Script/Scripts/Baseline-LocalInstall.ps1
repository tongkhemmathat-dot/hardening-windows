<#
.SYNOPSIS
Applies the CIS Microsoft Windows Server 2022 Benchmark v3.0.0 Level 1 baseline to local group policy (Windows Server 2022).

.DESCRIPTION
Applies "..\20240625 Windows Server 2022 v3 L1.PolicyRules" (CIS L1 Member Server + User) with LGPO.exe /p,
then the CIS advanced audit policy (ConfigFiles\CIS-WS2022-L1.audit.csv) with LGPO.exe /ac so that the audit
settings are written into the local GPO and survive gpupdate.
Run Apply-Exceptions.ps1 afterwards (exceptions), restart, then Audit-Baseline.ps1.

This tool is for Windows Server 2022 (build 20348). Use the Windows Server 2025 tool on Windows Server 2025.

Execute this script with one of these required command-line switches:
 -WSMember             - Windows Server, domain-joined member server
 -WSNonDomainJoined    - Windows Server, non-domain-joined

REQUIREMENTS:
* Elevated PowerShell. Execution policy must allow scripts, for example:
  Set-ExecutionPolicy -Scope Process RemoteSigned
* LGPO.exe must be in the Tools subdirectory or somewhere in the Path.
* Not supported on a domain controller.

.PARAMETER WSMember
Domain-joined member server.

.PARAMETER WSNonDomainJoined
Non-domain-joined server (also reverses the local-account restrictions for remote administration).

.PARAMETER SkipOSCheck
Run even if the OS is not Windows Server 2022 (not recommended; for testing only).

.PARAMETER Force
Run -WSMember even though this machine is not joined to a domain (not recommended: local accounts,
including Administrator, are then denied RDP and network logon).

.EXAMPLE
.\Baseline-LocalInstall.ps1 -WSMember
.\Apply-Exceptions.ps1
#>

param(
    [Parameter(Mandatory = $true, ParameterSetName = 'WSDJ')]
    [switch]
    $WSMember,

    [Parameter(Mandatory = $true, ParameterSetName = 'WSNonDJ')]
    [switch]
    $WSNonDomainJoined,

    [switch]
    $SkipOSCheck,

    [switch]
    $Force
)

$PolicyRules   = '..\20240625 Windows Server 2022 v3 L1.PolicyRules'
$AuditCsv      = 'ConfigFiles\CIS-WS2022-L1.audit.csv'
$ExpectedBuild = 20348
$ExpectedOS    = 'Windows Server 2022'

$os = Get-WmiObject Win32_OperatingSystem

### Do not allow this script to run on a domain controller.
if ($os.ProductType -eq 2)
{
    Write-Error "Execution of this local-policy script is not supported on domain controllers. Exiting."
    return
}

### This tool is for Windows Server 2022 only.
if (-not $SkipOSCheck -and ([int]$os.BuildNumber -ne $ExpectedBuild -or $os.ProductType -eq 1))
{
    Write-Error ("This tool is for {0} (build {1}). This machine is '{2}' build {3}. Use the tool of the matching Windows version. Exiting." -f $ExpectedOS, $ExpectedBuild, $os.Caption, $os.BuildNumber)
    return
}

### The domain mode must match the machine. -WSMember on a workgroup server denies RDP and network logon
### to every local account, including Administrator, so nobody can log on remotely.
$partOfDomain = [bool](Get-WmiObject Win32_ComputerSystem).PartOfDomain
if ($WSMember -and -not $partOfDomain -and -not $Force)
{
    Write-Error "This machine is not joined to a domain. -WSMember denies RDP and network logon to all local accounts (including Administrator). Use -WSNonDomainJoined, or add -Force if that is really intended. Exiting."
    return
}
if ($WSNonDomainJoined -and $partOfDomain)
{
    Write-Warning "This machine is joined to a domain; -WSMember is the usual choice. Continuing with -WSNonDomainJoined."
}

if ($WSMember) { $baselineLabel = "Windows Server 2022 - domain-joined - CIS Microsoft Windows Server 2022 Benchmark v3.0.0 Level 1" }
else           { $baselineLabel = "Windows Server 2022 - non-domain-joined - CIS Microsoft Windows Server 2022 Benchmark v3.0.0 Level 1" }

# Get location of this script
$rootDir = [System.IO.Path]::GetDirectoryName($MyInvocation.MyCommand.Path)

foreach ($f in @($PolicyRules, $AuditCsv))
{
    if (-not (Test-Path -LiteralPath (Join-Path $rootDir $f)))
    {
        Write-Error "MISSING FILE: $(Join-Path $rootDir $f)"
        return
    }
}

# Verify availability of LGPO.exe; if not in path, but in Tools subdirectory, add Tools subdirectory to the path.
$origPath = ""
if ($null -eq (Get-Command LGPO.exe -ErrorAction Ignore))
{
    if (Test-Path -Path $rootDir\Tools\LGPO.exe)
    {
        $origPath = $env:Path
        $env:Path = "$rootDir\Tools;" + $origPath
    }
    else
    {
        Write-Error "LGPO.exe must be in the Tools subdirectory ($rootDir\Tools) or somewhere in the Path."
        return
    }
}

################################################################################
# Preparatory...

$OutputEncodingPrevious = $OutputEncoding
$OutputEncoding = [System.Text.ASCIIEncoding]::Unicode

Push-Location $rootDir

$logfile = [System.IO.Path]::Combine($rootDir, "BaselineInstall-" + [datetime]::Now.ToString("yyyyMMdd-HHmm-ss") + ".log")
Write-Host "Logging to $logfile ..." -ForegroundColor Cyan
$MyInvocation.MyCommand.Name + ", " + [datetime]::Now.ToString() | Out-File -LiteralPath $logfile

$dline = "=================================================================================================="
$sline = "--------------------------------------------------------------------------------------------------"
function Log([string] $line) { $line | Out-File -LiteralPath $logfile -Append }
function LogA([string[]] $lines) { $lines | ForEach-Object { Log $_ } }
function ShowProgress([string] $line) { Write-Host $line -ForegroundColor Cyan }
function LogAndShowProgress([string] $line) { Log $line; ShowProgress $line }

# Run LGPO.exe with separate arguments (paths may contain spaces); stdout and stderr go to the log.
function RunLGPO([string[]] $lgpoArgs)
{
    ShowProgress ("Running LGPO.exe " + ($lgpoArgs -join ' '))
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    LogA (& LGPO.exe @lgpoArgs 2>&1 | ForEach-Object { "$_" })
    $ErrorActionPreference = $prev
}

LogAndShowProgress $sline
LogAndShowProgress $baselineLabel
LogAndShowProgress ("OS: {0} build {1}" -f $os.Caption, $os.BuildNumber)
LogAndShowProgress "Policy to be installed:"
LogAndShowProgress "`t$PolicyRules"
LogAndShowProgress "`t$AuditCsv"
LogAndShowProgress $dline
Log ""

################################################################################

LogAndShowProgress "Copy custom administrative templates..."
Copy-Item -Force ..\Templates\*.admx $env:windir\PolicyDefinitions
Copy-Item -Force ..\Templates\en-US\*.adml $env:windir\PolicyDefinitions\en-US
Log $dline

LogAndShowProgress "Configuring Client Side Extensions..."
RunLGPO @('/v', '/e', 'audit')
Log $dline

# Exception (same as the WS2025 tool): do not rename the Administrator / Guest accounts.
# Apply a temporary copy of the PolicyRules without the NewAdministratorName / NewGuestName lines.
$policyToApply = Join-Path $env:TEMP ('Baseline-CIS-WS2022-L1-' + [guid]::NewGuid().ToString('N') + '.PolicyRules')
$prLines = [System.IO.File]::ReadAllLines((Join-Path $rootDir $PolicyRules))
$prKept = @($prLines | Where-Object { $_ -notmatch '<LineItem>(NewAdministratorName|NewGuestName)=' })
[System.IO.File]::WriteAllLines($policyToApply, $prKept, (New-Object System.Text.UTF8Encoding($true)))
LogAndShowProgress ("Exception: account rename removed from the policy ({0} line(s))" -f ($prLines.Count - $prKept.Count))

Log $sline
LogAndShowProgress "Applying CIS WS2022 v3.0.0 L1 policy..."
Log $sline
RunLGPO @('/v', '/p', $policyToApply)
Remove-Item -LiteralPath $policyToApply -Force -ErrorAction SilentlyContinue
Log $dline

# /ac clears the existing advanced audit settings, applies the CSV and copies it into the local GPO.
LogAndShowProgress "Applying CIS advanced audit policy..."
RunLGPO @('/v', '/ac', $AuditCsv)
Log $dline

# For non-domain-joined, back out the local-account restrictions
if ($WSNonDomainJoined)
{
    LogAndShowProgress "Non-domain-joined: back out the local-account restrictions..."
    RunLGPO @('/v', '/s', 'ConfigFiles\DeltaForNonDomainJoined.inf', '/t', 'ConfigFiles\DeltaForNonDomainJoined.txt')
}

if ($origPath.Length -gt 0) { $env:Path = $origPath }
$OutputEncoding = $OutputEncodingPrevious
Pop-Location

################################################################################
Write-Host $dline
Write-Host "Done. Detailed logs are in this file:"
Write-Host $logfile
Write-Host "Next step: run Apply-Exceptions.ps1 (exceptions), restart, then Audit-Baseline.ps1."
Write-Host $dline
