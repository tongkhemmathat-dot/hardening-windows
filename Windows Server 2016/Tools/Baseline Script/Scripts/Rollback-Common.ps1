# Shared helper functions for Backup-BeforeBaseline.ps1 and Rollback-Baseline.ps1
# (dot-sourced; do not run directly). ASCII only on purpose (Windows PowerShell 5.1).

# GPOs applied by Baseline-LocalInstall.ps1 -WSMember / -WSNonDomainJoined
$Script:MemberGpoNames = @(
    'SCM Internet Explorer 11 - Computer',
    'SCM Internet Explorer 11 - User',
    'SCM Windows 10 and Server 2016 - Domain Security',
    'SCM Windows 10 and Server 2016 - Defender',
    'SCM Windows 10 and Server 2016 - Credential Guard',
    'SCM Windows Server 2016 - Member Server Baseline - Computer',
    'SCM Windows Server 2016 - Member Server Baseline - User'
)

function Test-IsAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-Lgpo {
    param([string]$ScriptRoot)
    if (Get-Command LGPO.exe -ErrorAction Ignore) { return (Get-Command LGPO.exe).Source }
    $c = Join-Path $ScriptRoot 'Tools\LGPO.exe'
    if (Test-Path $c) { return $c }
    throw "LGPO.exe not found. Put it in $ScriptRoot\Tools or in PATH."
}

function ConvertTo-PsRegPath {
    param([string]$Key)   # e.g. MACHINE\System\... or SOFTWARE\Policies\...
    $k = $Key -replace '^MACHINE\\', ''
    return 'HKLM:\' + $k
}

# Returns objects { Path; Name } for every machine registry value that the baseline
# (member-server GPO set) and the exception file will write.
# Map GPO display name -> backup folder GUID (reads GPOs\{GUID}\Backup.xml; no extra script needed)
function Get-GpoNameMap([string]$GpoRoot) {
    $map = @{}
    foreach ($d in (Get-ChildItem -LiteralPath $GpoRoot -Directory)) {
        $bx = Join-Path $d.FullName 'Backup.xml'
        if (-not (Test-Path -LiteralPath $bx)) { continue }
        $dn = ([xml](Get-Content -LiteralPath $bx -Raw)).GroupPolicyBackupScheme.GroupPolicyObject.GroupPolicyCoreSettings.DisplayName
        if ($dn -isnot [string]) { $dn = $dn.InnerText }
        if ($dn) { $map[$dn.Trim()] = $d.Name }
    }
    return $map
}

function Get-BaselineRegistryTargets {
    param([string]$ScriptRoot, [string]$LgpoExe)
    $gpoRoot = Join-Path $ScriptRoot '..\GPOs'
    $map = Get-GpoNameMap $gpoRoot
    $targets = @{}

    foreach ($name in $Script:MemberGpoNames) {
        $guid = $map[$name]
        if (-not $guid) { throw "GPO not found in GPOs folder: $name" }
        $base = Join-Path $gpoRoot ($guid + '\DomainSysvol\GPO\Machine')

        # registry.pol (administrative templates / policy keys)
        $pol = Join-Path $base 'registry.pol'
        if (Test-Path $pol) {
            $lines = & $LgpoExe /parse /q /m $pol 2>$null
            $i = 0
            while ($i -lt $lines.Count) {
                $l = $lines[$i]
                if ($l -match '^\s*;' -or [string]::IsNullOrWhiteSpace($l)) { $i++; continue }
                if ($l -eq 'Computer' -and ($i + 3) -lt $lines.Count) {
                    $key = $lines[$i + 1]; $val = $lines[$i + 2]; $act = $lines[$i + 3]
                    $i += 4
                    if ($val -eq '*' -or $act -in @('CREATEKEY', 'DELETEALLVALUES', 'CLEAR', 'DELETEKEYS')) { continue }
                    if ($val -like '**del.*') { $val = $val.Substring(6) }
                    $p = 'HKLM:\' + $key
                    $targets["$p|$val"] = [pscustomobject]@{ Path = $p; Name = $val }
                    continue
                }
                $i++
            }
        }

        # GptTmpl.inf [Registry Values] (security options)
        $inf = Join-Path $base 'microsoft\windows nt\SecEdit\GptTmpl.inf'
        if (Test-Path $inf) {
            $sec = ''
            foreach ($l in (Get-Content $inf)) {
                if ($l -match '^\[(.+)\]\s*$') { $sec = $Matches[1]; continue }
                if ($sec -eq 'Registry Values' -and $l -match '^(MACHINE\\.+)\\([^\\=]+)=') {
                    $p = ConvertTo-PsRegPath $Matches[1]
                    $targets["$p|$($Matches[2])"] = [pscustomobject]@{ Path = $p; Name = $Matches[2] }
                }
            }
        }
    }

    # Exception file (logon banner)
    $exc = Join-Path $ScriptRoot 'ConfigFiles\DeltaForExceptions.inf'
    if (Test-Path $exc) {
        $sec = ''
        foreach ($l in (Get-Content $exc)) {
            if ($l -match '^\[(.+)\]\s*$') { $sec = $Matches[1]; continue }
            if ($sec -eq 'Registry Values' -and $l -match '^(MACHINE\\.+)\\([^\\=]+)=') {
                $p = ConvertTo-PsRegPath $Matches[1]
                $targets["$p|$($Matches[2])"] = [pscustomobject]@{ Path = $p; Name = $Matches[2] }
            }
        }
    }
    # Exception LGPO text file (Automatic Updates, GP processing, SCHANNEL, ...)
    $excTxt = Join-Path $ScriptRoot 'ConfigFiles\DeltaForExceptions.txt'
    if (Test-Path $excTxt) {
        $lines = @(Get-Content $excTxt | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith(';') })
        $i = 0
        while ($i -lt $lines.Count) {
            if ($lines[$i] -eq 'Computer' -and ($i + 3) -lt $lines.Count) {
                $key = $lines[$i + 1]; $val = $lines[$i + 2]; $act = $lines[$i + 3]
                $i += 4
                if ($val -eq '*' -or $act -in @('CREATEKEY', 'DELETEALLVALUES', 'CLEAR', 'DELETEKEYS')) { continue }
                $p = 'HKLM:\' + $key
                $targets["$p|$val"] = [pscustomobject]@{ Path = $p; Name = $val }
                continue
            }
            $i++
        }
    }
    return $targets.Values
}

function Get-RegistrySnapshot {
    param($Targets)
    $out = @()
    foreach ($t in $Targets) {
        $e = [ordered]@{ Path = $t.Path; Name = $t.Name; Exists = $false; Kind = $null; Value = $null }
        try {
            if (Test-Path -LiteralPath $t.Path) {
                $item = Get-Item -LiteralPath $t.Path
                if ($item.GetValueNames() -contains $t.Name) {
                    $e.Exists = $true
                    $e.Kind = $item.GetValueKind($t.Name).ToString()
                    $v = $item.GetValue($t.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($v -is [byte[]]) { $v = ($v | ForEach-Object { $_.ToString('x2') }) -join ',' }
                    $e.Value = $v
                }
            }
        } catch { }
        $out += [pscustomobject]$e
    }
    return $out
}

function Restore-RegistrySnapshot {
    param($Snapshot)
    foreach ($s in $Snapshot) {
        try {
            if ($s.Exists) {
                if (-not (Test-Path -LiteralPath $s.Path)) { [void][Microsoft.Win32.Registry]::LocalMachine.CreateSubKey(($s.Path -replace '^HKLM:\\', '')) }   # .NET: keeps '/' in key names (SCHANNEL)
                $val = $s.Value
                switch ($s.Kind) {
                    'DWord'        { $val = [int]$val; $type = 'DWord' }
                    'QWord'        { $val = [long]$val; $type = 'QWord' }
                    'MultiString'  { $val = [string[]]@($val); $type = 'MultiString' }
                    'ExpandString' { $type = 'ExpandString' }
                    'Binary'       { $val = [byte[]]@(($val -split ',') | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) }); $type = 'Binary' }
                    default        { $type = 'String' }
                }
                New-ItemProperty -LiteralPath $s.Path -Name $s.Name -Value $val -PropertyType $type -Force | Out-Null
            }
            elseif (Test-Path -LiteralPath $s.Path) {
                Remove-ItemProperty -LiteralPath $s.Path -Name $s.Name -ErrorAction SilentlyContinue
            }
        } catch {
            Write-Warning ("Could not restore {0} : {1} ({2})" -f $s.Path, $s.Name, $_.Exception.Message)
        }
    }
}
