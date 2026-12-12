# Shared helper functions for Backup-BeforeBaseline.ps1 and Rollback-Baseline.ps1
# (dot-sourced; do not run directly). ASCII only on purpose (Windows PowerShell 5.1).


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

# CIS WS2022 v3.0.0 L1 policy applied by Baseline-LocalInstall.ps1
$Script:CisPolicyRules = '..\20240625 Windows Server 2022 v3 L1.PolicyRules'

# Returns objects { Path; Name } for every machine registry value that the baseline
# (CIS WS2022 L1 PolicyRules) and the exception file will write.
function Get-BaselineRegistryTargets {
    param([string]$ScriptRoot, [string]$LgpoExe)
    $targets = @{}

    # CIS PolicyRules (XML): ComputerConfig registry values + security template [Registry Values]
    $cis = Join-Path $ScriptRoot $Script:CisPolicyRules
    if (Test-Path -LiteralPath $cis) {
        $x = [xml](Get-Content -LiteralPath $cis -Raw -Encoding UTF8)
        foreach ($e in $x.PolicyRules.ComputerConfig) {
            $val = [string]$e.Value
            if ([string]::IsNullOrEmpty($val) -or $val.StartsWith('**delvals')) { continue }
            if ($val.StartsWith('**del.')) { $val = $val.Substring(6) }
            $p = 'HKLM:\' + [string]$e.Key
            $targets["$p|$val"] = [pscustomobject]@{ Path = $p; Name = $val }
        }
        foreach ($e in $x.PolicyRules.SecurityTemplate) {
            if ($e.Section -eq 'Registry Values' -and ([string]$e.LineItem) -match '^(MACHINE\\.+)\\([^\\=]+)=') {
                $p = ConvertTo-PsRegPath $Matches[1]
                $targets["$p|$($Matches[2])"] = [pscustomobject]@{ Path = $p; Name = $Matches[2] }
            }
        }
    } else {
        throw "CIS PolicyRules not found: $cis"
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
