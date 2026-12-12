<#
.SYNOPSIS
Scans this Windows Server 2022 against the CIS Microsoft Windows Server 2022 Benchmark v3.0.0 Level 1 (Member Server)
with the exceptions and writes an HTML + CSV report.

.DESCRIPTION
Read-only: nothing on the server is changed.
Reads the effective settings (registry, secedit security policy / user rights, auditpol) and compares them with
ConfigFiles\AuditChecks.json (check IDs = CIS recommendation numbers).
Exceptions (same as Apply-Exceptions.ps1) are built into the expected values; the Note column marks them.
Domain-joined or not, Windows PowerShell 5.1 (32-bit or 64-bit). This tool is for Windows Server 2022: on another
Windows version the scan still runs but the report shows a warning (use the tool of that version).
Status: Pass / Fail / Error.   Pass rate = Pass / (Pass + Fail).
Windows Firewall is not scanned (not managed by this tool).
Settings are read from the machine, so run it AFTER the baseline was applied and the server was restarted
(or after gpupdate /force). Run it before applying the baseline to get the "before" picture.
Requires an elevated PowerShell. Exit code: 0 = no Fail, 1 = at least one Fail, 2 = could not run.

.PARAMETER OutDir
Folder for the reports (default: .\AuditReports next to this script).

.PARAMETER ChecksFile
Check definitions (default: ConfigFiles\AuditChecks.json next to this script).

.PARAMETER Open
Open the HTML report when finished.

.EXAMPLE
.\Audit-Baseline.ps1 -Open

#>
[CmdletBinding()]
param(
    [string]$OutDir,
    [string]$ChecksFile,
    [switch]$Open
)

$root = $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $root 'AuditReports' }
if (-not $ChecksFile) { $ChecksFile = Join-Path $root 'ConfigFiles\AuditChecks.json' }
$ExpectedBuild = 20348; $ExpectedOS = 'Windows Server 2022'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this script from an elevated PowerShell (Run as administrator).' -ForegroundColor Red; exit 2 }
# Always read the 64-bit registry view, also from a 32-bit PowerShell
$regView = if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Default }
if (-not (Test-Path -LiteralPath $ChecksFile)) { Write-Host "Check file not found: $ChecksFile" -ForegroundColor Red; exit 2 }

$def = Get-Content -LiteralPath $ChecksFile -Raw -Encoding UTF8 | ConvertFrom-Json
$checks = @($def.checks)
Write-Host ("Loaded {0} checks ({1})" -f $checks.Count, $def.baseline) -ForegroundColor Cyan

# ---------- collect machine state ----------
$tmp = Join-Path $env:TEMP ('audit-' + [guid]::NewGuid().ToString('N') + '.inf')
$sysSet = @{}
$privSet = @{}
try {
    & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
    if (-not (Test-Path -LiteralPath $tmp)) { throw 'secedit export failed' }
    $sect = ''
    foreach ($line in (Get-Content -LiteralPath $tmp -Encoding Unicode)) {
        if ($line -match '^\s*\[(.+)\]\s*$') { $sect = $Matches[1]; continue }
        if ($line -match '^\s*([^=;]+?)\s*=\s*(.*)$') {
            $k = $Matches[1]; $v = $Matches[2].Trim()
            if ($sect -eq 'System Access') { $sysSet[$k] = $v }
            elseif ($sect -eq 'Privilege Rights') { $privSet[$k] = $v }
        }
    }
}
catch { Write-Host ('Cannot read the security policy: ' + $_.Exception.Message) -ForegroundColor Red; exit 2 }
finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }

$auditNum = @{}
$auditTxt = @{}
try {
    $rows = & auditpol.exe /get /category:* /r | Where-Object { $_ -match ',' } |
        ConvertFrom-Csv -Header 'h1', 'h2', 'h3', 'h4', 'h5', 'h6' | Select-Object -Skip 1
    foreach ($r in $rows) {
        $n = 0
        if ($r.h5 -match 'Success') { $n += 1 }
        if ($r.h5 -match 'Failure') { $n += 2 }
        $g = ([string]$r.h4).ToLower()
        $auditNum[$g] = $n
        $auditTxt[$g] = [string]$r.h5
    }
}
catch { Write-Host ('Cannot read the audit policy: ' + $_.Exception.Message) -ForegroundColor Yellow }

$sidCache = @{}
function Resolve-SidName([string]$sid) {
    if ($sidCache.ContainsKey($sid)) { return $sidCache[$sid] }
    $n = $sid
    try { $n = (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value } catch { }
    $sidCache[$sid] = $n
    return $n
}
function ConvertTo-SidString([string]$entry) {
    $e = $entry.Trim()
    if ($e.StartsWith('*')) { return $e.Substring(1) }
    if ($e -match '^S-1-') { return $e }
    try { return (New-Object Security.Principal.NTAccount($e)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { return $e }
}
function Get-RegVal([string]$hive, [string]$key, [string]$name) {
    $h = if ($hive -eq 'HKCU') { [Microsoft.Win32.RegistryHive]::CurrentUser } else { [Microsoft.Win32.RegistryHive]::LocalMachine }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($h, $regView)
    $k = $base.OpenSubKey($key)
    if ($null -eq $k) { return @{ Exists = $false; Value = $null } }
    try {
        $v = $k.GetValue($name, $null)
        return @{ Exists = ($null -ne $v); Value = $v }
    }
    finally { $k.Close() }
}
function ToUInt([object]$x) {
    $n = [int64]$x
    if ($n -lt 0) { $n += 4294967296 }
    return $n
}

# ---------- evaluate ----------
$results = New-Object System.Collections.Generic.List[object]
foreach ($chk in $checks) {
    $c = $chk.c
    $status = 'Fail'
    $actual = ''
    $expShow = [string]$chk.expected
    try {
        if ($c.t -eq 'reg') {
            $r = Get-RegVal $c.hive $c.key $c.val
            if (-not $r.Exists) { $actual = '(not set)' }
            elseif ($c.rt -eq 'REG_DWORD') {
                $a = ToUInt $r.Value
                $actual = [string]$a
                if ($a -eq (ToUInt $c.exp)) { $status = 'Pass' }
            }
            elseif ($c.rt -eq 'REG_MULTI_SZ' -or $r.Value -is [array]) {
                # multi-string: compare the list (order kept), written as a,b,c
                $actual = (@($r.Value | Where-Object { $_ -ne '' }) -join ',')
                $want = (@(([string]$c.exp) -split ',' | Where-Object { $_ -ne '' }) -join ',')
                if ($actual -eq $want) { $status = 'Pass' }
                if ($actual -eq '') { $actual = '(empty)' }
            }
            else {
                $actual = [string]$r.Value
                if ($actual -eq [string]$c.exp) { $status = 'Pass' }
            }
        }
        elseif ($c.t -eq 'regdel') {
            $r = Get-RegVal $c.hive $c.key $c.val
            if ($r.Exists) { $actual = 'present: ' + [string]$r.Value } else { $actual = '(not set)'; $status = 'Pass' }
        }
        elseif ($c.t -eq 'sys') {
            if ($sysSet.ContainsKey($c.key)) {
                $actual = [string]$sysSet[$c.key]
                if ($actual -eq [string]$c.exp) { $status = 'Pass' }
            }
            else { $actual = '(not found in security policy)' }
        }
        elseif ($c.t -eq 'sysne') {
            # exception: must NOT be the baseline value (e.g. account not renamed to CISADMIN)
            if ($sysSet.ContainsKey($c.key)) {
                $actual = ([string]$sysSet[$c.key]).Trim('"')   # secedit writes names in quotes
                if ($actual -ne [string]$c.exp) { $status = 'Pass' }
            }
            else { $actual = '(not found in security policy)' }
        }
        elseif ($c.t -eq 'priv') {
            $expSids = @($c.exp | ForEach-Object { [string]$_ } | Where-Object { $_ })
            $actSids = @()
            if ($privSet.ContainsKey($c.key) -and $privSet[$c.key]) {
                $actSids = @($privSet[$c.key] -split ',' | Where-Object { $_.Trim() } | ForEach-Object { ConvertTo-SidString $_ })
            }
            $ea = (@($expSids | Sort-Object -Unique)) -join ';'
            $aa = (@($actSids | Sort-Object -Unique)) -join ';'
            if ($actSids.Count -eq 0) { $actual = 'No One (blank)' } else { $actual = (@($actSids | ForEach-Object { Resolve-SidName $_ })) -join ', ' }
            if ($ea -eq $aa) { $status = 'Pass' }
        }
        elseif ($c.t -eq 'audit') {
            $g = ([string]$c.guid).ToLower()
            if ($auditNum.ContainsKey($g)) {
                $actual = $auditTxt[$g]
                if ($auditNum[$g] -eq [int]$c.exp) { $status = 'Pass' }
            }
            else { $actual = '(not found)' }
        }
        else { $status = 'Manual'; $actual = '(check manually)' }
    }
    catch { $status = 'Error'; $actual = $_.Exception.Message }
    $note = [string]$chk.note
    if ($c.hive -eq 'HKCU') { $note = (($note + ' [HKCU = user running this scan]').Trim()) }
    $results.Add([pscustomobject]@{
            ID = [string]$chk.id; Section = [string]$chk.section; SubSection = [string]$chk.sub; Check = [string]$chk.name
            Expected = $expShow; Actual = $actual; Status = $status; Note = $note
        })
}

# ---------- summary ----------
$pass = @($results | Where-Object { $_.Status -eq 'Pass' }).Count
$fail = @($results | Where-Object { $_.Status -eq 'Fail' }).Count
$err = @($results | Where-Object { $_.Status -eq 'Error' }).Count
$man = @($results | Where-Object { $_.Status -eq 'Manual' }).Count
$den = $pass + $fail
$pct = if ($den -gt 0) { [math]::Round(100.0 * $pass / $den, 1) } else { 0 }

$os = Get-WmiObject Win32_OperatingSystem
$cs = Get-WmiObject Win32_ComputerSystem
$roleNote = switch ([int]$os.ProductType) { 1 { 'Workstation' } 2 { 'Domain Controller (checks are written for a Member Server)' } default { if ($cs.PartOfDomain) { 'Member Server' } else { 'Stand-alone Server (non-domain-joined)' } } }
$osWarn = ''
if ([int]$os.BuildNumber -ne $ExpectedBuild) { $osWarn = ('This check set is for {0} (build {1}); this machine is build {2}. Use the tool of the matching Windows version.' -f $ExpectedOS, $ExpectedBuild, $os.BuildNumber) }
$when = Get-Date
$stamp = $when.ToString('yyyyMMdd-HHmmss')
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$base = Join-Path $OutDir ("Audit-{0}-{1}" -f $env:COMPUTERNAME, $stamp)
$csvPath = $base + '.csv'
$htmlPath = $base + '.html'
$results | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8

# ---------- HTML ----------
function Enc($s) { [System.Net.WebUtility]::HtmlEncode([string]$s) }
$css = @'
:root{--bg:#fff;--fg:#1d2433;--mut:#5b6577;--line:#d9dee7;--card:#f5f7fa;--ok:#1a7f37;--bad:#c62828;--err:#b26a00;--okbg:#e6f4ea;--badbg:#fdecea;--errbg:#fff4e0}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--fg:#e6e9ef;--mut:#9aa4b5;--line:#2c333d;--card:#1c2128;--ok:#4cc26a;--bad:#ff7b72;--err:#e3a53f;--okbg:#10301b;--badbg:#3a1a18;--errbg:#33260c}}
body{margin:0;padding:24px 16px;background:var(--bg);color:var(--fg);font:14px/1.5 "Segoe UI",Tahoma,sans-serif}
.w{max-width:1200px;margin:0 auto}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.mut{color:var(--mut)}.cards{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:24px}.pass b{color:var(--ok)}.fail b{color:var(--bad)}.error b{color:var(--err)}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:var(--card);position:sticky;top:0}td.n{white-space:nowrap}.s{font-weight:600}
tr[data-s=Pass] .s{color:var(--ok)}tr[data-s=Fail]{background:var(--badbg)}tr[data-s=Fail] .s{color:var(--bad)}tr[data-s=Error]{background:var(--errbg)}tr[data-s=Error] .s{color:var(--err)}
.bar{display:flex;gap:10px;margin:8px 0}input,select{padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
code{word-break:break-all}@media (max-width:700px){th,td{padding:5px 4px;font-size:12px}}
'@
$js = @'
function f(){var s=document.getElementById('st').value,q=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('#t tbody tr').forEach(function(r){var ok=(s==='All'||r.getAttribute('data-s')===s)&&(r.textContent.toLowerCase().indexOf(q)>-1);r.style.display=ok?'':'none';});}
'@
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
[void]$sb.AppendLine('<title>Baseline Audit Report</title><style>' + $css + '</style></head><body><div class="w">')
[void]$sb.AppendLine('<h1>Security Baseline Audit Report</h1>')
[void]$sb.AppendLine('<div class="mut">' + (Enc $def.baseline) + '</div>')
[void]$sb.AppendLine(('<p class="mut">Computer: <b>{0}</b> &middot; OS: {1} ({2}) &middot; Role: {6} &middot; Domain/Workgroup: {3} &middot; Scanned: {4} by {5}</p>' -f (Enc $env:COMPUTERNAME), (Enc $os.Caption), (Enc $os.Version), (Enc $cs.Domain), $when.ToString('yyyy-MM-dd HH:mm'), (Enc ($env:USERDOMAIN + '\' + $env:USERNAME)), (Enc $roleNote)))
if ($osWarn) { [void]$sb.AppendLine('<p style="color:var(--bad);font-weight:600">WARNING: ' + (Enc $osWarn) + '</p>') }
[void]$sb.AppendLine(('<div class="cards"><div class="card"><span class="mut">Pass rate</span><b>{0}%</b></div><div class="card pass"><span class="mut">Pass</span><b>{1}</b></div><div class="card fail"><span class="mut">Fail</span><b>{2}</b></div><div class="card error"><span class="mut">Error</span><b>{3}</b></div><div class="card"><span class="mut">Total checks</span><b>{4}</b></div></div>' -f $pct, $pass, $fail, $err, $results.Count))
[void]$sb.AppendLine('<p class="mut">Pass rate = Pass / (Pass + Fail). Exceptions are already applied to the expected values (see Note). Windows Firewall is not scanned (not managed by this tool). HKCU checks show the user who ran the scan. Read-only scan; nothing was changed.</p>')
[void]$sb.AppendLine('<h2>Summary by section</h2><table><thead><tr><th>Section</th><th>Pass</th><th>Fail</th><th>Error</th><th>Total</th></tr></thead><tbody>')
foreach ($grp in ($results | Group-Object Section)) {
    $gp = @($grp.Group | Where-Object { $_.Status -eq 'Pass' }).Count
    $gf = @($grp.Group | Where-Object { $_.Status -eq 'Fail' }).Count
    $ge = @($grp.Group | Where-Object { $_.Status -eq 'Error' }).Count
    [void]$sb.AppendLine(('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>' -f (Enc $grp.Name), $gp, $gf, $ge, $grp.Count))
}
[void]$sb.AppendLine('</tbody></table><h2>Details</h2><div class="bar"><select id="st" onchange="f()"><option>All</option><option>Fail</option><option>Error</option><option>Pass</option></select><input id="q" placeholder="Search..." oninput="f()" size="30"></div>')
[void]$sb.AppendLine('<table id="t"><thead><tr><th>ID</th><th>Status</th><th>Check</th><th>Expected</th><th>Actual</th><th>Section</th><th>Note</th></tr></thead><tbody>')
foreach ($r in $results) {
    [void]$sb.AppendLine(('<tr data-s="{0}"><td class="n">{1}</td><td class="s">{0}</td><td>{2}</td><td><code>{3}</code></td><td><code>{4}</code></td><td>{5}</td><td>{6}</td></tr>' -f $r.Status, (Enc $r.ID), (Enc $r.Check), (Enc $r.Expected), (Enc $r.Actual), (Enc ($r.Section + ' / ' + $r.SubSection)), (Enc $r.Note)))
}
[void]$sb.AppendLine('</tbody></table></div><script>' + $js + '</script></body></html>')
[System.IO.File]::WriteAllText($htmlPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))

# ---------- console ----------
Write-Host ''
Write-Host ("Pass {0}  Fail {1}  Error {2}  Manual {3}   Pass rate {4}%" -f $pass, $fail, $err, $man, $pct) -ForegroundColor $(if ($fail -eq 0 -and $err -eq 0) { 'Green' } else { 'Yellow' })
foreach ($r in ($results | Where-Object { $_.Status -ne 'Pass' } | Select-Object -First 20)) {
    Write-Host ("  [{0}] {1} {2}  expected={3}  actual={4}" -f $r.Status, $r.ID, $r.Check, $r.Expected, $r.Actual) -ForegroundColor DarkYellow
}
if (($fail + $err) -gt 20) { Write-Host '  ... (see the report for the full list)' -ForegroundColor DarkYellow }
if ($osWarn) { Write-Host ('WARNING: ' + $osWarn) -ForegroundColor Red }
Write-Host "HTML report: $htmlPath" -ForegroundColor Cyan
Write-Host "CSV report : $csvPath" -ForegroundColor Cyan
if ($Open) { Start-Process $htmlPath }
if ($fail -gt 0) { exit 1 } else { exit 0 }
