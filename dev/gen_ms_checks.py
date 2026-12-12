"""Build AuditChecks.json for a Microsoft Security Baseline tool (used for Windows Server 2019) from the
GPO backups of the baseline zip, then apply the same exceptions as the Windows Server 2025 tool.

usage: python dev/gen_ms_checks.py <GPOs dir> <baseline.xlsx> <LGPO.exe> <ref AuditChecks.json (WS2025)> <out.json> <label> [2019|2016]
  GPOs dir      GPOs folder of the Microsoft baseline zip
  baseline.xlsx Documentation\\MS Security Baseline ... .xlsx of the same zip (policy names)
  ref json      WS2025 AuditChecks.json: its exception rows (Note column) are copied
Then run dev/patch_ms_checks.py on the output to add the extra exception items.
"""
import json, os, re, subprocess, sys, xml.etree.ElementTree as ET
import openpyxl

gpo_root, xlsx, lgpo, ref_json, out_json, label = sys.argv[1:7]
profile = sys.argv[7] if len(sys.argv) > 7 else '2019'
lgpo = os.path.abspath(lgpo)

MEMBER_GPOS = {  # (GPO display name, report section)
 '2019': [
    ('MSFT Windows 10 1809 and Server 2019 - Domain Security', None),
    ('MSFT Windows Server 2019 - Member Server', None),
    ('MSFT Windows 10 1809 and Server 2019 - Defender Antivirus', 'Microsoft Defender Antivirus'),
    ('MSFT Windows 10 1809 and Server 2019 Member Server - Credential Guard', 'Virtualization Based Security / Credential Guard'),
    ('MSFT Internet Explorer 11 - Computer', 'Internet Explorer 11'),
    ('MSFT Internet Explorer 11 - User', 'Internet Explorer 11'),
 ],
 '2016': [
    ('SCM Windows 10 and Server 2016 - Domain Security', None),
    ('SCM Windows Server 2016 - Member Server Baseline - Computer', None),
    ('SCM Windows Server 2016 - Member Server Baseline - User', None),
    ('SCM Windows 10 and Server 2016 - Defender', 'Microsoft Defender Antivirus'),
    ('SCM Windows 10 and Server 2016 - Credential Guard', 'Virtualization Based Security / Credential Guard'),
    ('SCM Internet Explorer 11 - Computer', 'Internet Explorer 11'),
    ('SCM Internet Explorer 11 - User', 'Internet Explorer 11'),
 ],
}[profile]
SECTIONS = ['Security Settings', 'Security Options', 'User Rights Assignment', 'Advanced Audit Policy Configuration',
            'Administrative Templates (Computer)', 'Microsoft Defender Antivirus',
            'Virtualization Based Security / Credential Guard', 'Internet Explorer 11', 'Administrative Templates (User)']

SYS = {
    'MinimumPasswordAge': ('Minimum password age', 'Account Policies\\Password Policy'),
    'MaximumPasswordAge': ('Maximum password age', 'Account Policies\\Password Policy'),
    'MinimumPasswordLength': ('Minimum password length', 'Account Policies\\Password Policy'),
    'PasswordComplexity': ('Password must meet complexity requirements', 'Account Policies\\Password Policy'),
    'PasswordHistorySize': ('Enforce password history', 'Account Policies\\Password Policy'),
    'ClearTextPassword': ('Store passwords using reversible encryption', 'Account Policies\\Password Policy'),
    'LockoutBadCount': ('Account lockout threshold', 'Account Policies\\Account Lockout Policy'),
    'ResetLockoutCount': ('Reset account lockout counter after (minutes)', 'Account Policies\\Account Lockout Policy'),
    'LockoutDuration': ('Account lockout duration (minutes)', 'Account Policies\\Account Lockout Policy'),
    'AllowAdministratorLockout': ('Allow Administrator account lockout', 'Account Policies\\Account Lockout Policy'),
    'ForceLogoffWhenHourExpire': ('Network security: Force logoff when logon hours expire', 'Local Policies\\Security Options'),
    'LSAAnonymousNameLookup': ('Network access: Allow anonymous SID/Name translation', 'Local Policies\\Security Options'),
    'EnableGuestAccount': ('Accounts: Guest account status', 'Local Policies\\Security Options'),
}
BOOL_SYS = {'PasswordComplexity', 'ClearTextPassword', 'LSAAnonymousNameLookup', 'EnableGuestAccount',
            'ForceLogoffWhenHourExpire', 'AllowAdministratorLockout'}
PRIV = {
    'SeTrustedCredManAccessPrivilege': 'Access Credential Manager as a trusted caller',
    'SeNetworkLogonRight': 'Access this computer from the network', 'SeTcbPrivilege': 'Act as part of the operating system',
    'SeInteractiveLogonRight': 'Allow log on locally', 'SeRemoteInteractiveLogonRight': 'Allow log on through Remote Desktop Services',
    'SeBackupPrivilege': 'Back up files and directories', 'SeCreatePagefilePrivilege': 'Create a pagefile',
    'SeCreateTokenPrivilege': 'Create a token object', 'SeCreateGlobalPrivilege': 'Create global objects',
    'SeCreatePermanentPrivilege': 'Create permanent shared objects', 'SeDebugPrivilege': 'Debug programs',
    'SeDenyNetworkLogonRight': 'Deny access to this computer from the network',
    'SeDenyRemoteInteractiveLogonRight': 'Deny log on through Remote Desktop Services',
    'SeEnableDelegationPrivilege': 'Enable computer and user accounts to be trusted for delegation',
    'SeRemoteShutdownPrivilege': 'Force shutdown from a remote system', 'SeImpersonatePrivilege': 'Impersonate a client after authentication',
    'SeLoadDriverPrivilege': 'Load and unload device drivers', 'SeLockMemoryPrivilege': 'Lock pages in memory',
    'SeSecurityPrivilege': 'Manage auditing and security log', 'SeSystemEnvironmentPrivilege': 'Modify firmware environment values',
    'SeManageVolumePrivilege': 'Perform volume maintenance tasks', 'SeProfileSingleProcessPrivilege': 'Profile single process',
    'SeRestorePrivilege': 'Restore files and directories', 'SeTakeOwnershipPrivilege': 'Take ownership of files or other objects',
    'SeIncreaseBasePriorityPrivilege': 'Increase scheduling priority', 'SeAuditPrivilege': 'Generate security audits',
    'SeDenyInteractiveLogonRight': 'Deny log on locally', 'SeCreateSymbolicLinkPrivilege': 'Create symbolic links',
}
SIDN = {'S-1-5-32-544': 'Administrators', 'S-1-5-32-546': 'Guests', 'S-1-5-32-555': 'Remote Desktop Users',
        'S-1-5-11': 'Authenticated Users', 'S-1-5-19': 'LOCAL SERVICE', 'S-1-5-20': 'NETWORK SERVICE', 'S-1-5-6': 'SERVICE',
        'S-1-5-113': 'Local account', 'S-1-5-114': 'Local account and member of Administrators group'}
AUD = {0: 'No Auditing', 1: 'Success', 2: 'Failure', 3: 'Success and Failure'}

# ---------- policy names from the baseline workbook ----------
wb = openpyxl.load_workbook(xlsx, read_only=True)
names = {}  # (hive, key, value) lower -> (policy path, policy name)
# Column positions differ between baseline workbooks: locate them from the header row.
def cols(ws):
    h = [str(x or '').strip() for x in next(ws.iter_rows(max_row=1, values_only=True))]
    pc = h.index('Policy Path') if 'Policy Path' in h else None
    nc = next((h.index(x) for x in ('Policy Setting Name', 'Policy Name') if x in h), None)
    rc = next((h.index(x) for x in ('Registry Information', 'Registry Settings') if x in h), None)
    return pc, nc, rc
for ws in wb.worksheets:
    pc, nc, rc = cols(ws)
    if None in (pc, nc, rc): continue
    for r in ws.iter_rows(min_row=2, values_only=True):
        if len(r) <= max(pc, nc, rc): continue
        reg = str(r[rc] or '')
        for line in reg.splitlines():
            m = re.match(r'^(HKLM|HKCU)\\(.+)!(.+)$', line.strip())
            if m:
                names[(m.group(1), m.group(2).lower(), m.group(3).lower())] = (r[pc], r[nc])
        if ws.title == 'Security Template' and r[pc] and 'Security Options' in str(r[pc]):
            m = re.match(r'^(?:MACHINE\\)?(.+)\\([^\\]+)$', reg.strip())
            if m:
                names[('HKLM', m.group(1).lower(), m.group(2).lower())] = ('Local Policies\\Security Options', r[nc])

# ---------- GPO backups ----------
def gpo_dirs():
    out = {}
    for d in os.listdir(gpo_root):
        bx = os.path.join(gpo_root, d, 'Backup.xml')
        if os.path.isfile(bx):
            m = re.search(r'<DisplayName><!\[CDATA\[(.*?)\]\]>', open(bx, encoding='utf-8', errors='ignore').read())
            if m: out[m.group(1)] = os.path.join(gpo_root, d, 'DomainSysvol', 'GPO')
    return out


def parse_pol(path, scope):
    txt = subprocess.run([lgpo, '/parse', '/q', '/' + scope, path], capture_output=True, text=True).stdout
    lines = [l.rstrip('\r') for l in txt.splitlines()]
    i = 0
    while i < len(lines):
        if lines[i] in ('Computer', 'User') and i + 3 < len(lines):
            yield lines[i + 1], lines[i + 2], lines[i + 3]
            i += 4
        else:
            i += 1


def read_inf(path):
    raw = open(path, 'rb').read()
    s = raw.decode('utf-16') if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else raw.decode('utf-8', errors='ignore')
    sec, out = '', []
    for l in s.splitlines():
        l = l.strip()
        m = re.match(r'^\[(.+)\]$', l)
        if m: sec = m.group(1); continue
        if '=' in l and not l.startswith(';'):
            k, _, v = l.partition('=')
            out.append((sec, k.strip(), v.strip()))
    return out


rows = {s: [] for s in SECTIONS}
def add(section, sub, name, exp, c):
    rows[section].append({'section': section, 'sub': sub, 'name': name, 'expected': exp, 'note': '', 'c': c})

dirs = gpo_dirs()
seen = set()
for gname, gsec in MEMBER_GPOS:
    base = dirs[gname]
    inf = os.path.join(base, 'Machine', 'microsoft', 'windows nt', 'SecEdit', 'GptTmpl.inf')
    if os.path.isfile(inf):
        for sec, k, v in read_inf(inf):
            if sec == 'System Access' and k in SYS:
                exp = v.strip('"'); name, sub = SYS[k]
                disp = ('Enabled' if exp == '1' else 'Disabled') if k in BOOL_SYS else exp
                add('Security Settings', sub, name, disp, {'t': 'sys', 'key': k, 'exp': exp})
            elif sec == 'Privilege Rights':
                sids = [x.strip().lstrip('*') for x in v.split(',') if x.strip()]
                add('User Rights Assignment', 'Local Policies\\User Rights Assignment', PRIV.get(k, k),
                    ', '.join(SIDN.get(x, x) for x in sids) or 'No One (blank)', {'t': 'priv', 'key': k, 'exp': sids})
            elif sec == 'Registry Values':
                path, typ_val = k, v
                typ, _, val = typ_val.partition(',')
                key, _, vname = path.rpartition('\\')
                key = re.sub(r'^MACHINE\\', '', key)
                rt = {'4': 'REG_DWORD', '1': 'REG_SZ', '7': 'REG_MULTI_SZ', '3': 'REG_BINARY', '2': 'REG_EXPAND_SZ'}[typ]
                val = val.strip().strip('"')
                nm = names.get(('HKLM', key.lower(), vname.lower()))
                add('Security Options', 'Local Policies\\Security Options', f'{nm[1]}  [{vname}]' if nm else vname,
                    val if val != '' else '(empty)', {'t': 'reg', 'hive': 'HKLM', 'key': key, 'val': vname, 'rt': rt, 'exp': val})
    aud = os.path.join(base, 'Machine', 'microsoft', 'windows nt', 'Audit', 'audit.csv')
    if os.path.isfile(aud):
        for l in open(aud, encoding='utf-8-sig').read().splitlines()[1:]:
            f = l.split(',')
            if len(f) >= 7 and f[3].startswith('{'):
                s = int(f[6])
                add('Advanced Audit Policy Configuration', 'Audit Policies', f[2], AUD[s], {'t': 'audit', 'guid': f[3].lower(), 'exp': s})
    for scope, hive, folder in (('m', 'HKLM', 'Machine'), ('u', 'HKCU', 'User')):
        pol = os.path.join(base, folder, 'registry.pol')
        if not os.path.isfile(pol): continue
        for key, val, act in parse_pol(pol, scope):
            if val == '*' or act in ('CREATEKEY', 'DELETEALLVALUES', 'DELETEKEYS', 'CLEAR'): continue
            if key.lower().startswith('software\\policies\\microsoft\\windowsfirewall'): continue  # exception: firewall not managed
            ident = (hive, key.lower(), val.lower())
            if ident in seen: continue
            seen.add(ident)
            section = gsec or ('Administrative Templates (Computer)' if hive == 'HKLM' else 'Administrative Templates (User)')
            nm = names.get(ident)
            sub = nm[0] if nm else key
            name = f'{nm[1]}  [{val}]' if nm else val
            if act == 'DELETE':
                add(section, sub, name, 'Not Configured (ลบค่า)', {'t': 'regdel', 'hive': hive, 'key': key, 'val': val})
                continue
            typ, _, data = act.partition(':')
            rt = {'DWORD': 'REG_DWORD', 'SZ': 'REG_SZ', 'EXSZ': 'REG_EXPAND_SZ', 'MULTISZ': 'REG_MULTI_SZ', 'QWORD': 'REG_QWORD'}.get(typ)
            if rt is None: continue
            if rt == 'REG_MULTI_SZ': data = ','.join(x for x in data.split('\\0') if x)
            add(section, sub, name, data if data != '' else '(empty)', {'t': 'reg', 'hive': hive, 'key': key, 'val': val, 'rt': rt, 'exp': data})

# ---------- exceptions: copy the WS2025 exception rows (same Apply-Exceptions.ps1) ----------
def ident(c):
    c = c['c']
    if c['t'] in ('sys', 'priv'): return (c['t'], c['key'])
    if c['t'] == 'audit': return ('audit', c['guid'].lower())
    return ('reg', c.get('hive'), c['key'].lower(), c['val'].lower())

ref = [c for c in json.load(open(ref_json, encoding='utf-8-sig'))['checks'] if c['note'] and not c['id'].startswith('EXC.')]
for r in ref:
    hit = None
    for lst in rows.values():
        for c in lst:
            if ident(c) == ident(r): hit = c
    if r['c']['t'] == 'reg' and r['c']['key'].lower().startswith('software\\policies\\microsoft\\windows\\group policy\\{35378eac'):
        continue  # handled by patch_ms_checks.py (extra exception items)
    note = r['note']
    if hit:
        if hit['c']['t'] == 'sys' and hit['c']['key'] == 'MaximumPasswordAge':
            note = r['note'].split(' (')[0] + ' (MS baseline = %s)' % hit['c']['exp']
        elif hit['c']['t'] == 'sys':
            note = r['note'].split(' (')[0] + ' (MS baseline = %s)' % hit['c']['exp']
        hit.update({'expected': r['expected'], 'note': note, 'c': r['c']})
    else:
        sec = r['section'] if r['section'] in rows else 'Administrative Templates (Computer)'
        rows[sec].append({'section': sec, 'sub': r['sub'], 'name': r['name'], 'expected': r['expected'],
                          'note': r['note'], 'c': r['c']})

checks = []
for si, s in enumerate(SECTIONS, 1):
    for n, c in enumerate(rows[s], 1):
        checks.append(dict({'id': f'{si}.{n}'}, **c))
d = {'baseline': label, 'checks': checks}
open(out_json, 'w', encoding='utf-8-sig', newline='').write(json.dumps(d, ensure_ascii=True, indent=1).replace('\n', '\r\n'))
print('checks', len(checks), {s: len(v) for s, v in rows.items()})
