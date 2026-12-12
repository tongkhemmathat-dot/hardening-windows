"""Build AuditChecks-CIS2022.json and CIS-WS2022-L1.audit.csv from the CIS WS2022 v3.0.0 L1 PolicyRules,
apply the exceptions (same as the WS2025 tool), and label each check with the CIS ID/title from the PDF text."""
import re, sys, os, json, xml.etree.ElementTree as ET
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extra_checks as bx

policy, pdftxt, out_json, out_csv = sys.argv[1:5]
root = ET.parse(policy).getroot()
txt = open(pdftxt, encoding='utf-8').read()

# ---------- CIS recommendations from PDF text ----------
lines = txt.splitlines()
recs = []  # (id, title, body)
head = re.compile(r'^(\d+(?:\.\d+)+)\s+\((L1|L2|NG|BL)\)\s+(.*)$')
i = 0
cur = None
while i < len(lines):
    l = lines[i].strip()
    m = head.match(l)
    if m and '.....' not in l:
        title = m.group(3)
        j = i
        while not re.search(r'\((Automated|Manual)\)', title) and j + 1 < len(lines) and j - i < 4:
            j += 1
            title += ' ' + lines[j].strip()
        if '.....' in title:
            i += 1; continue
        title = re.sub(r'\s*\((Automated|Manual)\).*$', '', title).strip()
        cur = {'id': m.group(1), 'level': m.group(2), 'title': f'({m.group(2)}) {title}', 'body': []}
        recs.append(cur)
        i = j + 1
        continue
    if cur is not None:
        cur['body'].append(lines[i])
    i += 1

regmap = {}
for r in recs:
    body = '\n'.join(r['body'])
    body = re.sub(r'<<<PAGE \d+>>>\s*\n\s*Page \d+\s*\n', '', body)
    for mm in re.finditer(r'(HKLM|HKEY_LOCAL_MACHINE|HKU|HKEY_USERS|HKCU)\\', body):
        seg = body[mm.start():mm.start() + 400]
        seg = seg.replace('\n', '')
        m2 = re.match(r'(HKLM|HKEY_LOCAL_MACHINE|HKU|HKEY_USERS|HKCU)\\(.+?):\s*([^\s]+)', seg)
        if not m2:
            continue
        key = m2.group(2).strip()
        key = re.sub(r'^\[?USER SID\]?\\', '', key, flags=re.I)
        k = (key.lower(), m2.group(3).strip().rstrip('.').lower())
        regmap.setdefault(k, r)

import json as _j, os as _o
msnames = {}
_ms = _o.environ.get('MSJSON')
if _ms:
    for c in _j.load(open(_ms, encoding='utf-8-sig'))['checks']:
        cc = c['c']
        if cc['t'] in ('reg', 'regdel'):
            nm = re.sub(r'\s+\[[^\]]*\]$', '', c['name']).strip()
            msnames[(cc['key'].lower(), cc['val'].lower())] = nm

def find_title(fragment):
    f = fragment.lower()
    for r in recs:
        if r['level'] != 'L1' or '(DC only)' in r['title']:
            continue
        if f in r['title'].lower():
            return r
    return None

# ---------- names ----------
SYS = {
    'MinimumPasswordAge': ('Minimum password age', 'Account Policies\\Password Policy'),
    'MaximumPasswordAge': ('Maximum password age', 'Account Policies\\Password Policy'),
    'MinimumPasswordLength': ('Minimum password length', 'Account Policies\\Password Policy'),
    'PasswordComplexity': ('Password must meet complexity requirements', 'Account Policies\\Password Policy'),
    'PasswordHistorySize': ('Enforce password history', 'Account Policies\\Password Policy'),
    'ClearTextPassword': ('Store passwords using reversible encryption', 'Account Policies\\Password Policy'),
    'LockoutBadCount': ('Account lockout threshold', 'Account Policies\\Account Lockout Policy'),
    'ResetLockoutCount': ('Reset account lockout counter after', 'Account Policies\\Account Lockout Policy'),
    'LockoutDuration': ('Account lockout duration', 'Account Policies\\Account Lockout Policy'),
    'AllowAdministratorLockout': ('Allow Administrator account lockout', 'Account Policies\\Account Lockout Policy'),
    'ForceLogoffWhenHourExpire': ('Network security: Force logoff when logon hours expire', 'Local Policies\\Security Options'),
    'NewAdministratorName': ('Accounts: Rename administrator account', 'Local Policies\\Security Options'),
    'NewGuestName': ('Accounts: Rename guest account', 'Local Policies\\Security Options'),
    'LSAAnonymousNameLookup': ('Network access: Allow anonymous SID/Name translation', 'Local Policies\\Security Options'),
    'EnableGuestAccount': ('Accounts: Guest account status', 'Local Policies\\Security Options'),
}
PRIV = {
    'SeTrustedCredManAccessPrivilege': 'Access Credential Manager as a trusted caller',
    'SeNetworkLogonRight': 'Access this computer from the network',
    'SeTcbPrivilege': 'Act as part of the operating system',
    'SeIncreaseQuotaPrivilege': 'Adjust memory quotas for a process',
    'SeInteractiveLogonRight': 'Allow log on locally',
    'SeRemoteInteractiveLogonRight': 'Allow log on through Remote Desktop Services',
    'SeBackupPrivilege': 'Back up files and directories',
    'SeSystemtimePrivilege': 'Change the system time',
    'SeTimeZonePrivilege': 'Change the time zone',
    'SeCreatePagefilePrivilege': 'Create a pagefile',
    'SeCreateTokenPrivilege': 'Create a token object',
    'SeCreateGlobalPrivilege': 'Create global objects',
    'SeCreatePermanentPrivilege': 'Create permanent shared objects',
    'SeCreateSymbolicLinkPrivilege': 'Create symbolic links',
    'SeDebugPrivilege': 'Debug programs',
    'SeDenyNetworkLogonRight': 'Deny access to this computer from the network',
    'SeDenyBatchLogonRight': 'Deny log on as a batch job',
    'SeDenyServiceLogonRight': 'Deny log on as a service',
    'SeDenyInteractiveLogonRight': 'Deny log on locally',
    'SeDenyRemoteInteractiveLogonRight': 'Deny log on through Remote Desktop Services',
    'SeEnableDelegationPrivilege': 'Enable computer and user accounts to be trusted for delegation',
    'SeRemoteShutdownPrivilege': 'Force shutdown from a remote system',
    'SeAuditPrivilege': 'Generate security audits',
    'SeImpersonatePrivilege': 'Impersonate a client after authentication',
    'SeIncreaseBasePriorityPrivilege': 'Increase scheduling priority',
    'SeLoadDriverPrivilege': 'Load and unload device drivers',
    'SeLockMemoryPrivilege': 'Lock pages in memory',
    'SeSecurityPrivilege': 'Manage auditing and security log',
    'SeRelabelPrivilege': 'Modify an object label',
    'SeSystemEnvironmentPrivilege': 'Modify firmware environment values',
    'SeManageVolumePrivilege': 'Perform volume maintenance tasks',
    'SeProfileSingleProcessPrivilege': 'Profile single process',
    'SeSystemProfilePrivilege': 'Profile system performance',
    'SeAssignPrimaryTokenPrivilege': 'Replace a process level token',
    'SeRestorePrivilege': 'Restore files and directories',
    'SeShutdownPrivilege': 'Shut down the system',
    'SeTakeOwnershipPrivilege': 'Take ownership of files or other objects',
}
SIDN = {
    'S-1-5-32-544': 'Administrators', 'S-1-5-32-545': 'Users', 'S-1-5-32-546': 'Guests', 'S-1-5-32-555': 'Remote Desktop Users',
    'S-1-5-11': 'Authenticated Users', 'S-1-5-19': 'LOCAL SERVICE', 'S-1-5-20': 'NETWORK SERVICE',
    'S-1-5-6': 'SERVICE', 'S-1-5-113': 'Local account', 'S-1-5-114': 'Local account and member of Administrators group',
    'S-1-5-90-0': 'Window Manager\\Window Manager Group',
    'S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420': 'NT SERVICE\\WdiServiceHost',
}
AUD = {0: 'No Auditing', 1: 'Success', 2: 'Failure', 3: 'Success and Failure'}

EXC = 'ข้อยกเว้น: Scripts\\Apply-Exceptions.ps1'
BANNER_TEXT = 'Access is restricted to authorized users only. Unauthorized access is a violation of criminal laws.'
exc_sys = {
    'MaximumPasswordAge': ('-1', 'Never expires (-1 / Unlimited)', EXC + ' (CIS = 365)'),
    'LockoutDuration': ('30', '30', EXC + ' (CIS = 15)'),
    'ResetLockoutCount': ('30', '30', EXC + ' (CIS = 15)'),
}
exc_rename = ('NewAdministratorName', 'NewGuestName')
exc_priv = {
    'SeDenyNetworkLogonRight': EXC + ' ให้ local account login ได้ (CIS = Guests, Local account and member of Administrators group)',
    'SeDenyRemoteInteractiveLogonRight': EXC + ' ให้ local account login ได้ (CIS = Guests, Local account)',
    'SeTimeZonePrivilege': EXC + ' ให้เปลี่ยน time zone จากหน้า Settings ได้ (CIS = Administrators, LOCAL SERVICE)',
}
exc_priv_sids = {  # default: Guests only
    'SeTimeZonePrivilege': ['S-1-5-19', 'S-1-5-32-544', 'S-1-5-32-545'],
}

def lookup(key, vn):
    r = regmap.get((key.lower(), vn.lower()))
    if r: return r
    nm = msnames.get((key.lower(), vn.lower()))
    if nm:
        r = find_title("'" + nm + "'") or find_title(nm)
        if r: return r
    r = find_title('(' + vn + ')')
    if r: return r
    return None

checks = []
used = set()
def rec_for(r, fallback_name):
    if r is None:
        return None, fallback_name
    return r['id'], r['title']

def add(rid, section, sub, name, expected, note, c, order):
    checks.append({'id': rid, 'section': section, 'sub': sub, 'name': name, 'expected': expected,
                   'note': note, 'c': c, '_o': order})

def idkey(s):
    return [int(x) if x.isdigit() else 0 for x in re.split(r'\.', s)]

seq = 0
def nid():
    global seq; seq += 1; return 'X.%d' % seq

# --- security template ---
for e in root.iter('SecurityTemplate'):
    sec = e.get('Section'); li = e.findtext('LineItem')
    k, _, v = li.partition('=')
    if sec == 'System Access':
        name, sub = SYS[k]
        r = find_title("'" + name)
        exp = v.strip().strip('"'); disp = exp; note = ''
        c = {'t': 'sys', 'key': k, 'exp': exp}
        if k in exc_rename:
            # exception: account not renamed. Baseline-LocalInstall.ps1 drops this line from the PolicyRules;
            # the audit passes when the name is not the CIS name.
            c = {'t': 'sysne', 'key': k, 'exp': exp}
            disp = 'ไม่เปลี่ยนชื่อ (not ' + exp + ')'
            note = 'ข้อยกเว้น: ไม่เปลี่ยนชื่อบัญชี (Baseline-LocalInstall.ps1 ไม่ใช้ค่านี้, CIS = ' + exp + ')'
        elif k in exc_sys:
            exp, disp, note = exc_sys[k]
            c = {'t': 'sys', 'key': k, 'exp': exp}
        elif k in ('PasswordComplexity', 'ClearTextPassword', 'LSAAnonymousNameLookup', 'EnableGuestAccount',
                   'ForceLogoffWhenHourExpire', 'AllowAdministratorLockout'):
            disp = 'Enabled' if exp == '1' else 'Disabled'
        rid, title = rec_for(r, name)
        add(rid or nid(), 'Account Policies' if sub.startswith('Account') else 'Security Options', sub, title, disp, note,
            c, rid)
    elif sec == 'Privilege Rights':
        name = PRIV[k]
        r = find_title("'" + name + "'")
        sids = [s.strip().lstrip('*') for s in v.split(',') if s.strip()]
        note = ''
        if k in exc_priv:
            sids = exc_priv_sids.get(k, ['S-1-5-32-546']); note = exc_priv[k]
        disp = ', '.join(SIDN.get(s, s) for s in sids) or 'No One (blank)'
        rid, title = rec_for(r, name)
        add(rid or nid(), 'User Rights Assignment', 'Local Policies\\User Rights Assignment', title, disp, note,
            {'t': 'priv', 'key': k, 'exp': sids}, rid)
    elif sec == 'Registry Values':
        path, _, data = li.partition('=')
        typ, _, val = data.partition(',')
        key, _, vname = path.rpartition('\\')
        key = re.sub(r'^MACHINE\\', '', key)
        r = lookup(key, vname)
        rt = {'4': 'REG_DWORD', '1': 'REG_SZ', '7': 'REG_MULTI_SZ', '3': 'REG_BINARY'}[typ]
        val = val.strip()
        if rt == 'REG_SZ':
            val = val.strip('"')
        note = ''
        if vname == 'LegalNoticeCaption':
            val = 'Warning!!!'; note = EXC + ' (ข้อความมาตรฐาน)'
        if vname == 'LegalNoticeText':
            val = BANNER_TEXT; rt = 'REG_SZ'; note = EXC + ' (ข้อความมาตรฐาน)'
        rid, title = rec_for(r, vname)
        add(rid or nid(), 'Security Options', 'Local Policies\\Security Options', f'{title}  [{vname}]', val if val != '' else '(empty)', note,
            {'t': 'reg', 'hive': 'HKLM', 'key': key, 'val': vname, 'rt': rt, 'exp': val}, rid)

# --- audit ---
aud_rows = []
kernel = '{0cce921f-69ae-11d9-bed3-505054503030}'
for e in root.iter('AuditSubcategory'):
    g = e.findtext('GUID').lower(); n = e.findtext('Name'); s = int(e.findtext('Setting'))
    aud_rows.append((n, g, s))
if not any(g == kernel for _, g, _ in aud_rows):
    pass  # kernel object handled below as an exception
for n, g, s in aud_rows:
    r = find_title("'" + n + "'")
    rid, title = rec_for(r, n)
    add(rid or nid(), 'Advanced Audit Policy Configuration', 'Audit Policies', title, AUD[s], '',
        {'t': 'audit', 'guid': g, 'exp': s}, rid)
add('EXC.1', 'Advanced Audit Policy Configuration', 'Audit Policies', 'Audit Kernel Object', 'Success and Failure',
    EXC + ' (CIS L1 ไม่ได้กำหนด)', {'t': 'audit', 'guid': kernel, 'exp': 3}, '17.6.99')

# --- administrative templates ---
lastrec = {}
for e in list(root):
    if e.tag not in ('ComputerConfig', 'UserConfig'):
        continue
    key = e.findtext('Key'); vn = e.findtext('Value'); rt = e.findtext('RegType'); data = e.findtext('RegData') or ''
    if vn.startswith('**') or vn == '':
        continue  # delete markers for sub-options, not separate recommendations
    if key.lower().startswith('software\\policies\\microsoft\\windowsfirewall'):
        continue  # exception: Windows Firewall not managed / not scanned
    hive = 'HKLM' if e.tag == 'ComputerConfig' else 'HKCU'
    r = lookup(key, vn) or lookup(key.replace('Wow6432Node\\', ''), vn) or lastrec.get(key.lower())
    if r: lastrec[key.lower()] = r
    rid, title = rec_for(r, vn)
    if hive == 'HKLM' and key.lower() == 'software\\policies\\microsoft\\windows nt\\terminal services' and vn.lower() == 'fdisablecdm':
        add(rid or nid(), 'Administrative Templates (Computer)', key, f'{title}  [{vn}]', 'Not Configured (ลบค่า)',
            EXC + ' (อนุญาต copy ไฟล์ผ่าน RDP; CIS = 1)', {'t': 'regdel', 'hive': hive, 'key': key, 'val': vn}, rid)
        continue
    ov = bx.override(key, vn, EXC, 'CIS') if hive == 'HKLM' else None
    if ov:
        add(rid or nid(), 'Administrative Templates (Computer)', key, f'{title}  [{vn}]', ov[0], ov[1], ov[2], rid)
        continue
    exp = data
    add(rid or nid(), 'Administrative Templates (%s)' % ('Computer' if hive == 'HKLM' else 'User'), key,
        f'{title}  [{vn}]', exp if exp != '' else '(empty)', '',
        {'t': 'reg', 'hive': hive, 'key': key, 'val': vn, 'rt': rt, 'exp': exp}, rid)

# extra exception items that are not CIS recommendations (Group Policy refresh, SCHANNEL)
for rid, section, sub, name, exp, note, c in bx.extra_rows(EXC):
    add(rid, section, sub, name, exp, note, c, '99.' + rid.split('.')[1])

# order by CIS id
def sortkey(c):
    o = c['_o']
    return (0, idkey(o)) if o else (1, [seq])
checks.sort(key=sortkey)
# de-duplicate ids (several registry values can belong to one CIS recommendation)
cnt = {}
for c in checks:
    cnt[c['id']] = cnt.get(c['id'], 0) + 1
seen = {}
for c in checks:
    if cnt[c['id']] > 1:
        seen[c['id']] = seen.get(c['id'], 0) + 1
        c['id'] = '%s (%d)' % (c['id'], seen[c['id']])
    del c['_o']

json.dump({'baseline': 'CIS Microsoft Windows Server 2022 Benchmark v3.0.0 - Level 1 Member Server + exceptions (Windows Server 2022 tool)',
           'checks': checks}, open(out_json, 'w', encoding='utf-8-sig'), ensure_ascii=False, indent=1)

with open(out_csv, 'w', encoding='ascii', newline='\r\n') as f:
    f.write('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\n')
    for n, g, s in aud_rows:
        f.write(f',System,{n},{g},{AUD[s]},,{s}\n')

unm = [c for c in checks if c['id'].startswith('X.')]
print('checks', len(checks), 'unmapped', len(unm))
for c in unm:
    print('  ', c['name'], c['c'].get('key'))
