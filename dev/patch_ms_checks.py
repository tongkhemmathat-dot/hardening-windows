"""Add the extra exception items (Automatic Updates, GP processing, SCHANNEL) to an MS-baseline
AuditChecks.json (WS2025, WS2019). Safe to run again: rows it added before are replaced.

usage: python dev/patch_ms_checks.py "Windows Server 2025/Tools/Baseline Script/Scripts/ConfigFiles/AuditChecks.json"
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extra_checks as bx

EXC = 'ข้อยกเว้น: Scripts/Apply-Exceptions.ps1'   # same prefix as the existing WS2025 notes

path = sys.argv[1]
d = json.load(open(path, encoding='utf-8-sig'))
checks = [c for c in d['checks'] if not c['id'].startswith(('EXC.2', 'EXC.3', 'EXC.4', 'EXC.5'))]

for c in checks:
    cc = c['c']
    if cc.get('t') in ('reg', 'regdel') and cc.get('hive') == 'HKLM':
        ov = bx.override(cc['key'], cc['val'], EXC, 'MS baseline')
        if ov:
            c['expected'], c['note'], c['c'] = ov

rows = [('EXC.5', 'Exception: Windows Update', bx.AU, 'Configure Automatic Updates  [NoAutoUpdate]', '1 (Disabled)',
         EXC + ' Configure Automatic Updates = Disabled (MS baseline ไม่ได้กำหนด)',
         bx.reg(bx.AU, 'NoAutoUpdate', 1))] + bx.extra_rows(EXC)
cnt = {}
for r in rows:
    cnt[r[0]] = cnt.get(r[0], 0) + 1
seen = {}
for rid, section, sub, name, exp, note, c in rows:
    if cnt[rid] > 1:
        seen[rid] = seen.get(rid, 0) + 1
        rid = '%s (%d)' % (rid, seen[rid])
    checks.append({'id': rid, 'section': section, 'sub': sub, 'name': name, 'expected': exp, 'note': note, 'c': c})

d['checks'] = checks
# keep the file's existing format: ASCII escapes, CRLF
open(path, 'w', encoding='utf-8-sig', newline='').write(json.dumps(d, ensure_ascii=True, indent=1).replace('\n', '\r\n'))
print('checks', len(checks))
