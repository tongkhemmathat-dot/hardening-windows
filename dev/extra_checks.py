"""Audit rows for the extra exception items (Automatic Updates, Group Policy processing, SCHANNEL).

Used by gen_cis_checks.py (WS2022) and by patch_2025_checks.py (WS2025) so both tools check the same values.
Keep in step with Scripts/ConfigFiles/DeltaForExceptions.txt of both tools.
"""

AU = 'Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU'
GP_REG = 'Software\\Policies\\Microsoft\\Windows\\Group Policy\\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'
GP_SYS = 'Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'
SCH = 'SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\'

# values that the exception deletes (Not Configured): (key, value name)
DELETED_AU = ['AUOptions', 'ScheduledInstallDay', 'ScheduledInstallTime', 'ScheduledInstallEveryWeek']
DELETED_GP = ['NoBackgroundPolicy', 'NoGPOListChanges']

PROTOCOLS_OFF = ['SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1']
CIPHERS = [('NULL', 0), ('DES 56/56', 0), ('RC4 40/128', 0), ('RC4 56/128', 0), ('RC4 64/128', 0),
           ('RC4 128/128', 0), ('AES 256/256', 1)]


def reg(key, val, exp):
    return {'t': 'reg', 'hive': 'HKLM', 'key': key, 'val': val, 'rt': 'REG_DWORD', 'exp': str(exp)}


def regdel(key, val):
    return {'t': 'regdel', 'hive': 'HKLM', 'key': key, 'val': val}


def extra_rows(exc):
    """Rows that exist in neither baseline as such: (id, section, sub, name, expected, note, c)."""
    rows = []
    rows.append(('EXC.2', 'Exception: Group Policy', 'Administrative Templates\\System\\Group Policy',
                 "Turn off background refresh of Group Policy  [DisableBkGndGroupPolicy]", 'Not Configured (ลบค่า)',
                 exc + ' (Group Policy)', regdel(GP_SYS, 'DisableBkGndGroupPolicy')))
    for p in PROTOCOLS_OFF:
        for side in ('Server', 'Client'):
            k = SCH + 'Protocols\\' + p + '\\' + side
            rows.append(('EXC.3', 'Exception: SCHANNEL', k, f'{p} {side} disabled  [Enabled]', '0',
                         exc + ' (SCHANNEL)', reg(k, 'Enabled', 0)))
            rows.append(('EXC.3', 'Exception: SCHANNEL', k, f'{p} {side} disabled  [DisabledByDefault]', '1',
                         exc + ' (SCHANNEL)', reg(k, 'DisabledByDefault', 1)))
    k = SCH + 'Protocols\\TLS 1.2\\Server'
    rows.append(('EXC.3', 'Exception: SCHANNEL', k, 'TLS 1.2 Server enabled  [Enabled]', '1',
                 exc + ' (SCHANNEL)', reg(k, 'Enabled', 1)))
    rows.append(('EXC.3', 'Exception: SCHANNEL', k, 'TLS 1.2 Server enabled  [DisabledByDefault]', '0',
                 exc + ' (SCHANNEL)', reg(k, 'DisabledByDefault', 0)))
    for ci, en in CIPHERS:
        k = SCH + 'Ciphers\\' + ci
        rows.append(('EXC.4', 'Exception: SCHANNEL', k, f'Cipher {ci} {"enabled" if en else "disabled"}  [Enabled]', str(en),
                     exc + ' (SCHANNEL)', reg(k, 'Enabled', en)))
    return rows


def override(key, val, exc, base_name):
    """For a baseline row (key, value): return (expected, note, c) of the exception, or None."""
    kl, vl = key.lower(), val.lower()
    if kl == AU.lower() and vl == 'noautoupdate':
        return ('1 (Disabled)', exc + ' Configure Automatic Updates = Disabled (%s = 0)' % base_name,
                reg(AU, 'NoAutoUpdate', 1))
    if kl == AU.lower() and vl in [v.lower() for v in DELETED_AU]:
        return ('Not Configured (ลบค่า)', exc + ' Configure Automatic Updates = Disabled',
                regdel(AU, val))
    if kl == GP_REG.lower() and vl in [v.lower() for v in DELETED_GP]:
        return ('Not Configured (ลบค่า)', exc + ' Configure registry policy processing = Not Configured (%s = 0)' % base_name,
                regdel(GP_REG, val))
    return None
