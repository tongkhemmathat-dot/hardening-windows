# hardening-windows

Script PowerShell สำหรับตั้งค่า Security Baseline ลง Local Group Policy ของ Windows Server พร้อมข้อยกเว้น, รายงานตรวจสอบ (HTML/CSV), Backup และ Rollback

| Folder | ใช้กับ | Baseline |
|---|---|---|
| `Windows Server 2016/Tools` | Windows Server 2016 (build 14393) | Microsoft Security Baseline Windows 10 v1607 and Windows Server 2016 |
| `Windows Server 2019/Tools` | Windows Server 2019 (build 17763) | Microsoft Security Baseline Windows 10 v1809 and Windows Server 2019 |
| `Windows Server 2022/Tools` | Windows Server 2022 (build 20348) | CIS Microsoft Windows Server 2022 Benchmark v3.0.0 Level 1 |
| `Windows Server 2025/Tools` | Windows Server 2025 (build 26100) | Microsoft Security Baseline Windows Server 2025 v2602 |

ใช้ได้ทั้ง Member Server และเครื่องที่ไม่ join domain (ไม่รองรับ Domain Controller)

> ยังไม่ได้ทดสอบบน Windows Server จริง ให้ทดสอบบน VM ที่ทำ snapshot ไว้ก่อนทุกครั้ง

## 1. เตรียมไฟล์ที่ไม่ได้อยู่ใน repo

ไฟล์ของ Microsoft และ CIS เผยแพร่ต่อไม่ได้ ต้องดาวน์โหลดเองแล้ววางตามนี้ (path นับจาก `Tools\Baseline Script`)

| ไฟล์ | ที่มา | วางที่ |
|---|---|---|
| `LGPO.exe` (ทุกชุด) | `LGPO.zip` จาก [Microsoft Security Compliance Toolkit](https://www.microsoft.com/download/details.aspx?id=55319) | `Scripts\Tools\` |
| `Templates` (ทุกชุด) | โฟลเดอร์ `Templates` ใน baseline zip ของรุ่นนั้น (SCT) ชุด 2022 ใช้ของ `Windows Server 2025 Security Baseline.zip` ชุด 2016 วางไฟล์ `.adml` ไว้ข้าง `.admx` ตามที่อยู่ใน zip ได้เลย | `Templates\` (`*.admx` และ `en-US\*.adml`) |
| `GPOs` (ชุด 2025) | โฟลเดอร์ `GPOs` ใน `Windows Server 2025 Security Baseline.zip` เวอร์ชัน v2602 | `GPOs\` |
| `GPOs` (ชุด 2016) | โฟลเดอร์ `GPOs` ใน `Windows 10 Version 1607 and Windows Server 2016 Security Baseline.zip` | `GPOs\` |
| `GPOs` (ชุด 2019) | โฟลเดอร์ `GPOs` ใน `Windows 10 Version 1809 and Windows Server 2019 Security Baseline.zip` | `GPOs\` |
| CIS PolicyRules (ชุด 2022) | CIS Build Kit Windows Server 2022 v3.0.0 Level 1 (สมาชิก CIS SecureSuite) ตั้งชื่อเป็น `20240625 Windows Server 2022 v3 L1.PolicyRules` | `.\` |

## 2. วิธีรัน (PowerShell แบบ Run as administrator)

ก่อนรัน
- ใช้โฟลเดอร์ให้ตรงกับ Windows ของเครื่อง (ดูด้วย `winver`) ชุดของรุ่นหนึ่งห้ามรันบนรุ่นอื่น (2016 = 14393, 2019 = 17763, 2022 = 20348, 2025 = 26100) ทุกสคริปต์ที่แก้ค่าจะหยุดเองถ้า build ไม่ตรง
- `-WSMember` ใช้กับเครื่องที่ join domain เท่านั้น บนเครื่องที่ไม่ join จะทำให้บัญชี local ทุกบัญชี (รวม Administrator) RDP ไม่ได้ สคริปต์จะหยุดเองถ้าเลือกผิด
- ถ้าขึ้น `LGPO.exe not found` หรือ `PolicyRules not found` แปลว่ายังไม่ได้วางไฟล์ตามข้อ 1
- ทำ snapshot ของ VM หรือเตรียมช่องทาง console ไว้ก่อนเสมอ


```powershell
cd "<path>\Windows Server 2025\Tools\Baseline Script\Scripts"   # หรือ Windows Server 2016 / 2019 / 2022
Set-ExecutionPolicy -Scope Process Bypass -Force
Get-ChildItem .. -Recurse | Unblock-File

.\Backup-BeforeBaseline.ps1                      # จดชื่อโฟลเดอร์ backup ที่ได้
.\Baseline-LocalInstall.ps1 -WSNonDomainJoined   # เครื่องที่ join domain ใช้ -WSMember
.\Apply-Exceptions.ps1
Restart-Computer
```

หลัง restart:

```powershell
.\Audit-Baseline.ps1 -Open     # รายงานอยู่ที่ Scripts\AuditReports
```

คืนค่าเดิม: `.\Rollback-Baseline.ps1 -BackupPath "C:\Baseline_Rollback\<ชื่อโฟลเดอร์>"` แล้ว restart

## 2.1 เพิ่มเติม: ตั้งค่า TLS / Cipher ด้วย IIS Crypto

ใช้ปรับ Protocol, Cipher, Hash, Key Exchange และลำดับ Cipher Suite ให้ละเอียดกว่าที่ script ทำ

1. ดาวน์โหลด IIS Crypto (GUI หรือ CLI) จาก https://www.nartac.com/Products/IISCrypto/Download
2. รันหลัง `Apply-Exceptions.ps1` ด้วยสิทธิ์ Administrator
3. กด **Backup** (หรือ `IISCryptoCli.exe /backup <file>.reg`) เก็บค่าเดิมไว้ก่อน
4. เลือก Template **Best Practices** (หรือ `IISCryptoCli.exe /template best`) แล้ว **Apply**
5. Restart เครื่อง แล้วรัน `.\Audit-Baseline.ps1 -Open` อีกครั้ง

ข้อควรระวัง
- ค่าที่ IIS Crypto ตั้งจะทับค่า SCHANNEL ของ `Apply-Exceptions.ps1` ถ้าตั้งต่างกัน ข้อ `EXC.3` / `EXC.4` ในรายงานจะขึ้น Fail ให้ตรวจว่าเป็นค่าที่ต้องการ
- `Rollback-Baseline.ps1` คืนค่าได้เฉพาะ SCHANNEL ที่ script ตั้งเอง ค่าอื่นของ IIS Crypto (Cipher Suite order, Hash, Key Exchange) ให้คืนด้วยไฟล์ Backup ของ IIS Crypto
- ทดสอบระบบงานหลังปิด Protocol / Cipher เก่า เพราะ Client หรือ Agent รุ่นเก่าอาจเชื่อมต่อไม่ได้

## 3. ข้อยกเว้น (`Apply-Exceptions.ps1`)

ค่าอยู่ใน `Scripts\ConfigFiles\DeltaForExceptions.*` (ทุกชุดเหมือนกัน) แก้ได้ตามนโยบายขององค์กร

- ไม่จัดการ Windows Firewall
- Deny network logon / Deny RDP logon เหลือแค่ Guests (local account login ได้)
- ข้อความแจ้งเตือนก่อน logon
- รหัสผ่านไม่หมดอายุ, lockout duration / reset 30 นาที
- อนุญาต drive redirection ผ่าน RDP
- Audit Kernel Object = Success and Failure
- ปิด Configure Automatic Updates, GP registry processing / background refresh = Not Configured
- SCHANNEL: ปิด SSL 2.0/3.0, TLS 1.0/1.1 และ cipher NULL/DES/RC4, เปิด TLS 1.2 และ AES 256
- ชุด 2022: ไม่เปลี่ยนชื่อบัญชี Administrator / Guest (CIS ตั้งเป็น CISADMIN / CISGUEST)
- ชุด 2022: สิทธิ์ Change the time zone เพิ่มกลุ่ม Users (CIS ให้เฉพาะ Administrators, LOCAL SERVICE ทำให้เปลี่ยน time zone จากหน้า Settings ไม่ได้)

รายละเอียดและผลกระทบอยู่ในคู่มือ `.docx` ของแต่ละชุด

## dev/

ไม่ต้องใช้บนเครื่องเป้าหมาย

- `gen_cis_checks.py` สร้าง `AuditChecks.json` และ `CIS-WS2022-L1.audit.csv` ของชุด 2022 จาก CIS PolicyRules และข้อความจาก CIS PDF
- `gen_ms_checks.py` สร้าง `AuditChecks.json` ของชุด 2016 และ 2019 จาก GPO backup และไฟล์ Excel ของ Microsoft baseline
- `patch_ms_checks.py` เพิ่มรายการตรวจของข้อยกเว้นเพิ่มเติมเข้า `AuditChecks.json` ของชุด MS baseline (2016, 2019, 2025)
- `extra_checks.py` รายการตรวจที่ใช้ร่วมกันทุกชุด
- `build_manual_2022.py` สร้างคู่มือ 2022 จาก template `.docx` (ไม่ได้รวม template ไว้)
