วิธีรัน Security Baseline - Windows Server 2016 (MS Baseline 1607), เครื่องไม่ join domain
==========================================================================

ก่อนเริ่ม
- ใช้กับ Windows Server 2016 เท่านั้น (รุ่นอื่นให้ใช้ชุดของรุ่นนั้น)
- ถ้าเป็น VM ให้ทำ snapshot ไว้ก่อน
- วางโฟลเดอร์ Tools นี้ไว้บน Desktop
- วาง LGPO.exe, Templates, GPOs ตามหัวข้อ 1 ใน README.md ของ repo ก่อน

1) เปิด PowerShell แบบ Run as administrator แล้วรัน

   cd "$env:USERPROFILE\Desktop\Tools\Baseline Script\Scripts"
   Set-ExecutionPolicy -Scope Process Bypass -Force
   Get-ChildItem .. -Recurse | Unblock-File

2) Backup (จดชื่อโฟลเดอร์ที่ขึ้นมาไว้ใช้ตอน rollback)

   .\Backup-BeforeBaseline.ps1

3) ติดตั้ง baseline และข้อยกเว้น

   .\Baseline-LocalInstall.ps1 -WSNonDomainJoined
   .\Apply-Exceptions.ps1

4) Restart เครื่อง

   Restart-Computer

5) หลัง restart ให้เปิด PowerShell แบบ admin, cd ไปที่โฟลเดอร์เดิมอีกครั้ง แล้วตรวจผล

   .\Audit-Baseline.ps1 -Open

   ระบบจะเก็บรายงาน HTML/CSV ไว้ที่ Scripts\AuditReports

เพิ่มเติม (ไม่บังคับ): ตั้งค่า TLS / Cipher ด้วย IIS Crypto
   1. ดาวน์โหลด IIS Crypto จาก https://www.nartac.com/Products/IISCrypto/Download
   2. รันด้วยสิทธิ์ Administrator หลังข้อ 3 แล้วกด Backup เก็บค่าเดิมไว้ก่อน
   3. เลือก Template "Best Practices" แล้ว Apply จากนั้น restart และรันข้อ 5 อีกครั้ง
   - ค่า SCHANNEL ที่ IIS Crypto ตั้งจะทับค่าของ script ถ้าต่างกัน ข้อ EXC.3 / EXC.4 ในรายงานจะขึ้น Fail
   - Rollback-Baseline.ps1 คืนค่าของ IIS Crypto ได้ไม่หมด ให้คืนด้วยไฟล์ Backup ของ IIS Crypto

ถ้าต้องคืนค่าเดิม
   .\Rollback-Baseline.ps1 -BackupPath "C:\Baseline_Rollback\<ชื่อโฟลเดอร์จากข้อ 2>"
   แล้ว restart

ข้อควรรู้
- ใส่รหัสผ่านผิด 10 ครั้ง บัญชีจะถูกล็อก 30 นาที (บัญชี Administrator ในตัวไม่ถูกล็อก)
- Baseline นี้เปิด Credential Guard แบบ UEFI lock (LsaCfgFlags = 1) ซึ่ง rollback ปิดให้ไม่ได้
- Baseline นี้เปิด HVCI (Hypervisor-protected Code Integrity) driver ที่ไม่รองรับอาจทำให้ boot ไม่ขึ้น ให้ทดสอบบน VM ที่มี snapshot ก่อน
- ปิด Automatic Updates: Windows จะไม่ติดตั้ง Update เอง ต้อง Patch ตามกระบวนการขององค์กร
- ปิด SSL 2.0/3.0, TLS 1.0/1.1 และ Cipher NULL/DES/RC4 (มีผลหลัง restart) ระบบรุ่นเก่าที่ยังใช้ TLS 1.0/1.1 อาจเชื่อมต่อไม่ได้
- ไม่แตะ Windows Firewall และยัง RDP ด้วย local account ได้
- รายละเอียดทั้งหมดดูในคู่มือ .docx ในโฟลเดอร์นี้
