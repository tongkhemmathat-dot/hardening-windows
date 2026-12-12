import copy, re, sys
import docx
from pythainlp.tokenize import word_tokenize

src, out = sys.argv[1], sys.argv[2]
d = docx.Document(src)
P = d.paragraphs
tpl = {'H1': P[0], 'H2': P[40], 'N': P[1], 'C': P[17]}

ZW = '\u200b'
def thai_zw(text):
    # put zero-width spaces between Thai words (same as the original document) so Word wraps Thai correctly
    def seg(m):
        return ZW.join(w for w in word_tokenize(m.group(0), engine='newmm', keep_whitespace=True))
    return re.sub(r'[\u0E00-\u0E7F]+', seg, text)

T = 'Tools\\Baseline Script\\Scripts'
content = [
 ('H1', 'คู่มือการ Run Script สำหรับ Set Security Baseline Windows Server 2022'),
 ('N', 'อ้างอิง CIS Microsoft Windows Server 2022 Benchmark v3.0.0 Level 1 (Member Server) พร้อมข้อยกเว้น (ฉบับร่าง 12/12/2569)'),
 ('N', '***หมายเหตุ*** ค่า Config ในชุดนี้มาจากมาตรฐาน CIS โดยตรง (ไฟล์ PolicyRules จาก CIS Build Kit) เจ้าของระบบงานต้องทดสอบผลกระทบกับระบบงานทุกครั้งก่อนใช้งานจริง ควรทดสอบบน VM ที่ทำ Snapshot ไว้ก่อน'),
 ('H1', '1. ดาวน์โหลด Script'),
 ('N', '1.1 ดาวน์โหลดหรือ Clone repository (https://github.com/tongkhemmathat-dot/hardening-windows) แล้วคัดลอก Folder Windows Server 2022\\Tools ไปยังเครื่องเป้าหมาย ไฟล์ 20240625 Windows Server 2022 v3 L1.PolicyRules มาจาก CIS Build Kit (สำหรับสมาชิก CIS SecureSuite) จึงไม่ได้รวมไว้ใน repository ต้องนำมาวางที่ Folder Baseline Script เอง'),
 ('N', '1.2 วาง Folder Tools ไว้ที่ Desktop ของเครื่องเป้าหมาย ภายในมี Folder Baseline Script'),
 ('N', '1.2.1 Baseline Script ประกอบด้วยไฟล์ 20240625 Windows Server 2022 v3 L1.PolicyRules (ค่า Config ตามมาตรฐาน CIS Level 1 ที่ใช้งานจริง), Scripts (Script ติดตั้ง ข้อยกเว้น ตรวจสอบ สำรอง และ Rollback) และ Templates (ไฟล์ ADMX)'),
 ('N', '1.2.2 ไฟล์ของ Microsoft (LGPO.exe, GPO Backup และไฟล์ ADMX) ไม่ได้รวมไว้ใน repository เพราะเงื่อนไขการใช้งานของ Microsoft ไม่อนุญาตให้เผยแพร่ต่อ ต้องดาวน์โหลดจาก Microsoft Security Compliance Toolkit (https://www.microsoft.com/download/details.aspx?id=55319) ตามขั้นตอนใน README.md'),
 ('N', '1.3 ชุดนี้ใช้ CIS Level 1 (L1) ซึ่งเป็นการตั้งค่าความปลอดภัยขั้นพื้นฐาน ใช้กับ Member Server และ Server ที่ไม่ Join Domain Tool ชุดนี้ใช้กับ Windows Server 2022 เท่านั้น (Script ตรวจ Build 20348 และจะไม่ทำงานบน OS อื่น เครื่อง Windows Server 2025 ให้ใช้ Tool ใน Folder Windows Server 2025) (ชุดนี้ไม่รองรับ Domain Controller จึงไม่มีขั้นตอนสำหรับ Domain Controller)'),
 ('N', '1.4 Script ติดตั้งใช้คำสั่ง LGPO.exe /p กับไฟล์ L1.PolicyRules ให้อัตโนมัติ ไม่ต้องรัน LGPO.exe เอง ส่วนข้อยกเว้นใช้ Script ในหัวข้อ 4'),
 ('H1', '2. เตรียมความพร้อมก่อน Run'),
 ('N', '2.1 ติดตั้ง OS แบบ Clean Install เรียบร้อยแล้ว และทำ Snapshot ของเครื่อง (กรณี VM) ก่อนเริ่มทุกครั้ง'),
 ('N', '2.2 ตรวจสอบว่าเครื่องเป็นบทบาทใด เพื่อเลือกคำสั่งให้ถูกต้อง'),
 ('N', '2.2.1 Member Server ที่ Join Domain ใช้สวิตช์ -WSMember'),
 ('N', '2.2.2 Server ที่ไม่ Join Domain ใช้สวิตช์ -WSNonDomainJoined'),
 ('N', '2.3 ดาวน์โหลด LGPO.zip จาก Microsoft Security Compliance Toolkit (https://www.microsoft.com/download/details.aspx?id=55319) แล้ววางไฟล์ LGPO.exe ที่ Tools\\Baseline Script\\Scripts\\Tools'),
 ('N', '2.4 สำรองค่า Local Policy เดิมไว้ก่อนทุกครั้ง (ใช้สำหรับ Rollback) เปิด PowerShell ด้วยสิทธิ์ Administrator แล้ว cd ไปที่ Folder Scripts จากนั้นรัน'),
 ('C', '.\\Backup-BeforeBaseline.ps1'),
 ('N', '2.4.1 Script จะสร้าง Folder สำรองที่ C:\\Baseline_Rollback\\{ชื่อเครื่อง}-{วันที่เวลา} เก็บค่า Local GPO, Security Settings, User Rights, ชื่อบัญชี Administrator/Guest, Audit Policy และค่า Registry ที่ Baseline จะแก้ไข ให้จดชื่อ Folder นี้ไว้ และเก็บไว้จนกว่า Baseline จะผ่านการยอมรับ'),
 ('N', '2.5 แนะนำให้รันรายงานตรวจสอบก่อน Apply (หัวข้อ 5.1) เพื่อเก็บผลก่อนปรับเป็นหลักฐาน'),
 ('H1', '3. Run Script สำหรับ Member Server'),
 ('N', '3.1 เปิด PowerShell ด้วยสิทธิ์ Administrator (คลิกขวาที่ PowerShell เลือก Run as administrator)'),
 ('N', '3.2 ใช้คำสั่ง cd ไปที่ Folder Scripts เช่น  cd "$env:USERPROFILE\\Desktop\\Tools\\Baseline Script\\Scripts"'),
 ('N', '3.3 อนุญาตให้ Script ทำงานใน Session นี้ ด้วยคำสั่ง  Set-ExecutionPolicy -Scope Process RemoteSigned'),
 ('N', '3.4 หากไฟล์ถูกดาวน์โหลดมาและถูกบล็อก ให้รัน  Get-ChildItem -Recurse | Unblock-File'),
 ('N', '3.5 รัน Script ตามบทบาทของเครื่อง'),
 ('C', '.\\Baseline-LocalInstall.ps1 -WSMember'),
 ('N', '(กรณี Server ที่ไม่ Join Domain ใช้  .\\Baseline-LocalInstall.ps1 -WSNonDomainJoined)'),
 ('N', '3.6 Script จะนำค่า CIS Windows Server 2022 v3.0.0 Level 1 (Member Server และ User) จากไฟล์ 20240625 Windows Server 2022 v3 L1.PolicyRules เข้า Local Group Policy ด้วย LGPO.exe /p และนำ Advanced Audit Policy ของ CIS (ConfigFiles\\CIS-WS2022-L1.audit.csv) เข้า Local Group Policy เพื่อไม่ให้ค่าหายเมื่อ gpupdate ผลการทำงานบันทึกที่ Folder Scripts (BaselineInstall-{วันที่เวลา}.log)'),
 ('N', '3.7 รัน Script ข้อยกเว้น (รายละเอียดในหัวข้อ 4) ด้วยคำสั่ง'),
 ('C', '.\\Apply-Exceptions.ps1'),
 ('N', '3.8 Restart เครื่อง 1 ครั้ง'),
  ('H1', '4. ข้อยกเว้นจาก CIS Level 1 (Member Server)'),
 ('N', 'Script Apply-Exceptions.ps1 (ใช้ไฟล์ ConfigFiles\\DeltaForExceptions.inf, DeltaForExceptions.txt และ DeltaForExceptions.audit.csv) ทำเรื่องต่อไปนี้ให้อัตโนมัติ (ข้อ 4.0.1-4.0.6 และ 4.0.9) หลังจาก Run Baseline-LocalInstall.ps1 เสร็จแล้ว ข้อยกเว้นชุดนี้เหมือนกับชุดที่ใช้กับ Tool ของ Windows Server 2025 ทุกข้อ ยังไม่ได้ทดสอบกับเครื่องจริง จึงให้ตรวจผลตามข้อ 5 ทุกครั้ง'),
 ('N', '4.0.1 Windows Firewall: ข้อยกเว้นนี้ไม่ใช้ค่าของ CIS (หมวด 9 Firewall state, Inbound connections และ Logging) Script จะลบค่า Firewall ทั้งหมดออกจาก Policy (Not Configured) หลัง Run ให้ตรวจด้วย  Get-NetFirewallProfile -PolicyStore ActiveStore'),
 ('N', '4.0.2 Local account Login ได้: Deny access to this computer from the network เปลี่ยนจาก (Guests, Local account and member of Administrators group) และ Deny log on through Remote Desktop Services เปลี่ยนจาก (Guests, Local account) ตามค่า CIS เป็น Guests อย่างเดียว'),
 ('N', '4.0.3 ข้อความแจ้งเตือนก่อน Logon: CIS ให้กำหนดตามองค์กร (ไฟล์ PolicyRules ใส่ไว้เป็น ADD TEXT HERE) Script ตั้งค่าตามข้อ 4.1'),
 ('N', '4.0.4 รหัสผ่านไม่หมดอายุ: Maximum password age = ไม่หมดอายุ (Never expires, ค่า -1 ใน Security Template; CIS กำหนด 365 วัน) ใช้กับบัญชี Local ของเครื่องนี้ บัญชี Domain ยังเป็นไปตามนโยบายของ Domain และการล็อกบัญชี: Account lockout duration = 30 นาที และ Reset account lockout counter after = 30 นาที (CIS ตั้ง 15) ส่วน Account lockout threshold ยังเป็น 5 ครั้งตาม CIS'),
 ('N', '4.0.5 Drive redirection ผ่าน RDP: เพื่อให้ Copy ไฟล์ผ่าน RDP ได้ จึงเปลี่ยน Do not allow drive redirection (fDisableCdm, CIS 18.10.56.3.3.3) จาก Enabled เป็น Not Configured'),
 ('N', '4.0.6 Advanced Audit Policy: Audit Kernel Object ตั้งเป็น Success และ Failure (CIS Level 1 ไม่ได้กำหนด) ทำให้ปริมาณ Log เพิ่มขึ้น'),
 ('N', '4.0.7 หมายเหตุ: CIS ตั้ง LocalAccountTokenFilterPolicy = 0 (Apply UAC restrictions to local accounts on network logons) ซึ่งยังจำกัดสิทธิ์ของ Local administrator ที่ Login ผ่านเครือข่าย (ยกเว้นบัญชี Administrator ในตัว) สำหรับ Server ที่ไม่ Join Domain สวิตช์ -WSNonDomainJoined จะเปลี่ยนค่านี้เป็น 1 ให้อัตโนมัติ'),
 ('N', '4.0.8 ไม่เปลี่ยนชื่อบัญชี: CIS ข้อ 2.3.1.4 และ 2.3.1.5 เปลี่ยนชื่อบัญชี Administrator เป็น CISADMIN และ Guest เป็น CISGUEST ข้อยกเว้นไม่ใช้ 2 ข้อนี้ ให้เหมือนกับ Tool ของ Windows Server 2025 (MS Baseline ไม่เปลี่ยนชื่อบัญชี) Baseline-LocalInstall.ps1 จะตัดค่านี้ออกจาก PolicyRules ก่อน Apply ชื่อบัญชีจึงคงเดิม รายงาน Audit ถือว่าผ่านเมื่อชื่อบัญชีไม่ใช่ CISADMIN / CISGUEST'),
  ('N', '4.0.9 รายการเพิ่มเติม (ใช้กับ Tool ของ Windows Server 2025 ด้วย) Script ตั้งให้ดังนี้'),
 ('N', '4.0.9.1 Configure Automatic Updates = Disabled (NoAutoUpdate = 1 และลบค่า AUOptions และตารางเวลาติดตั้ง; CIS 18.10.92.2.1 ตั้ง Enabled) Windows จะไม่ดาวน์โหลดและติดตั้ง Update เอง การ Patch ต้องทำตามกระบวนการขององค์กร'),
 ('N', '4.0.9.2 Configure registry policy processing = Not Configured (ลบค่า NoBackgroundPolicy และ NoGPOListChanges; CIS 18.9.19.2-3) และ Turn off background refresh of Group Policy = Not Configured (ไม่มีค่า DisableBkGndGroupPolicy)'),
 ('N', '4.0.9.3 SCHANNEL (HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL): ปิด SSL 2.0, SSL 3.0, TLS 1.0 และ TLS 1.1 ทั้ง Server และ Client (Enabled = 0, DisabledByDefault = 1) เปิด TLS 1.2 ฝั่ง Server (Enabled = 1, DisabledByDefault = 0) ปิด Cipher NULL, DES 56/56, RC4 40/128, RC4 56/128, RC4 64/128 และ RC4 128/128 (Enabled = 0) และเปิด AES 256/256 (Enabled = 1) ชื่อ Key ใช้ชื่อมาตรฐานของ Windows เช่น "RC4 40/128" เป็น Key เดียว AES 128/128 คงค่าเริ่มต้นของ Windows (เปิด)'),
 ('N', '4.0.10 สิทธิ์ Change the time zone: CIS ข้อ 2.2.13 ให้เฉพาะ Administrators และ LOCAL SERVICE ทำให้หน้า Settings ซึ่งไม่ได้รันแบบ Elevated เปลี่ยน Time zone ไม่ได้ Script จึงเพิ่มกลุ่ม Users (ค่าเดิมของ Windows) ส่วน Change the system time ยังเป็นของ Administrators และ LOCAL SERVICE ตาม CIS'),
  ('H2', '4.1 ข้อความแจ้งเตือนก่อน Logon (Interactive logon message) ตั้งโดย Script แล้ว หรือตั้งเองดังนี้'),
 ('N', '4.1.1 เปิด Run แล้วพิมพ์ gpedit.msc'),
 ('N', '4.1.2 ไปที่ Computer Configuration\\Policies\\Windows Settings\\Security Settings\\Local Policies\\Security Options\\'),
 ('N', '4.1.3 Interactive logon: Message title for users attempting to log on เปลี่ยนค่าเป็น "Warning!!!"'),
 ('N', '4.1.4 Interactive logon: Message text for users attempting to log on เปลี่ยนค่าเป็น "Access is restricted to authorized users only. Unauthorized access is a violation of criminal laws."'),
 ('N', '4.1.5 กรณีต้องการตั้งผ่านคำสั่ง ให้รันใน PowerShell (Administrator)'),
 ('C', "$k='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'; Set-ItemProperty $k -Name legalnoticecaption -Value 'Warning!!!'; Set-ItemProperty $k -Name legalnoticetext -Value 'Access is restricted to authorized users only. Unauthorized access is a violation of criminal laws.'"),
 ('N', '4.1.6 กรณีเครื่อง Join Domain และมี Domain GPO กำหนดค่านี้อยู่แล้ว ค่าจาก Domain GPO จะมีผลเหนือกว่า Local Policy'),
 ('H1', '5. ตรวจสอบผลการตั้งค่า'),
 ('N', '5.1 สแกนอัตโนมัติ: เปิด PowerShell (Administrator) ที่ Folder Scripts แล้วรัน  .\\Audit-Baseline.ps1 -Open  Script อ่านค่าจริงของเครื่องโดยไม่แก้ไขอะไร เทียบกับ CIS Level 1 ที่รวมข้อยกเว้นแล้ว (ไฟล์ ConfigFiles\\AuditChecks.json 355 รายการ เลขข้อตรงกับเลขข้อของ CIS Benchmark ส่วนข้อ EXC.x เป็นรายการเพิ่มเติมที่ CIS ไม่มี เช่น SCHANNEL) แล้วสร้างรายงาน HTML และ CSV ใน Folder AuditReports พร้อมสรุปผ่าน/ไม่ผ่านรายหมวด ข้อที่เป็นข้อยกเว้นมีหมายเหตุกำกับในคอลัมน์ Note (ไม่ตรวจ Windows Firewall) ควรรันทั้งก่อนและหลัง Apply Baseline เพื่อเก็บเป็นหลักฐาน'),
 ('N', '5.1.1 รายงานใช้ได้ทั้งเครื่องที่ Join Domain และไม่ Join Domain ข้อที่เป็น HKCU แสดงค่าของผู้ใช้ที่รันรายงาน ถ้ารันบน OS ที่ไม่ใช่ Windows Server 2022 รายงานยังทำงานแต่จะแสดงคำเตือนสีแดง'),
  ('N', '5.2 ตรวจรายข้อด้วยตนเองตามหัวข้อ Audit ของแต่ละข้อในเอกสาร CIS Microsoft Windows Server 2022 Benchmark v3.0.0 ข้อที่เป็นข้อยกเว้น (หัวข้อ 4) ให้ใช้ค่าตามข้อยกเว้น'),
 ('N', '5.3 ตรวจสอบ Advanced Audit Policy ด้วยคำสั่ง  auditpol /get /category:*'),
 ('H1', '6. การ Rollback (คืนค่ากลับก่อนใช้ Baseline)'),
 ('N', '6.1 ใช้เมื่อ Baseline ทำให้ระบบงานมีปัญหา ต้องเคยรัน Backup-BeforeBaseline.ps1 (ข้อ 2.4) ก่อน Apply และ Rollback ได้เฉพาะเครื่องเดิมที่สำรองไว้เท่านั้น'),
 ('N', '6.2 เปิด PowerShell ด้วยสิทธิ์ Administrator, cd ไปที่ Folder Scripts แล้วรัน'),
 ('C', '.\\Rollback-Baseline.ps1 -BackupPath "C:\\Baseline_Rollback\\{ชื่อเครื่อง}-{วันที่เวลา}"'),
 ('N', '6.3 Script จะถามยืนยันให้พิมพ์ YES จากนั้นจะคืนค่า (1) ไฟล์ Local GPO (2) Security Settings, User Rights, Security Options และชื่อบัญชี Administrator/Guest เดิม (3) Advanced Audit Policy (4) ค่า Registry ทุกตัวที่ Baseline เขียน ค่าเดิมถ้าเคยมี หรือลบทิ้งถ้าไม่เคยมี (5) ไฟล์ ADMX/ADML ที่ Baseline คัดลอกเพิ่ม แล้วรัน gpupdate /force'),
 ('N', '6.4 Restart เครื่อง 1 ครั้งหลัง Rollback แล้วรัน Audit-Baseline.ps1 เพื่อตรวจว่าค่ากลับไปเหมือนเดิม Log อยู่ที่ Folder Scripts (Rollback-{วันที่เวลา}.log)'),
  ('N', '6.5 ยังไม่ได้ทดสอบ Script ติดตั้ง Backup และ Rollback บนเครื่อง Windows Server 2022 จริง ต้องทดสอบบน VM ที่ทำ Snapshot ก่อน และถ้าเป็นไปได้ให้ Snapshot ทั้งเครื่องไว้ด้วยเป็นทางสำรองหลัก'),
 ('H1', '7. ข้อควรระวังด้านผลกระทบต่อระบบงาน'),
 ('N', '7.1 CIS Level 1 ตั้งค่าเข้มงวด การ Apply ครบทุกข้อมีโอกาสกระทบการทำงานของระบบงานเดิม ต้องทดสอบกับระบบงานจริงก่อนทุกครั้ง'),
 ('N', '7.2 ข้อยกเว้นปรับให้ Local account Login ได้ตามหัวข้อ 4 จึงยังมีความเสี่ยงจาก Local account ที่รหัสผ่านอ่อนหรือใช้ซ้ำหลายเครื่อง ควรใช้รหัสผ่านที่ไม่ซ้ำกันในแต่ละเครื่อง'),
 ('N', '7.3 ชื่อบัญชี Administrator และ Guest คงเดิม (ข้อ 4.0.8) ผู้โจมตีจึงเดาชื่อบัญชี Administrator ได้ง่าย ควรใช้รหัสผ่านที่คาดเดายาก และ Account lockout มีผลกับบัญชี Administrator ด้วย'),
 ('N', '7.4 กำหนดให้ใช้ NTLMv2 เท่านั้น บังคับ SMB Signing และกำหนด Session security แบบ 128-bit ระบบหรืออุปกรณ์รุ่นเก่า (เช่น NAS หรือ Client เก่า) อาจเชื่อมต่อไม่ได้'),
 ('N', '7.5 Microsoft Defender: CIS เปิด Attack Surface Reduction (ASR) rules แบบ Block และเปิด Network Protection อาจบล็อก Script หรือโปรแกรมของระบบงาน (เช่น Macro ใน Office หรือ Process ที่อ่าน LSASS) ให้ตรวจ Event Log ของ Defender ระหว่างทดสอบ กรณีใช้ Antivirus ตัวอื่นค่าเหล่านี้อาจไม่มีผล'),
  ('N', '7.6 Windows Update: ปิด Configure Automatic Updates (ข้อ 4.0.9.1) เครื่องจะไม่ติดตั้ง Update เอง ต้องมีกระบวนการ Patch ขององค์กรรองรับ (เช่น WSUS หรือติดตั้งด้วยตนเอง) ค่าเลื่อน Feature Update 180 วันของ CIS ยังคงอยู่'),
 ('N', '7.6.1 SCHANNEL: หลัง Restart เครื่องจะรับเฉพาะ TLS 1.2 ขึ้นไป ระบบงาน Client หรือ Agent รุ่นเก่าที่ใช้ TLS 1.0/1.1 หรือ Cipher RC4/DES (เช่น .NET Framework รุ่นเก่า, SQL Server รุ่นเก่า, อุปกรณ์ Monitoring) อาจเชื่อมต่อไม่ได้ ต้องทดสอบก่อน'),
 ('N', '7.7 Windows Firewall ข้อยกเว้นนี้ไม่ใช้ค่าของ CIS จึงต้องกำหนดและดูแลค่า Firewall ของเครื่องเองตามมาตรฐานขององค์กร'),
 ('N', '7.8 Account lockout (5 ครั้ง) และ Machine inactivity limit (900 วินาที) ทำให้ Session ที่ไม่ใช้งานถูกล็อก และบัญชี Service ที่รหัสผ่านไม่ตรงอาจถูกล็อกบัญชี'),
 ('N', '7.9 การ Audit และการขยายขนาด Event Log (Security 196,608 KB, Application และ System 32,768 KB) เพิ่มปริมาณ Log ต้องเผื่อพื้นที่ดิสก์'),
 ('N', '7.10 ข้อความแจ้งเตือนก่อน Logon ส่งผลเพียงหน้าจอ Logon ต้องกดยอมรับก่อนเข้าใช้งาน ผลกระทบต่ำ แต่เครื่องมือ Remote ที่ Logon อัตโนมัติบางตัวอาจต้องปรับ'),
]

body = d.element.body
sect = body[-1] if body[-1].tag.endswith('sectPr') else None
for el in list(body):
    if el is not sect:
        body.remove(el)
for kind, text in content:
    el = copy.deepcopy(tpl[kind]._p)
    p = docx.text.paragraph.Paragraph(el, d)
    for r in p.runs[1:]:
        r._r.getparent().remove(r._r)
    p.runs[0].text = thai_zw(text)
    if sect is not None:
        sect.addprevious(el)
    else:
        body.append(el)
cp = d.core_properties
cp.title = 'คู่มือการ Run Script สำหรับ Set Security Baseline Windows Server 2022 (CIS v3.0.0 L1)'
d.save(out)
print('paragraphs', len(content))
