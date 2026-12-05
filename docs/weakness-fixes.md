# การแก้จุดอ่อน 8 ข้อ (ธันวาคม 2026)

สรุปสิ่งที่แก้ใน repository, สิ่งที่ทดสอบแล้ว และสิ่งที่ต้องทำบน VM

| # | จุดอ่อน | ที่แก้ | ทดสอบแล้ว |
|---|---|---|---|
| 1 | SSH/Telnet ครั้งแรกถึงเครื่องจริง | allowlist ใน nftables: นอก `admin_allow` ไป Cowrie ตั้งแต่ครั้งแรก, engine เติม set ให้, แก้ได้จาก Dashboard | nftables จริงใน namespace 12/12 (`netns-test-allowlist.sh`) |
| 2 | ยิงท่วมให้ระบบทำงานไม่ทัน | Nginx `limit_req`/`limit_conn` ที่ขอบ, gate จำกัดคิวต่อ IP (8) และรวม (256), engine รายงานเมื่อ Suricata ทิ้ง packet | unit test ของคิว gate และการอ่าน stats |
| 3 | NAT ใช้ IP ร่วม / เปลี่ยน IP หนี | `never_redirect` (เฝ้าระวังอย่างเดียว), ปุ่มปลด IP ใน Dashboard, gate ตัดสินรายคำขอ จึงไม่ขึ้นกับคะแนนสะสมของ IP | unit test ของ engine และ Dashboard |
| 4 | Honeypot ถูกจับได้ | Nginx ซ่อน `Server`/`X-Powered-By` และแทนหน้า 403/404/500 ของทุก backend ด้วยไฟล์กลางจากเครื่องจริง (`tools/capture_real_fingerprint.py`), ตัวเลือกปักค่า Server ให้ตรงเป๊ะด้วย headers-more, Cowrie ตั้ง kernel/uname/`ssh -V` ให้ตรงเครื่องจริง, ชุดทดสอบเทียบ banner/header/หน้า 404 | ตรวจ template; ยืนยันจากเว็บจริงว่าปล่อย `nginx/1.28.3 (Ubuntu)` และหน้า 404 เป็นธีมเฉพาะ จึงต้อง capture + deploy |
| 5 | Honeypot อยู่วงเดียวกับเครื่องจริง | `web.nft` รับ source วงนอกเฉพาะจาก MAC ของ Defender (กันการปลอม 192.168.56.x จาก Honeypot) | namespace test 38/38 รวมกรณีปลอม source |
| 6 | false positive จากกฎชุดใหญ่ | โหมดเรียนรู้ (คิดคะแนนแต่ไม่ redirect, บันทึก `would_action`), `tools/rule_noise_report.py` เสนอ SID ที่ควรลดเป็น scan-only | unit test |
| 7 | SSH มองเห็นได้น้อย | allowlist (ข้อ 1), `deploy/real-server/50-trap-hardening.conf` ใช้ key อย่างเดียว ห้าม root, IPv6 ที่ไม่อยู่ใน allowlist ถูก drop | IPv6 อยู่ใน namespace test |
| 8 | ยังไม่ได้ทดสอบบนเครื่องจริง | `tools/lab_attack_test.py` ยิง 23 กรณี (เพิ่มอีก 20 ด้วย `--https`) แล้วสรุปอัตราตรวจจับ, นัดแรกไป Honeypot, false positive, เวลา gate และ fingerprint | ตรรกะการให้คะแนนมี unit test ส่วนการยิงจริงต้องทำบน lab |

## ต้องทำบน VM ตามลำดับ

1. **Defender**: อัปเดตซอร์สที่ `/opt/trap`, รัน `deploy/install-dashboard-helpers.sh` (สร้าง `policy.json`)
2. **Defender**: render `defender/nftables/ssh-redirect.nft.template` เป็น `/etc/trap/redirect.nft` ตรวจด้วย `nft --check`
   ตั้ง timed rollback แล้ว `systemctl restart trap-firewall` (ดู `docs/root-operations.md`)
   - **Honeypot ต้องเนียน**: บน Defender รัน `sudo python3 tools/capture_real_fingerprint.py --real http://<เว็บจริง>:8080`
     เพื่อเก็บหน้า 403/404/500 และค่า Server ของเครื่องจริงไปไว้ที่ `/etc/trap/nginx-errors/` ก่อน reload Nginx
3. **Dashboard**: ใส่ IP ของแอดมินใน "นโยบาย SSH/Telnet" ก่อน ไม่อย่างนั้นทุกคนไป Cowrie (NIC management ไม่ได้รับผลกระทบ)
4. **Defender**: render template ของ Nginx ใหม่, `nginx -V` ต้องมี `http_auth_request_module`, `nginx -t`, reload
5. **Web**: ใส่ MAC ของ Defender ใน `web.nft` แล้วโหลด isolation ใหม่, ติดตั้ง `50-trap-hardening.conf` (ใส่ key ก่อน)
6. **Honeypot**: ใส่ `uname -r`/`uname -v` ของเครื่องจริงใน `cowrie.cfg`, restart cowrie
7. เปิด **โหมดเรียนรู้** ช่วงแรกหลังเปลี่ยนกฎ แล้วรัน `tools/rule_noise_report.py`
8. รัน `tools/lab_attack_test.py --https` เก็บตัวเลขใส่รายงาน แล้วปิดโหมดเรียนรู้

## ที่ยังเหลือ

- gate รอได้ไม่เกิน `gate_wait_ms` alert ที่ช้ากว่านั้นยังทำให้นัดแรกถึงเว็บจริง (เช่น กฎที่ต้องนับหลายครั้ง)
- กันการปลอม MAC ของ Defender จาก Honeypot ไม่ได้ ทางปิดสนิทคือแยก Honeypot ไปอีก subnet/VLAN
- host key ของ SSH บน Cowrie ไม่เหมือนเครื่องจริง (ถ้าคัดลอก key จริงไปไว้บน Honeypot จะเสี่ยงกว่า)
- คนที่อยู่ใน allowlist และมี key ที่ถูกต้องดูเหมือนผู้ใช้ปกติ ต้องพึ่ง log ของเครื่องจริงเอง
- ยังไม่ได้รัน `suricata -T`, `nginx -t` หรือยิงทดสอบบน lab จริงหลังการแก้รอบนี้
