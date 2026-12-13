# ลำดับเดโม Pro 1: ยิงทีละทูล แล้ว TRAP ตอบสนองยังไง

ขอบเขต: เว็บ (HTTP/HTTPS) + Rabbit Hole + Jev ตามที่อาจารย์ให้เน้น ส่วน SSH/Telnet (Cowrie) พูดเป็นเกริ่นตอนท้าย

คะแนนในตารางคิดจาก `risk.py` และไฟล์กฎ `et-open-selected.rules` (8,496 กฎ, ET Open รุ่น 11347):
priority ของ classtype 1 → +35, 2 → +25, 3 → +12; หมวด INFO/POLICY/HUNTING Informational → +5;
HTTP/HTTPS +5; ถ้าเคยโดนกฎ scan ภายใน 30 นาที เว็บ +20; monitor ≥ 15, redirect ≥ 40; ลด 1 คะแนน/นาที
**ตัวเลขเหล่านี้เป็นค่าคาดการณ์จากกฎ ต้องยืนยันด้วยการยิงจริงก่อนเดโม** (ดูหัวข้อ "ซ้อม")

## เตรียมก่อนเดโม

- เครื่องผู้โจมตี: Kali (ไม่ใช้เครื่อง CyberRoom 10.31.7.72 เพราะเคยเปิด `/.env` แล้ว)
- ใช้ IP ที่ไม่ถูก redirect ใน 30 นาที หรือกด "ปลด redirect" ใน Dashboard ก่อนแต่ละทูล
- จอที่ 2: Dashboard (หน้า Decisions + Rabbit Hole) และ Wireshark profile `TRAP-demo` (แดง = Honeypot 10.10.10.2, น้ำเงิน = เว็บจริง 10.10.10.3)
- Rabbit Hole: `strategy = jev`, Jev เปิด, `organization.industry = wordpress` (หน้าแรกจะเป็น WordPress)
- Nginx จำกัด 20 คำขอ/วินาที (burst 60) → ทูลที่ยิงเร็วต้องลด thread/ใส่ delay ไม่งั้นได้ 429 ทั้งหมด

## ลำดับ (จากเบาไปหนัก ตามขั้นที่แฮกเกอร์ทำจริง: recon → หาช่องโหว่ → โจมตี → เก็บของ)

| # | ทูล / คำสั่ง | กฎที่คาดว่าจะเกิด | คะแนนที่คาด | TRAP ทำอะไร | ให้กรรมการดูตรงไหน |
|---|---|---|---|---|---|
| 1 | `nmap -sS -p 22,23,80,443 <defender>` | กฎ scan เช่น 2017616 (Masscan) ถ้าเข้าเงื่อนไข | – | **monitor เท่านั้น** (นโยบาย scan-only ไม่ redirect จากการสแกนพอร์ต) แต่จำไว้ 30 นาที | Decisions: `scan_only_policy:monitor` |
| 2 | `curl -A "Mozilla/5.0" http://<defender>/` | ไม่มี | 0 | allow → เว็บจริง | Wireshark น้ำเงิน |
| 3 | `nmap -sV --script http-enum,http-headers -p80 <defender>` | 2009359 / 2009358 Nmap NSE User-Agent (web-application-attack) | 35 + 5 = **40** (+20 ถ้ามีประวัติสแกนจากข้อ 1) | **redirect** ตั้งแต่ alert แรก; gate ส่งคำขอนั้นไป Honeypot ภายใน 200 ms | สีเปลี่ยนแดง, หน้าแรกเป็น WordPress ปลอม |
| 4 | `wpscan --url http://<defender> -e u,vp --throttle 300` | 2020338 WPScan User Agent (web-application-attack, Minor) | 35 + 5 = **40** | redirect; wpscan จะ "เจอ" WordPress 6.4.2, ผู้ใช้จาก `/wp-json/wp/v2/users`, ปลั๊กอิน WP File Manager 6.0 (มี CVE) — ทั้งหมดเป็นของลวง | ผล wpscan บนจอ Kali vs Rabbit Hole log |
| 5 | `gobuster dir -u http://<defender> -w common.txt -t 2 --delay 150ms -b 404,429` | UA ปกติของ gobuster ไม่มีกฎตรง; path อย่าง `/.env` → 2031502 (INFO, Informational) | `/.env` = 5 + 5 = 10 ต่อครั้ง | ถ้าเจอแค่ path INFO จะถึง **monitor** (≥ 15) ก่อน; redirect เมื่อโดนกฎโจมตีหรือคะแนนสะสมถึง 40 | อธิบายว่าเราไม่ redirect คนที่แค่เปิด path แปลก เพื่อลด false positive |
| 6 | `nikto -h http://<defender> -Pause 1` | 2002677 Nikto Web App Scan (web-application-attack) | 35 + 5 = **40** | redirect ตั้งแต่ครั้งแรก (prefilter ของ Nginx จับ UA ของ Nikto ได้ด้วย) | Decisions |
| 7 | `sqlmap -u "http://<defender>/?p=1" --batch --delay 0.2` | 2008538 Sqlmap Scan (attempted-recon) แล้วตามด้วย 2006446 UNION SELECT in URI / 2053467 ฯลฯ (web-application-attack / attempted-admin) | 25 + 5 = 30 (monitor) → payload ถัดไป 35 + 5 + 20 = 60 → รวม ≥ 40 | **redirect**; คำขอ payload ไปที่ Honeypot ไม่ถึงเว็บจริง | ใช้ `--random-agent` ก็ยังโดนจาก payload (โชว์ว่าไม่ได้พึ่ง User-Agent อย่างเดียว) |
| 8 | Burp Repeater: `GET /?s=<script>alert(1)</script>` | 2009714 Script tag in URI Possible XSS (web-application-attack, Major) | 35 + 5 = **40** | redirect ในคำขอเดียว | Burp เห็นหน้าตอบกลับจาก Honeypot, Decisions มี SID 2009714 |
| 9 | Burp Intruder: brute force `POST /xmlrpc.php` (`wp.getUsersBlogs`) | 2018754 WordPress xmlrpc.php wp.getUsersBlogs (attempted-admin) | 35 + 5 = **40** | redirect; ต่อจากนี้ทุกคำขอไป Rabbit Hole | |
| 10 | เดินตามเบาะแสใน Rabbit Hole ด้วยมือ (browser) | – (อยู่ใน Honeypot แล้ว) | – | Jev เลือกว่าเบาะแสถัดไปชี้ไปไหน (`clue_by = jev`) และหน้าตาไฟล์ (`knobs`) | ดูหัวข้อถัดไป |

## เส้นทาง Rabbit Hole ที่โชว์ได้ (ชุด WordPress)

```text
/  (หน้าแรก WordPress, generator 6.4.2)
 ├─ /readme.html ──────────────▶ /wp-login.php ──(login อะไรก็ได้)──▶ /wp-admin/index.php ──▶ โฟลเดอร์ backup (Jev เลือก)
 ├─ /wp-content/debug.log ─────▶ ไฟล์ config/รหัสผ่าน (Jev เลือก: wp-config.php~, .htpasswd.bak, ...)
 ├─ /wp-content/plugins/wp-file-manager/readme.txt ──▶ โฟลเดอร์ backup (Jev เลือก)
 ├─ /wp-content/uploads/  (listing) ──▶ dump wp_users, ไฟล์ลูกค้า WooCommerce, migration-notes.txt
 └─ /wp-json/wp/v2/users  (ชื่อผู้ใช้สำหรับ brute force)
```

พูดกับกรรมการ: ไฟล์ทุกชิ้นมีอยู่แล้ว Jev ไม่ได้สร้างไฟล์ Jev เลือกว่า "ช่องเบาะแส" ในไฟล์ที่ผู้โจมตีกำลังอ่านจะชี้ไปชิ้นไหน
ผู้โจมตีที่ล่ารหัสผ่านจะถูกชี้ไปทางไฟล์ config ส่วนคนที่ขโมยข้อมูลจะถูกชี้ไปทาง dump/export (เทียบได้ด้วย `tools/jev_ab_demo.py`)

## ปิดเดโมด้วยตัวเลข

1. ตาราง A/B/C จาก `tools/jev_ab_demo.py report traces/*.json` (ดู `docs/jev-ab-demo.md`)
2. ผล false positive จาก `tools/fp_check.py` (ดู `docs/suricata-false-positive-plan.md`)
3. ค่าใช้จ่าย Jev ต่อผู้โจมตี (ดู `docs/jev-patterns-pricing.md`)

## ซ้อม (ต้องทำก่อนวันจริง)

- ยิงแต่ละข้อ 1 รอบ แล้วจด SID ที่เกิดจริงและคะแนนจาก Decisions ลงตารางนี้ (แทนค่าคาด)
- ถ้าข้อไหนไม่เกิด alert ตามที่คาด: ตรวจว่า Suricata โหลดไฟล์กฎใหม่แล้ว (`suricata -T`) และ EVE เปิด `metadata`
- `tools/lab_attack_test.py` มีชุดทดสอบ 14 กรณีโจมตี + 6 กรณีปกติอยู่แล้ว ใช้รันเก็บตัวเลขอัตโนมัติได้
- SSH/Telnet (Cowrie) เลื่อนไป Pro 2 ตามที่อาจารย์บอก ถ้าจะโชว์ให้โชว์แค่ "SSH ครั้งแรกจาก IP นอก allowlist ไป Cowrie" เป็นเกริ่น
  และยังมีปัญหา `whoami`/MOTD ไม่ตรงกับ banner ที่ต้องแก้ก่อน

## รันซ้อมแบบอัตโนมัติ (เก็บตัวเลขจริงแทนค่าคาด)

1. Dashboard → Redirects → ปลด redirect ของ IP Kali (ให้เริ่มจาก 0 คะแนน)
2. บน Kali: `bash tools/demo_rehearsal.sh <IP Defender>` → ยิงทีละทูลตามลำดับในตาราง (เว้น 15 วินาทีระหว่างทูล)
   และเขียนเวลาเริ่ม/จบของแต่ละทูลลง `demo-timeline.jsonl` ผลของแต่ละทูลอยู่ใน `demo-<ทูล>.log` ทูลที่ไม่มีบนเครื่องจะถูกข้าม
3. คัดลอก `demo-timeline.jsonl` ไป Defender แล้ว
   `sudo python3 tools/demo_report.py --timeline demo-timeline.jsonl --ip <IP Kali> > demo-report.md`
   ได้ตาราง: SID ที่เกิดจริง, คะแนนสูงสุด, การตัดสินใจ, จำนวนคำขอที่ถึง Honeypot, ไฟล์ลวงที่เปิด — ต่อทูล
4. เอาตารางไปแทนคอลัมน์ "คาด" ด้านบน และใส่ในสไลด์ "ลำดับเดโม"

หมายเหตุ: ทุกทูลยิงจาก IP เดียวกัน คะแนนจึงสะสมต่อกัน (ตรงกับสถานการณ์จริงของแฮกเกอร์คนเดียว)
ถ้าต้องการดูทูลเดียวแบบเริ่มจาก 0 ให้ปลด redirect ก่อนทูลนั้นแล้วรันเฉพาะบรรทัดนั้นจากสคริปต์

## ตัวเลข Jev จริง (บน Defender)

`bash tools/pro1_lab_run.sh` — เช็กว่าออกไป api.typesafe.ai ได้ แล้วรันเทียบ fixed / fallback / jev 10 รอบต่อช่อง
ผลอยู่ที่ `evidence/ab/lab-real-<เวลา>.md|json`
