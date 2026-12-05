# First-request gate: ส่งคำขอโจมตีครั้งแรกไป Honeypot

## ปัญหาเดิม

Suricata ทำงานแบบ IDS คือแอบดู traffic ส่วน Nginx ส่งคำขอต่อไปเว็บจริงทันทีโดยไม่รอผล
Decision Engine จะเพิ่ม IP ลง map หลัง alert เกิดแล้ว คำขอแรกที่ทำให้เกิด alert จึงถึงเว็บจริงก่อนเสมอ
ถ้า exploit ใช้คำขอเดียวจบ (เช่น RCE ของ CVE ที่ยังไม่ได้ patch) เครื่องจริงจะโดนไปแล้ว
prefilter เดิมใน Nginx ช่วยได้แค่บางรูปแบบ (UA ของ sqlmap, Nikto, Nmap และ URI ที่มี `.htpasswd`, `union select`)

## วิธีทำงาน

ยังใช้ Suricata กฎ ET Open และ Decision Engine ตัวเดิม ที่เพิ่มมีแค่ให้ Nginx ถามก่อนส่งต่อ

```text
คำขอ -> Nginx (auth_request /__trap_gate) --ถาม--> gate ใน Decision Engine (127.0.0.1:9191)
            |                                        รอ alert ของ connection นี้ไม่เกิน 200 ms
            |                                        <- honeypot / real
            +-- honeypot -> ส่งคำขอนี้ไป Honeypot (เส้นทางเดียวกับ prefilter)
            +-- real     -> เว็บจริงตามปกติ
```

1. Nginx พักคำขอไว้ก่อนส่งต่อ แล้วส่ง `X-Trap-Flow` (IP และพอร์ตของ TCP connection ที่ Suricata เห็น) ไปถาม gate
   - HTTP พอร์ต 80: IP และพอร์ตของ client
   - HTTPS: connection บน hop ตรวจ (127.0.0.2 กับพอร์ตของ edge) เพราะ Suricata ตรวจ HTTPS ที่ hop นั้น
2. Decision Engine อ่าน `eve.json` ทุก 20 ms เมื่อมี gate และบันทึกการตัดสินใจทุกครั้งไว้ใต้ connection นั้น
   ก่อนสั่ง reload Nginx ซึ่งช้ากว่า
3. ถ้า connection นี้ได้ `redirect_web` ภายในเวลารอ gate ตอบ `honeypot` ทันที (ไม่ต้องรอจนครบ)
   Nginx ส่ง**คำขอเดียวกันนี้**ไป Honeypot ผ่าน `$trap_prefilter` ตัวเดิม
4. ถ้าครบเวลารอแล้วยังไม่มี alert ตอบ `real` คำขอไปเว็บจริงตามปกติ
5. IP ที่เพิ่งถูกตัดสิน redirect ก็ได้ `honeypot` ทันทีเหมือนกัน แม้ Nginx ยัง reload map ไม่เสร็จ

เกณฑ์ใช้ค่าเดิมทั้งหมด (threshold, คะแนนของกฎ, scan-only) gate แค่ทำให้ผลถึงก่อนคำขอผ่านไป
คำขอที่ได้แค่ `monitor` หรือ `allow` จึงยังไปเว็บจริง

## คำขอไหนต้องรอ

| คำขอ | รอ gate |
|---|---|
| GET/HEAD ไฟล์ static (css, js, รูปภาพ, ฟอนต์, วิดีโอ) ที่ไม่มี query string | ไม่รอ |
| GET/HEAD หน้าเว็บหรือ path อื่น | รอ (การโจมตีผ่าน path เช่น traversal หรือ URL ของ CVE มักไม่มี query) |
| คำขอที่มี query string | รอ |
| POST, PUT, DELETE ฯลฯ | รอ |
| IP ที่อยู่ใน map ของ Honeypot อยู่แล้ว | ไม่รอ (ไป Honeypot อยู่แล้ว) |

คำขอที่ต้องรอแต่ไม่มี alert จะช้าลงเท่ากับ `gate_wait_ms` (ค่าเริ่มต้น 200 ms)
คำขอที่มี alert จะได้คำตอบเร็วกว่านั้น

## กันการยิงท่วม

- Nginx จำกัด 20 คำขอ/วินาทีต่อ IP (burst 60) และ 40 connection ต่อ IP ที่ขอบ HTTP/HTTPS เกินแล้วได้ 429
- gate พักคำขอของ IP เดียวได้พร้อมกันไม่เกิน 8 คำขอ คำขอที่เกินไป Honeypot ทันที
  (การเปิดค้างหลายคำขอเสี่ยงพร้อมกันเป็นการโจมตี gate ในตัว)
- ถ้ามีคำขอรอพร้อมกันเกิน 256 คำขอ gate ตอบ `real` ทันทีโดยไม่รอ (fail open) เว็บจะได้ไม่ช้าสำหรับทุกคน
- Decision Engine รายงานเมื่อ Suricata ทิ้ง packet (`suricata_drops`) เพราะช่วงนั้นการตรวจไม่ครบ

## ความปลอดภัยของระบบ

- **Fail open**: ถ้า gate ไม่ตอบ, error หรือเกิน 1 วินาที Nginx ส่งคำขอต่อตามเส้นทางปกติ เว็บไม่ล่มเพราะ gate
  และ Decision Engine ยังเพิ่ม IP ลง map ตามเดิมหลัง alert
- gate ฟังเฉพาะ `127.0.0.1` และ `/__trap_gate` เป็น `internal` ภายนอกเรียกตรงไม่ได้
- gate ไม่เชื่อ header จาก client: `X-Trap-Flow` มาจากตัวแปรของ Nginx (`$realip_remote_addr`, `$realip_remote_port`)

## ตั้งค่า

Decision Engine (`lab.json`, `live.json`):

```json
"gate_port": 9191,
"gate_wait_ms": 200
```

`gate_port: 0` ปิด gate แล้ว Nginx จะ fail open ไปเส้นทางเดิม `gate_wait_ms` รับค่า 10–2000
พอร์ต 9191 เขียนไว้ใน `defender/nginx/adaptive-honeypot.conf.template` ถ้าเปลี่ยนต้องแก้ทั้งสองที่

## ข้อจำกัด

- **alert ที่ช้ากว่าเวลารอ** คำขอจะไปเว็บจริงก่อน แล้ว IP ถูก redirect ทีหลังเหมือนระบบเดิม
  เช่น กฎที่ต้องนับหลายครั้ง (threshold) หรือ Suricata ทำงานหนักจนช้า
- **body ที่ส่งช้า** Nginx ถาม gate หลังได้ header ครบ ถ้าส่ง body ตามมาช้ากว่าเวลารอ กฎที่ตรวจ body จะเกิดไม่ทัน
  HTTPS ไม่มีปัญหานี้ เพราะ edge รับ body ครบก่อนส่งเข้า hop
- **กฎที่ดูคำตอบของเซิร์ฟเวอร์** (`response`) เกิดหลังเว็บตอบแล้ว gate ช่วยไม่ได้
- คำขอที่ต้องรอจะช้าลงเท่ากับเวลารอ ถ้าไม่มี alert

## ติดตั้งและตรวจบน Defender

```bash
nginx -V 2>&1 | grep -o http_auth_request_module   # ต้องมี module นี้
nginx -V 2>&1 | grep -o http_realip_module
sudo systemctl restart adaptive-defender            # gate เริ่มพร้อม engine
curl -sI -H 'X-Trap-Flow: 192.0.2.1 1' http://127.0.0.1:9191/check   # 204, X-Trap-Verdict: real
sudo nginx -t && sudo systemctl reload nginx
```

ทดสอบจากเครื่องผู้โจมตีใน lab:

1. `curl "http://<outer>/?id=1%20SELECT%20CONCAT(0x71,user())%3B--"` ครั้งแรกต้องได้หน้าจาก Honeypot
   และ `adaptive_access.json` ต้องมี `"gate":"honeypot"` (SID 2011042 ได้ 40 คะแนนในคำขอเดียว และไม่อยู่ใน prefilter
   จึงพิสูจน์ว่า gate ทำงาน) กฎ SQLi ของ ET (2006446, 2011042) ต้องมี `;` (`%3B`) หลัง SELECT
   ถ้าไม่มี เช่น `?id=1 UNION SELECT 1,2--` จะไม่มีกฎ SQLi ตัวไหนติดเลย คำขอนั้นไปเว็บจริงตามกฎของ ET ไม่ใช่ gate เสีย
2. หน้าเว็บปกติต้องได้ `"gate":"real"` ดู `gate_ms` เพื่อวัดเวลาที่รอจริง
3. หยุด `adaptive-defender` แล้วเปิดหน้าเว็บ ต้องยังเปิดได้ (fail open)
4. ดู `gate_ms` ของคำขอที่ได้ `honeypot` หลายๆ ครั้ง ถ้าใกล้ `gate_wait_ms` บ่อย ให้เพิ่มเวลารอ
   หรือตรวจว่า Suricata เขียน `eve.json` ทันที (ใน eve-log ไม่ควรตั้ง `buffer-size` ใหญ่)
