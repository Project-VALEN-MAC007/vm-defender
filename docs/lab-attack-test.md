# ยิงทดสอบ lab และวัดผล

`tools/lab_attack_test.py` ยิงชุดทดสอบเดิมทุกครั้งจาก namespace ของผู้โจมตีบน Defender แล้ววัดผลจาก log จริง
ใช้เก็บตัวเลขไปใส่รายงาน และใช้ซ้ำหลังเปลี่ยนกฎหรือ config

```bash
sudo python3 tools/lab_attack_test.py --netns trap-attacker --target 192.168.56.10 --https
# ผลอยู่ที่ evidence/lab-tests/<เวลา>/report.md และ report.json
```

## ชุดทดสอบ

| กลุ่ม | กรณี |
|---|---|
| เว็บโจมตี 14 กรณี | SQLi ใน URL และ body, path traversal, `.env`, `.htpasswd`, ไฟล์ backup ของ WordPress, command injection, Log4Shell และ Shellshock ใน User-Agent, UA ของ sqlmap/Nikto/Nmap NSE, XSS, ThinkPHP RCE |
| เว็บปกติ 6 กรณี | หน้าแรก, หน้าทั่วไป, ค้นหา, login ปกติ, ไฟล์ static, API ที่มี query |
| SSH/Telnet 3 กรณี | SSH ครั้งแรกจาก IP นอก allowlist, SSH ถี่ด้วย banner libssh, Telnet login ผิด |

`--https` ยิงกรณีเว็บซ้ำทาง HTTPS ทุกกรณีใช้ IP ต้นทางใหม่ของตัวเอง (เพิ่มใน namespace ระหว่างทดสอบแล้วลบออก)
ผลของกรณีหนึ่งจึงไม่ไปกำหนดผลของอีกกรณี IP เริ่มที่ `192.168.56.150` ต้องไม่อยู่ใน allowlist หรือ never_redirect

## ตัวเลขที่ได้

| ค่า | ความหมาย |
|---|---|
| `detection_rate` | สัดส่วนกรณีโจมตีที่ Suricata แจ้งเตือน |
| `first_request_to_honeypot_rate` | สัดส่วนกรณีโจมตีที่คำขอแรกไป Honeypot เลย (gate, prefilter หรือ allowlist) |
| `redirect_rate` | สัดส่วนกรณีโจมตีที่ Decision Engine redirect IP |
| `false_positive_alert_rate` | สัดส่วนกรณีปกติที่มี alert |
| `false_positive_redirect_rate` | สัดส่วนกรณีปกติที่ถูก redirect |
| `gate_ms_median`, `gate_ms_max` | เวลาที่ Nginx พักคำขอ |

ท้ายรายงานมีตารางเทียบสิ่งที่ผู้โจมตีมองเห็นได้ระหว่างเครื่องจริงกับ Honeypot
(banner SSH, header `Server`/`X-Powered-By`, header ที่มีเฉพาะฝั่ง Honeypot) ถ้าคอลัมน์ same เป็น `NO`
ผู้โจมตีอาจรู้ว่าถูกส่งไป Honeypot

## ข้อควรรู้

- ชุดนี้เล็ก (ราว 24 กรณีต่อรอบ) ใช้ดูว่าระบบทำงานครบทุกส่วน ไม่ได้วัดอัตราตรวจจับของกฎทั้งชุด
  ถ้าต้องการตัวเลขสำหรับรายงานให้ยิงซ้ำหลายรอบ และเพิ่มการยิงด้วย sqlmap, Nikto, nuclei จริง
- ไฟล์ static ไม่ผ่าน gate จึงไม่ควรนับ `first_honeypot` ของกรณี static
- Cowrie log ต้องถูก sync มาที่ Defender แล้ว (`trap-sync-logs.timer` ทุก 5 วินาที) ถ้าไม่ครบให้เพิ่ม `--settle`
- กฎที่ดังผิดปกติจากการใช้งานจริง ให้ดูด้วย `tools/rule_noise_report.py` หลังเปิดโหมดเรียนรู้สักระยะ
