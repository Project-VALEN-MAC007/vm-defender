# แผนทดสอบ False Positive ของกฎ Suricata (8,496 กฎ)

## ทำไมต้องทำก่อน Pro 1

- เล่ม V1.0.2 ยังเขียนว่าใช้ ET Open 13 กฎ แต่ระบบจริงใช้ **8,496 กฎ** (ET Open รุ่น 11347 ออก 2 ธ.ค. 2026)
- กฎเยอะ = จับได้มากขึ้น แต่คนปกติอาจโดน redirect ไป Honeypot (ลูกค้าจริงเห็นเว็บปลอม) กรรมการถามแน่
- **อย่าพูดว่า "ให้ AI คัดกฎมา"** ความจริงคือสคริปต์ `tools/build_et_open.py` คัดตามเกณฑ์ที่ตรวจซ้ำได้:
  เลือกกฎที่เปิดอยู่ใน ET Open (52,707 กฎ) ที่เป็นบริการ HTTP/HTTPS/TLS/SSH/Telnet และเครื่องเราเป็นฝั่งเซิร์ฟเวอร์
  ตัดกฎที่ซ้ำกัน และ ET ปิดไว้เพราะ FP สูงอีก 1,363 กฎไม่ได้ใส่ (รายละเอียด `defender/suricata/et-open-selection.md`)

## สิ่งที่มีกันไว้แล้วในระบบ (เล่าให้กรรมการฟัง)

| กลไก | ผล |
|---|---|
| หมวด INFO/POLICY/HUNTING ระดับ Informational/Minor ได้แค่ +5/+10 | คนที่เปิด path แปลก ๆ ไม่ถึง redirect (40) ในครั้งเดียว |
| คำขอเดียวตรงหลายกฎ นับครั้งเดียว (ใช้คะแนนสูงสุด) | กฎ SQLi 5 กฎตรงคำขอเดียวไม่บวกเป็น 175 |
| scan-only (`scan_only_signatures`) | การสแกนพอร์ตได้แค่ monitor |
| คะแนนลด 1/นาที, หมดอายุ 30 นาที | ไม่ติด redirect ถาวร |
| learning mode + `would_action` | เปิดระบบโดยไม่ redirect ใคร แต่บันทึกว่า "จะ redirect" เพื่อหา FP |
| never_redirect / allowlist | เครือข่ายของมหาวิทยาลัย/แอดมินไม่ถูก redirect |

## วิธีวัด (3 ชั้น)

### ชั้นที่ 1 — ชุดปกติที่มีอยู่แล้ว (`tools/lab_attack_test.py`)

มี 6 กรณีปกติ (หน้าแรก, หน้าทั่วไป, ค้นหา, login ปกติ, static, API ที่มี query) รายงาน
`false_positive_alert_rate` และ `false_positive_redirect_rate` ให้อัตโนมัติ — รันก่อนเป็นค่าพื้นฐาน

### ชั้นที่ 2 — traffic ปกติที่ "หน้าตาเหมือนโจมตี" (`tools/fp_check.py`, ใหม่)

26 คำขอต่อรอบ × หลายรอบ × 4 browser จากเครื่องที่ไม่ใช่ผู้โจมตี ใส่เคสที่มักทำให้กฎเว็บดังผิด:
คำค้นที่มี `'` (O'Reilly), คำว่า select/union/drop, `1=1`, แท็ก `<b>`, ภาษาไทย, comment ที่มี `'`,
login ผิด 1 ครั้ง, REST API ที่ธีมเรียก, robots/sitemap/feed, ajax ของ WooCommerce, 404 ปกติ

```bash
# บนเครื่อง client ปกติ (เช่น CyberRoom หลังปลด redirect) ยิงผ่าน Defender ไปเว็บจริง
python3 tools/fp_check.py browse --url http://<defender> --rounds 5 --out fp/benign.jsonl
# คัดลอก eve.json + decisions.jsonl จาก Defender แล้วสรุป
python3 tools/fp_check.py report --ip <IP ของ client ตามที่ Defender เห็น> \
    --eve eve.json --decisions decisions.jsonl --sent fp/benign.jsonl > fp/report.md
```

ผลที่ได้: alert กี่ครั้งจากกี่ SID, คะแนนสูงสุด, ถึง monitor/redirect ไหม, และตาราง SID ที่ดังพร้อมตัวอย่าง URL
คำสั่ง `report` คืนค่า 1 ถ้าคนปกติถูก redirect (ใช้ใน CI/สคริปต์ได้)

### ชั้นที่ 3 — traffic จริง (learning mode)

เปิด learning mode 2–3 วันกับเว็บจริงที่มีคนใช้ แล้วรัน

```bash
python3 tools/rule_noise_report.py --eve /var/log/suricata/eve.json \
    --decisions /var/log/adaptive-defender/decisions.jsonl --out evidence/rule-noise
```

สคริปต์นี้มีอยู่แล้ว: หากฎที่ดังกับหลาย IP โดยที่ IP เหล่านั้นไม่โดนกฎอื่นเลย (ลักษณะของ FP) และเสนอ SID ให้เป็น scan-only

## เกณฑ์ผ่าน (เสนอให้อาจารย์เห็นชอบ)

| ตัวชี้วัด | เกณฑ์ |
|---|---|
| คนปกติถูก redirect (`false_positive_redirect_rate`) | **0%** ในชั้นที่ 1 และ 2 |
| คนปกติมี alert | ≤ 10% ของคำขอ (ชั้นที่ 2) และไม่มี SID priority 1 |
| ตรวจจับการโจมตี (`detection_rate` จาก 14 กรณี) | ไม่ลดลงเมื่อเทียบกับก่อนปรับกฎ |

## เมื่อเจอกฎที่ดังผิด

1. ดูว่าเป็นกฎหมวดไหน: INFO/POLICY → ปล่อยไว้ได้ (คะแนนต่ำ), หมวดโจมตี → ตรวจ URL ตัวอย่าง
2. ทางเลือกตามลำดับ: ใส่ใน `scan_only_signatures` (ยังแจ้งเตือน แต่ไม่ redirect เอง) → threshold/suppress ใน Suricata → ปิด SID ผ่าน Dashboard
3. รัน `fp_check` และ `lab_attack_test` ซ้ำ แล้วบันทึก "ก่อน/หลัง" ลงตารางในเล่ม

## ตารางที่ต้องใส่เล่ม (บทผลการทดลอง)

| รอบ | กฎ | คำขอปกติ | alert | SID ที่ดัง | monitor | redirect | กรณีโจมตีที่จับได้ |
|---|---|---:|---:|---|---:|---:|---:|
| 1 | 8,496 (ค่าเริ่มต้น) | | | | | | /14 |
| 2 | หลังปรับ | | | | | | /14 |
