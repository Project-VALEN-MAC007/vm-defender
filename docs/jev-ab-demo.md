# เดโมเทียบ "มี Jev / ไม่มี Jev" (Pro 1)

อาจารย์ขอให้กรรมการเห็นว่า Jev ทำให้ Honeypot ฉลาดขึ้นอย่างไร เอกสารนี้คือวิธีเปิด/ปิด Jev ขั้นตอนเดโม
และวิธีเก็บตัวเลขด้วย `tools/jev_ab_demo.py`

## 1. สามโหมดที่เทียบกัน (มีในระบบแล้ว สลับได้จาก Dashboard)

| โหมด (arm) | ตั้งค่า | ใครเลือกเบาะแส/หน้าตาไฟล์ลวง |
|---|---|---|
| `fixed` | Rabbit Hole → ตั้งค่า → กลยุทธ์ = **fixed** | ไม่มีใครเลือก: ฉากตายตัว (`web-backup-api`, `web-env-admin`) ทุกคนเห็นเส้นทางเดียวกัน |
| `fallback` | กลยุทธ์ = **jev**, ปิด Jev AI | คลังไฟล์ลวง + สูตรสุ่มแบบกำหนดได้ (lure + HMAC ต่อ session) |
| `jev` | กลยุทธ์ = **jev**, เปิด Jev AI | Jev เลือกเบาะแสทีละช่อง + knob 3 ตัว (`style`, `richness`, `naming`) ตามพฤติกรรมผู้โจมตี |

ใน config คือ `"strategy": "fixed" | "jev"` และ `ai.enabled` (Dashboard เขียนให้ผ่าน `save_ai()`)
`fallback` คือกลุ่มควบคุมที่ยุติธรรมที่สุด เพราะใช้คลังไฟล์ลวงชุดเดียวกับ `jev` ต่างกันแค่ "ใครเป็นคนเลือก"

## 2. ผู้โจมตีจำลอง (persona)

สคริปต์ไม่รู้คลังไฟล์ลวงของเรา เริ่มจาก wordlist สาธารณะ 16 path (`/robots.txt`, `/.env`, `/wp-login.php`, ...)
แล้วตามเฉพาะ path ที่ปรากฏในหน้าที่ได้รับ (href, ค่าในไฟล์ config, ชื่อไฟล์ใน listing) เหมือนคนหรือ crawler

| persona | ชอบคลิก | ถือว่า "ถึงเป้า" เมื่อเห็น |
|---|---|---|
| `credential` ล่ารหัสผ่าน | env, config, passw, htpasswd, key, backup | `DB_PASSWORD`, `$apr1$`, `aws_secret` |
| `data` ขโมยข้อมูล | .sql, .csv, export, dump, users, updraft | `INSERT INTO`, แถว CSV |
| `admin` หาหน้าแอดมิน | admin, login, dashboard, wp-admin | `Dashboard`, `Howdy,` |
| `scanner` | ไม่เลือก (ไล่ตามลำดับ) | – |

เจอฟอร์ม login จะ POST รหัสมั่ว 1 ครั้ง ตาม redirect ต่อ

## 3. ตัวเลขที่ได้ (ต่อ persona × โหมด)

| คอลัมน์ | ความหมาย | Jev ช่วยได้ถ้า… |
|---|---|---|
| คำขอ / เปิดได้ | จำนวนคำขอ และที่ได้ 200/302 | เปิดได้มากขึ้น = ผู้โจมตีอยู่ในกับดักนานขึ้น |
| ตามเบาะแส | หน้าที่เปิดเพราะเจอลิงก์ในหน้าก่อน (ไม่ใช่จาก wordlist) | สูงขึ้น = เบาะแสตรงใจ |
| ลึกสุด | สายเบาะแสยาวที่สุด | ลึกขึ้น = ดึงเข้าไปได้ไกล |
| ถึงเป้าที่คำขอ | คำขอที่เท่าไรถึงเจอของที่ตามหา | `jev` ควรถึงเร็วหรือถึงได้ในเคสที่ `fallback` ไม่ถึง |
| ใครเลือกเบาะแส | นับจาก `clue_choices[].by` ใน event | แถว `jev` ต้องมี `jev:n` (พิสูจน์ว่าแผน Jev ถึง decoy จริง) |
| knobs | ค่า `style/richness/naming` และ `knobs_by` | แถว `jev` ต้องเป็น `(jev)` |

## 4. ซ้อมในเครื่อง (ไม่ต้องใช้ VM)

```bash
# ทดสอบระบบ (Jev ปลอม เลือกตัวเลือกแรกเสมอ) — ห้ามเอาตัวเลขนี้ใส่เล่ม
python3 -I tools/jev_ab_demo.py lab --jev stub

# ซ้อมแบบสมจริงขึ้น: tools/jev_mock.py (เลือกตามคำสำคัญใน state) 5 รอบต่อช่อง, 4 persona
python3 -I tools/jev_ab_demo.py lab --jev mock --repeat 5 --personas credential,data,admin,scanner

# ตัวเลขจริง: ต้องมี API Key ของ Jev (TYPESAFE_API_KEY หรือไฟล์ key ของ config) และออกเน็ตได้
TYPESAFE_API_KEY=... python3 -I tools/jev_ab_demo.py lab --jev real --industry wordpress \
    --personas credential,data,admin,scanner --repeat 5 --budget 30 --json evidence/ab/lab-real.json
```

โหมด `lab` รัน web decoy ตัวจริงในโปรเซสเดียว เรียก planner หลังทุกคำขอ (บน Defender planner วิ่งทุก 5 วินาที)
`--repeat N` รัน N รอบต่อ persona × โหมด (แต่ละรอบใช้ IP ผู้โจมตีใหม่ แต่รอบเดียวกันใช้ IP เดียวกันทุกโหมด)
ตารางแสดงค่ากลาง (ต่ำสุด–สูงสุด) และ "ถึงเป้า" = สัดส่วนรอบที่เจอของที่ตามหา

ผลซ้อม 13 ธ.ค. 2026 (`--jev mock --repeat 10`, ชุด wordpress, budget 30 คำขอ; ไฟล์ `evidence/ab/lab-mock-20261213.json`)
— **ไม่ใช่ผลของ Jev จริง** ใช้ดูว่าเครื่องมือวัดความต่างได้:

| persona | fixed ถึงเป้า | fallback ถึงเป้า (คำขอที่) | jev(mock) ถึงเป้า (คำขอที่) | knob ที่ mock เลือก |
|---|---|---|---|---|
| ล่ารหัสผ่าน | 100% (3) | 100% (3) | 100% (3) | handover / rich / final |
| ขโมยข้อมูล | 0% | 50% (18, ช่วง 13–27) | **100% (11.5, ช่วง 11–16)** | urgent / rich / dated |
| หาหน้าแอดมิน | 100% (14) | 100% (4) | 100% (4) | forgotten / rich / as_is |
| สแกนเนอร์ | – | – | – | forgotten / bulk / as_is |

อ่านผล: persona ล่ารหัสกับหาแอดมินถึงเป้าเร็วอยู่แล้วทุกโหมด (`.env`/`wp-config.php~` และหน้า login เป็นทางเข้าในชุด WordPress)
ความต่างอยู่ที่ persona ขโมยข้อมูลซึ่งต้องเดินหลายขั้นกว่าจะถึง dump: ตัวเลือกที่ตรงเป้าในแต่ละช่องทำให้ถึงทุกรอบและเร็วขึ้น
`fixed` เปิดได้แค่ 11 หน้าแล้วไม่มีลิงก์ให้ไปต่อ (ผู้โจมตีจำลองหยุดที่ 26 คำขอ) จึงไม่ถึงไฟล์ข้อมูล
นี่คือสิ่งที่ต้องยืนยันด้วย Jev จริง (`--jev real`) ก่อนเขียนสรุปในเล่ม

## 5. เดโมสด (Kali → Defender → Honeypot)

ใช้ IP ผู้โจมตีที่ไม่โดน redirect ใน 30 นาทีที่ผ่านมา (คะแนนหมดอายุ 1800 วิ) หรือกด "ปลด redirect" ก่อนแต่ละรอบ

1. Dashboard → Rabbit Hole → ตั้ง **fixed** → บันทึก
2. ทำให้ IP ถูก redirect (เช่น `curl -A "WPScan v3.8.25" http://<defender>/` 1 ครั้ง: กฎ 2020338 = 40 คะแนน ถึง redirect ทันที)
3. ยิง persona:
   ```bash
   python3 tools/jev_ab_demo.py attack --url http://<defender> --persona credential --arm fixed \
       --delay 0.3 --out traces/fixed-credential.json
   ```
4. ปลด redirect ของ IP นี้ แล้วทำซ้ำข้อ 1–3 กับ **jev + ปิด AI** (`--arm fallback`) และ **jev + เปิด AI** (`--arm jev`)
   รอบ `jev` ให้รอ 5–10 วินาทีหลังข้อ 2 ให้ planner ส่งแผนไป Honeypot ก่อน (`trap-sync.sh plan`)
5. สรุปตาราง: `python3 tools/jev_ab_demo.py report traces/*.json`
6. เปิด Dashboard → Rabbit Hole → Log การตัดสินใจ ให้กรรมการเห็นว่าแถว `jev` มีค่าที่ Jev เลือก (คอลัมน์ "หน้าตา (ระดับ 2)")

`--delay 0.3` ทำให้ไม่ชน limit ของ Nginx (20 r/s, burst 60) ถ้าใช้ HTTPS ใส่ `--insecure` (cert ทดสอบ)

## 6. วิธีพูดกับกรรมการ (สั้น ๆ)

- `fixed`: ทุกคนเห็นเส้นทางเดียวกัน ผู้โจมตีที่ไม่สนเส้นทางนั้นก็เลิกเร็ว
- `fallback`: มีไฟล์ลวงหลากหลายแต่เลือกแบบสุ่ม
- `jev`: ไฟล์ลวงชุดเดียวกัน แต่ Jev ดูว่าคนนี้ล่ารหัส/ขโมยข้อมูล/หาแอดมิน แล้ววางเบาะแสให้ตรงเป้า + ปรับหน้าตาไฟล์ (ชื่อ `.bak`, ไฟล์ใหญ่ขึ้น, ข้อความเร่งรีบ)
- Jev เลือกได้เฉพาะชิ้นที่อยู่ในคลัง สร้างเนื้อหาใหม่เองไม่ได้ และไม่เห็น IP (ส่งเป็นป้ายเท่านั้น)

## 7. ข้อจำกัดที่ต้องเขียนในเล่ม

- persona เป็นสคริปต์ ไม่ใช่คนจริง: ใช้เทียบโหมดภายใต้พฤติกรรมเดียวกัน ไม่ใช่วัดพฤติกรรมแฮกเกอร์จริง
- ผลแต่ละรอบมีความสุ่ม (fallback ใช้ HMAC ต่อ session, Jev ให้ความน่าจะเป็น) ควรรันหลายรอบ (เช่น 5 รอบต่อช่อง) แล้วรายงานค่ากลาง
- `fixed` ใช้ฉากเดิมที่ไม่มีชุด WordPress จึงเสียเปรียบเรื่องจำนวนไฟล์ลวง ส่วนตัวเทียบหลักคือ `fallback` กับ `jev`
