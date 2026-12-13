# Jev ใน TRAP: ตัดสินใจกี่แบบ และค่าใช้จ่าย (สำหรับเล่ม Pro 1)

ทุกตัวเลขในเอกสารนี้นับจากโค้ดใน repo (`defender/rabbit_hole/`) ตอนเขียน ถ้าแก้คลังไฟล์ลวงให้นับใหม่ด้วยคำสั่งท้ายเอกสาร

## 1. Jev คืออะไรในระบบนี้

Jev (TypeSafe AI) เป็น **decision model** ไม่ได้เขียนข้อความเอง เราส่ง `state` (ข้อความสรุปพฤติกรรม) กับ `questions`
(คำถามแบบมีตัวเลือก) ไปใน request เดียว Jev ตอบเป็นความน่าจะเป็นของแต่ละตัวเลือก + confidence
TRAP จึงคุมได้ว่า Jev "เลือกได้เฉพาะสิ่งที่เราเตรียมไว้" และสร้างเนื้อหาใหม่ไม่ได้

มีสองที่ที่เรียก Jev

| ที่ | ไฟล์ | ถามอะไร | ผล |
|---|---|---|---|
| Planner (Defender) | `planner.py` | เบาะแสแต่ละช่อง + knob + เป้าหมายผู้โจมตี | แผนต่อ IP → `rabbit-hole-plan.json` → sync ไป Honeypot |
| วิเคราะห์ session (Dashboard) | `jev.py` → `profile()` | 4 คำถามเกี่ยวกับ session | แสดงในหน้า Rabbit Hole |

## 2. Jev ตัดสินใจได้กี่แบบ (แพตเทิร์น)

### 2.1 ประเภทคำถาม 4 แบบ

| แพตเทิร์น | ชนิดคำถาม | ตัวเลือก | ใช้ทำอะไร |
|---|---|---|---|
| **A. เลือกเบาะแส** (clue slot) | `choice` | ชิ้นในคลังที่เข้าเงื่อนไขช่องนั้น (หมวด/ชนิด/อยู่ใต้ path) | ช่อง `{{clue:x}}` ในไฟล์ลวงจะชี้ไปชิ้นไหน |
| **B. หน้าตาไฟล์ลวง** (knob ระดับ 2) | `choice` | `style` 5 × `richness` 3 × `naming` 4 | ปรับข้อความ/ขนาด/ชื่อไฟล์ทั้ง session |
| **C. เป้าหมายผู้โจมตี** (goal) | `choice` | 6 แบบ | ใส่ในแผนและ log ใช้วิเคราะห์ |
| **D. ประเมิน session** | `choice` + `noul` (ใช่/ไม่ใช่) | intent 6, automated, skill, engaged | หน้า Dashboard |

### 2.2 รายละเอียดตัวเลือก

- **knob** (`knobs.py`): `style` = plain / forgotten / urgent / handover / casual (เว็บ + SSH/Telnet),
  `richness` = normal / rich ×2.5 / bulk ×5 (เว็บ), `naming` = as_is / dated / final / bak (เว็บ)
  → หน้าตาไฟล์ลวงต่าง ๆ ได้ **5 × 3 × 4 = 60 แบบต่อ session**
- **goal / intent**: recon, credential_hunting, data_theft, exploitation, persistence, other
- **ช่องเบาะแส**: เลือกจาก 8 หมวด (recon, notes, backup, config, credential, api, admin, data)

### 2.3 ขนาดของ "พื้นที่ตัดสินใจ" ตามชุดไฟล์ลวง

| ชุด (`organization.industry`) | โปรโตคอล | ชิ้นในคลัง | ช่องเบาะแส | ตัวเลือกเฉลี่ยต่อช่อง | มากสุด | ทางเข้า (entry) |
|---|---|---:|---:|---:|---:|---:|
| general | เว็บ | 21 | 21 | 3.5 | 9 | 4 |
| general | SSH/Telnet | 12 | 8 | 2.9 | 5 | 3 |
| **wordpress** | เว็บ | 42 | 38 | 4.6 | 15 | 13 |
| **wordpress** | SSH/Telnet | 16 | 10 | 3.2 | 6 | 5 |
| hospital (ตัวอย่างชุดอื่น) | เว็บ | 30 | 27 | 4.4 | 14 | 7 |

ข้อสังเกตสำหรับเล่ม: พอใส่ชุด WordPress ช่องเบาะแสเพิ่มจาก 21 เป็น 38 และตัวเลือกต่อช่องจาก 3.5 เป็น 4.6
Jev จึงมี "ทางให้เลือก" มากขึ้น ถ้าคลังเล็ก (ช่องละ 1–2 ตัวเลือก) Jev กับ fallback จะแทบไม่ต่างกัน
นี่คือเหตุผลที่ต้องทำ template ให้หลากหลายก่อน แล้วค่อยวัดผล Jev

### 2.4 กฎที่คุม Jev (กันไม่ให้ "โยนทุกอย่างให้ Jev")

- ใช้คำตอบเมื่อ confidence ≥ `min_confidence` (0.5) หรือถ้าต่ำกว่าแต่ ≥ `min_confidence_floor` (0.3) ต้องนำอันดับสองอย่างน้อย `min_margin` (0.2)
  ไม่ผ่านก็ใช้ fallback ทันที (decoy ไม่รอ Jev)
- คำถามต่อ request ≤ 12 ช่อง, เรียกได้ ≤ 30 ครั้ง/IP/ชั่วโมง, ถามซ้ำเมื่อพฤติกรรมเปลี่ยนเท่านั้น (hash ของ state)
- ช่องที่แสดงให้ผู้โจมตีเห็นแล้วจะล็อก (frozen) แผนที่มาทีหลังเปลี่ยนไม่ได้, knob ล็อกภายในคำขอที่ 2
- state ไม่มี IP/ค่าที่ผู้โจมตีพิมพ์: path/query/User-Agent/คำสั่ง shell ส่งเป็นป้าย (`redact.py`)

### 2.5 วิธีนับ "Jev ใช้แพตเทิร์นไหนจริง" จาก log

plan log (`/var/log/trap/rabbit-hole-plan.jsonl`) มี `picks`, `knobs`, `goal`, `low` ต่อการเรียก
ให้ AI (หรือสคริปต์) สรุป: Jev ตอบ goal อะไรบ่อย, ช่องไหนผ่านเกณฑ์/ไม่ผ่าน (`low`), knob ค่าไหนถูกเลือก
ตัวอย่างคำสั่งนับ:

```bash
python3 - <<'EOF'
import json, collections
goal, knobs, low = collections.Counter(), collections.Counter(), 0
for line in open("/var/log/trap/rabbit-hole-plan.jsonl"):
    o = json.loads(line)  # {"event": "rabbit_hole.plan", "source_ip", "goal", "picks", "knobs", "low", ...}
    goal[o.get("goal")] += 1; low += len(o.get("low") or [])
    for k in o.get("knobs") or []: knobs[(k["knob"], k["value"])] += 1
print(goal.most_common(), knobs.most_common(), "low-confidence:", low)
EOF
```

(field มาจาก `planner.py` → `_log()`: `timestamp`, `event`, `source_ip` + ผลของ `plan_attacker()`; บรรทัดที่เป็น `error`/`skipped` จะไม่มี goal)

## 3. ค่าใช้จ่าย (Pricing)

### 3.1 ราคาของ Jev

- คิดเงินตาม token ขาเข้าเท่านั้น: **$0.042 ต่อ 1 ล้าน token ($42 ต่อพันล้าน)** ขาออกไม่คิดเงิน
  (ประกาศตอนเปิดตัว 15 ก.ย. 2026; รุ่น jev-1.13/1.14/jev-latest ราคาเดียวกัน)
- ไม่มีแพ็กเกจรายเดือนหรือ free tier แบบสมัครเอง ต้องเติมเงินผ่าน console.typesafe.ai
- rate limit ที่ประกาศ: 250,000 token/วินาที, 1,200 request/นาที; context ประมาณ 32K–65K token

> แหล่ง: บทความรวมราคาของ flaviocopes.com, eesel.ai, Vercel AI Gateway (ตรวจเมื่อ 12 ธ.ค. 2026)
> ควรแคปหน้า console ของเราเองใส่ภาคผนวกด้วย เพราะ TypeSafe ยังไม่มีหน้าราคาอย่างเป็นทางการ

### 3.2 TRAP ใช้กี่ token ต่อครั้ง (วัดจากโค้ด)

ประกอบ request จริงจาก `Planner.state()` + `Planner.questions()` ผู้โจมตีทำ 20 คำขอ แล้วนับ ~4 ตัวอักษร/token

| กรณี | ขนาด request | ประมาณ token | ค่าใช้จ่ายต่อครั้ง |
|---|---:|---:|---:|
| คลัง general ครั้งแรก (5 ช่อง + 3 knob + goal) | 14,218 ตัวอักษร | ~3,600 | ~$0.00015 |
| คลัง wordpress ครั้งแรก (9 ช่อง + 3 knob + goal) | 22,700 ตัวอักษร | ~5,700 | ~$0.00024 |
| ครั้งถัดไป (เหลือ 3 ช่อง ไม่มี knob) | ~10,000–11,000 | ~2,500–2,700 | ~$0.00011 |

กรณีแย่สุดต่อผู้โจมตี 1 IP: เรียกเต็ม 30 ครั้ง/ชม. × ~5,700 token ≈ 171,000 token ≈ **$0.0072 ต่อชั่วโมง**
1 ดอลลาร์จึงจ่ายได้ประมาณ 4,000–9,000 ครั้ง ขึ้นกับขนาดคลัง

### 3.3 ที่ใช้จริงในโปรเจกต์

- เติมเงินไป 100 บาท ใช้มา 2 เดือน (ทดสอบ + เดโม) ยังเหลือ → ให้แคปหน้า usage จาก console ใส่เล่ม
  (จำนวน request, token, ยอดที่ใช้จริง) แทนตัวเลขประมาณข้างบน
- Planner เรียก Jev เฉพาะตอนมีผู้โจมตีที่ถูก redirect และพฤติกรรมเปลี่ยน ไม่ได้เรียกทุก request
  ค่าใช้จ่ายจึงขึ้นกับจำนวนผู้โจมตี ไม่ใช่ปริมาณ traffic ทั้งหมด

### 3.4 สิ่งที่ทดลองไปแล้ว (ใส่ในบท "การทดลอง")

| วันที่ | ทดลอง | ผล |
|---|---|---|
| 8 ธ.ค. 2026 | Production `e809b0f`: plan knobs จากเครื่อง CyberRoom | naming=bak (0.69), richness=normal (0.91), style=plain (0.45 → ใช้ fallback/margin) PASS |
| 12 ธ.ค. 2026 | `tools/jev_ab_demo.py lab --jev stub` | ระบบส่งแผนถึง decoy, knob ล็อกเป็น jev — รอรันด้วย Jev จริงเพื่อได้ตัวเลขเทียบ |

## 4. นับใหม่เมื่อคลังเปลี่ยน

```bash
python3 tools/jev_ab_demo.py lab --jev stub   # ตรวจว่าทุกอย่างยังต่อกันได้
python3 -m unittest tests.test_rabbit_wordpress tests.test_rabbit_industry
```

ตาราง 2.3 สร้างจาก `config.pool(protocol=...)` + `pool.candidates()` (ดูสคริปต์ในประวัติงาน 12 ธ.ค. 2026)
