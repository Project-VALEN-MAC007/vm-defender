# ออกแบบ Log กลาง (Unified Log), Database และหน้า UI พฤติกรรมผู้โจมตี

อาจารย์ขอ: เก็บ log เป็น JSON รูปแบบเดียวกันทุกแหล่ง, ออกแบบ Database เอง, และหน้า UI ที่บอกว่าผู้โจมตี
เข้ามาเมื่อไร ออกไปเมื่อไร ทำท่าไหน และ "ดิ้นรนใน Trap" อย่างไร (บอกว่าตอนนี้คิดโครงสร้างไว้ก่อนก็พอ)
ต้นแบบที่รันได้แล้ว: `tools/unify_logs.py` (อ่าน log เดิม → `unified.jsonl` + SQLite)

## 1. ตอนนี้ log อยู่ที่ไหนบ้าง (แยก 6 แหล่ง)

| แหล่ง | ไฟล์ (Production) | บอกอะไร | คีย์ผู้โจมตี |
|---|---|---|---|
| Suricata | `/var/log/suricata/eve.json` | alert: SID, ชื่อกฎ, priority, URL | `src_ip` (HTTPS ใช้ `X-Trap-Client-IP`) |
| Decision Engine | `/var/log/adaptive-defender/decisions.jsonl` | คะแนน, action (allow/monitor/redirect), เหตุผล | `source_ip` |
| Web decoy (Rabbit Hole) | `web.jsonl` (sync จาก Honeypot) | path, ไฟล์ลวงที่เปิด, depth, ตามเบาะแสไหม, `clue_choices`, `knobs` | `source_ip` + `session_id` |
| Cowrie | `/var/log/cowrie/cowrie.json` | connect, login, คำสั่งที่พิมพ์, ดาวน์โหลด | `src_ip` + `session` |
| Shell decoy | `/var/log/cowrie/trap-rabbit-shell.jsonl` | ไฟล์ลวงที่ cat ใน SSH/Telnet | `source_ip` + `session_id` (ตรงกับ Cowrie) |
| Jev planner | `/var/log/trap/rabbit-hole-plan.jsonl` | Jev ตอบอะไร (goal, picks, knobs, low, latency) | `source_ip` |

ปัญหา: ชื่อ field ไม่ตรงกัน (`src_ip` / `source_ip`, `timestamp` / `start_time`), ไม่มี "ขั้นของการโจมตี" ร่วมกัน
จึงวาดเส้นเวลาของผู้โจมตีคนเดียวข้ามแหล่งไม่ได้ (เล่ม V1.0.2 §1.5 เขียนว่า "เก็บรวมใน JSON" แต่จริงคือ JSONL แยกแหล่ง)

## 2. Schema กลาง `trap.event.v1` (1 บรรทัด = 1 เหตุการณ์)

```json
{
  "schema": "trap.event.v1",
  "ts": "2026-12-12T16:03:11.204+00:00",
  "source": "web_decoy",              // suricata | decision_engine | web_decoy | cowrie | shell_decoy | jev_planner
  "attacker": "A-3f9c1e",             // นามแฝงจาก HMAC ของ IP — IP จริงอยู่ในไฟล์ต้นทางเท่านั้น
  "session": "s-9a1...",              // session ของ decoy/Cowrie (ไม่มีใน alert/decision)
  "protocol": "https",
  "stage": "credential",              // recon | discovery | exploit | credential | collection | persistence | other
  "action": "read_file",              // alert | redirect_web | read_file | submit_form | cowrie.command.input | plan ...
  "target": "/wp-config.php~",        // path, คำสั่ง, ชื่อผู้ใช้
  "category": "config",               // หมวดไฟล์ลวง (8 หมวด)
  "status": 200,
  "detection": {"sid": 2009714, "signature": "...", "priority": 1, "et_severity": "Major"},
  "risk": {"score": 40, "reason": "...", "sid": 2009714, "would": null},
  "decoy": {"node": "wp-config-tilde", "depth": 3, "followed_clue": true, "clue_from": "wp-debug-log"},
  "jev": {"clue_by": ["jev"], "knobs": {"naming": "bak"}, "knobs_by": {"naming": "jev"}, "goal": "credential_hunting"},
  "raw": {"file": "web.jsonl", "line": 1842}  // ย้อนกลับไปดู log ต้นฉบับได้
}
```

### ขั้นของการโจมตี (stage) — กำหนดจากกฎตายตัว อธิบายในเล่มได้

| stage | มาจาก | ตัวอย่าง |
|---|---|---|
| `recon` | alert หมวด SCAN/USER_AGENTS, คำสั่ง `whoami` `uname` `ls` `id` | nmap, wpscan, nikto |
| `discovery` | เปิดไฟล์ลวงหมวด recon/notes/backup/api/admin, alert INFO/POLICY | `/robots.txt`, `/wp-content/uploads/` |
| `exploit` | alert EXPLOIT/SQL/XSS/WEB_SPECIFIC_APPS, decision redirect | sqlmap, `<script>` |
| `credential` | เปิดไฟล์หมวด config/credential, POST ฟอร์ม login, Cowrie login, `cat` ไฟล์รหัส | `wp-config.php~`, `.htpasswd.bak` |
| `collection` | เปิดไฟล์หมวด data, `mysqldump`, `tar` | dump `wp_users`, ไฟล์ลูกค้า |
| `persistence` | alert ATTACK_RESPONSE/webshell, `wget` `curl` `crontab` `authorized_keys` | ดาวน์โหลดมัลแวร์ |

เทียบได้กับ tactic ของ MITRE ATT&CK (Reconnaissance, Discovery, Initial Access, Credential Access, Collection, Persistence)
ใส่อ้างอิงในบทที่ 2 ได้

## 3. Database (SQLite — มากับ Python ไม่ต้องติดตั้งเพิ่ม เข้ากับ Dashboard ที่เป็น stdlib)

ต้นแบบใน `unify_logs.py` มีตาราง `events` + view `attacker_summary` แผนเต็มสำหรับ Pro 2:

```text
attackers(attacker PK, first_seen, last_seen, country?, tools[], goal_jev, max_risk)
sessions(session PK, attacker FK, protocol, started, ended, dwell_s, requests, max_depth, followed_clues, reached_loot)
events(id PK, ts, source, attacker FK, session FK, stage, action, target, category, status,
       sid, risk_score, decoy_node, decoy_depth, followed_clue, jev JSON, raw_file, raw_line)
alerts(id PK, event FK, sid, signature, priority, et_severity)
jev_plans(id PK, ts, attacker FK, goal, goal_confidence, decided JSON, knobs JSON, low_count, latency_ms, error)
```

ดัชนี: `events(attacker, ts)` สำหรับเส้นเวลา, `events(stage)` สำหรับกราฟรวม
`dwell_s` = เวลาสุดท้าย − เวลาแรกของ session โดยตัดช่วงเงียบเกิน idle timeout (300 วิ) ตามกติกาใน `analytics.py` (เล่ม §1.3.3)

## 4. หน้า UI (Dashboard → หน้าใหม่ "พฤติกรรมผู้โจมตี")

1. **การ์ดสรุป**: ผู้โจมตีวันนี้, ติดกับดักกี่คน, เวลาในกับดักเฉลี่ย, % ที่ไปถึงไฟล์ data, % ที่ตามเบาะแสของ Jev
2. **Funnel**: recon → exploit → ถูก redirect → เปิดไฟล์ลวง → ตามเบาะแส ≥ 3 ขั้น → ถึง data/credential
   (บอกว่าผู้โจมตีหลุดออกตรงไหน = กับดักตรงไหนยังไม่เนียน)
3. **เส้นเวลาต่อผู้โจมตี** (swimlane ตาม stage): จุดแต่ละเหตุการณ์ สีตาม source, เส้นเชื่อมเมื่อ `followed_clue`
   → เห็นว่า "ดิ้นรน" อย่างไร เช่น วน recon ซ้ำ, ลอง login หลายครั้ง, ย้อนกลับไปที่ listing
4. **ทูลที่ใช้**: จาก `agent_family` (sqlmap, wpscan, nikto, browser) และ SID ที่เกิด
5. **Jev vs fallback**: ตารางเดียวกับ `tools/jev_ab_demo.py` แต่จากผู้โจมตีจริง (`clue_by`, depth, ถึงเป้าไหม)
6. **ไฟล์ลวงยอดนิยม / ที่ไม่มีใครแตะ**: ใช้ปรับคลัง (ชิ้นที่ไม่มีคนเปิดเลย = ไม่น่าเชื่อหรือไม่มีเบาะแสชี้ไป)

## 5. ขั้นตอนทำ

| ขั้น | งาน | เมื่อไร |
|---|---|---|
| 1 | ใช้ `tools/unify_logs.py` กับ log จริงจาก Production แล้วดูว่า stage ที่ได้สมเหตุสมผลไหม | ก่อน Pro 1 |
| 2 | ใส่ schema + ตาราง stage ในเล่ม (บทที่ 3 ออกแบบระบบ) แทนประโยค "เก็บรวมใน JSON" | ก่อน Pro 1 |
| 3 | ให้ planner/decoy เขียน field `stage` เองตอนเกิดเหตุการณ์ (ไม่ต้องแปลงทีหลัง) | Pro 2 |
| 4 | Dashboard อ่าน SQLite แทนการไล่อ่าน JSONL ทุกครั้ง, ทำหน้า UI ข้อ 4 | Pro 2 |

```bash
python3 tools/unify_logs.py --eve eve.json --decisions decisions.jsonl --web web.jsonl \
    --cowrie cowrie.json --shell trap-rabbit-shell.jsonl --plan rabbit-hole-plan.jsonl \
    --out evidence/unified/unified.jsonl --sqlite evidence/unified/trap.db
sqlite3 evidence/unified/trap.db "SELECT * FROM attacker_summary ORDER BY events DESC LIMIT 10;"
```

ข้อควรระวัง: นามแฝงใช้ key คงที่ถ้าไม่ใส่ `--secret` ใช้เทียบข้ามรอบได้ แต่ถ้าจะเผยแพร่ไฟล์ให้ใส่ `--secret` ใหม่
และอย่าใช้ `--keep-ip` นอก lab
