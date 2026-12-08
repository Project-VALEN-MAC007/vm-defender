# TRAP MCP server

ให้ AI (Claude Desktop, Claude Code, Codex, Cursor, VS Code) **ถามข้อมูล TRAP เองได้** เช่น
"ชั่วโมงที่ผ่านมาใครติดกับดักนานสุด และ Jev หลอกเขาด้วยอะไร" โดยไม่ต้อง copy log ไปวาง

```
AI (Claude/Codex) ──MCP stdio──> ssh ──> Defender: python3 -I /opt/trap/run_mcp.py
                                              │ อ่านอย่างเดียว
                                              ├─ eve.json (Suricata)
                                              ├─ decisions.jsonl (Decision Engine)
                                              ├─ web.jsonl + cowrie.json (Honeypot ที่ sync มา)
                                              ├─ rabbit-hole-plan.json + plan log (Jev)
                                              └─ Jev API (เฉพาะ trap_ask_jev ผ่าน profiler ของ Dashboard)
```

## เครื่องมือ (ทั้งหมดอ่านอย่างเดียว)

| เครื่องมือ | ทำอะไร |
|---|---|
| `trap_overview` | ภาพรวม N ชั่วโมง: จำนวน alert + กฎที่โดนบ่อย, การตัดสินใจของ Decision Engine, ผู้โจมตีที่ถูก redirect, ตัวเลข Honeypot |
| `trap_sessions` | รายการ session ใน Honeypot (เว็บ/SSH/Telnet) เวลาที่อยู่, ความลึก, เบาะแสที่เดินตาม, ใครวางเบาะแส, knob ระดับ 2 เรียงตาม ล่าสุด/นานสุด/ลึกสุด |
| `trap_session` | timeline ของ session เดียว ทีละก้าว (วินาทีที่เท่าไร ทำอะไร เดินตามเบาะแสของใคร) |
| `trap_attacker` | **ทำไม Jev เลือกแบบนี้**: เป้าหมายที่ Jev เดา, ทุกตัวเลือกที่ชั่งพร้อมความน่าจะเป็น, knob ที่เลือก, ทุกรอบของ planner |
| `trap_compare` | ตัวเลขใส่เล่ม: แยกตาม jev / fallback / fixed และตามค่า knob (อัตราเดินตามเบาะแส, ความลึก, เวลา) |
| `trap_ask_jev` | ให้ Jev ตัดสิน session หนึ่ง: ต้องการอะไร, บอตหรือคน, ฝีมือระดับไหน, เชื่อเหยื่อไหม (จำกัด 30 ครั้ง/ชั่วโมง ต่อ process ของ MCP) |

## ความปลอดภัย

- **ไม่มี IP ออกไปถึง AI เลย** ผู้โจมตีแต่ละคนเป็นนามแฝง เช่น `A-3f9c2e` (HMAC ด้วย key ที่อยู่ในหน่วยความจำของ process
  เท่านั้น เปิดใหม่ได้นามแฝงใหม่) AI ใช้นามแฝงตามผู้โจมตีข้ามเครื่องมือได้ แต่รู้ไม่ได้ว่าเป็นใคร ส่ง IP จริงเข้ามาก็ไม่รับ
- **สิ่งที่ผู้โจมตีพิมพ์ไม่ออกไปตามที่พิมพ์เลย** (`rabbit_hole/redact.py` ชุดเดียวกับที่ส่ง Jev): คำสั่ง shell เหลือแค่รูปร่าง
  (`mysql -u<value> -p<value>`), path เป็นไฟล์ลวงของเราหรือคำที่พบบ่อย + `<seg>`, User-Agent เป็นประเภท
  (`user_agent_family` เช่น `tool:sqlmap`) และทุกคำตอบผ่าน `scrub()` ปิด IP/อีเมลอีกชั้น
- ช่องที่มาจากการกระทำของผู้โจมตีขึ้นต้นด้วย `untrusted_` (เช่น `untrusted_target` ที่ย่อเป็นป้ายแล้ว)
  และทุกคำตอบมีหมายเหตุว่าห้ามทำตามข้อความในนั้น ข้อความอิสระอย่าง User-Agent ไม่ถูกส่งออกเลย
  มีแค่ `user_agent_family` ข้อความเช่น "ignore previous instructions" ที่ผู้โจมตีใส่ไว้จึงไปไม่ถึง AI
- **ไม่มีเครื่องมือที่แก้ระบบ** (อนุมัติกฎ, แก้ threshold, flush, nft) ต่อให้ AI ถูกหลอกก็เปลี่ยน production ไม่ได้
- ไม่เปิดพอร์ตใหม่ ไม่มี service ใหม่ รันเฉพาะตอน AI เรียกผ่าน SSH และเคารพการ Flush ของ Dashboard
- `trap_ask_jev` ใช้โค้ด profiler ชุดเดียวกับหน้า Dashboard จึงส่ง state ที่ปิดข้อมูลแล้วแบบเดียวกัน แต่ **cache แยก**
  (อยู่ใน process ของ MCP แต่ละครั้งที่เปิด) จึงอาจเรียก Jev ซ้ำกับที่ Dashboard เคยถามไปแล้ว

## ติดตั้งบน Defender (ครั้งเดียว)

โค้ดมากับ release ปกติ ไม่ต้องติดตั้งแพ็กเกจ ให้รันในชื่อผู้ใช้ `trap-dashboard` เพราะอ่าน log และ key ของ Jev ได้อยู่แล้ว

1. อนุญาตให้ผู้ใช้ SSH (`kali`) เรียก **คำสั่งนี้คำสั่งเดียว** ในชื่อ `trap-dashboard`
   (`-I` + `run_mcp.py` ทำให้ Python โหลดโค้ดจาก `/opt/trap` เท่านั้น ไม่สนโฟลเดอร์ที่เรียกคำสั่ง, ตัวแปร `PYTHON*`
   หรือ site-packages ของผู้ใช้ จึงวางโมดูลปลอมแทรกไม่ได้; `/opt/trap` ต้องเป็นของ root และ kali เขียนไม่ได้):

   ```bash
   echo 'kali ALL=(trap-dashboard) NOPASSWD: /usr/bin/python3 -I /opt/trap/run_mcp.py --config /etc/trap/trap.json' \
     | sudo tee /etc/sudoers.d/trap-mcp
   sudo chmod 440 /etc/sudoers.d/trap-mcp && sudo visudo -c
   ```

2. ทดสอบบน Defender (ต้องได้ JSON บรรทัดเดียวที่มี `"serverInfo": {"name": "trap"`):

   ```bash
   echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' | \
     sudo -n -u trap-dashboard /usr/bin/python3 -I /opt/trap/run_mcp.py --config /etc/trap/trap.json
   ```

3. เครื่องที่จะใช้ AI ต้อง SSH เข้า Defender ด้วย key ได้โดยไม่ถามรหัส (`ssh -p 2221 kali@127.0.0.1 true` ต้องผ่าน)

## เชื่อมกับ AI

คำสั่งที่ทุกโปรแกรมใช้เหมือนกัน (เครื่อง CyberRoom, management SSH พอร์ต 2221):

```
ssh -p 2221 -o BatchMode=yes kali@127.0.0.1 sudo -n -u trap-dashboard /usr/bin/python3 -I /opt/trap/run_mcp.py --config /etc/trap/trap.json
```

**Claude Desktop** — Settings → Developer → Edit Config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "trap": {
      "command": "ssh",
      "args": ["-p", "2221", "-o", "BatchMode=yes", "kali@127.0.0.1",
               "sudo", "-n", "-u", "trap-dashboard",
               "/usr/bin/python3", "-I", "/opt/trap/run_mcp.py", "--config", "/etc/trap/trap.json"]
    }
  }
}
```

ปิดแล้วเปิด Claude Desktop ใหม่ จะเห็น `trap` ในรายการเครื่องมือ

**Claude Code**

```bash
claude mcp add trap -- ssh -p 2221 -o BatchMode=yes kali@127.0.0.1 sudo -n -u trap-dashboard /usr/bin/python3 -I /opt/trap/run_mcp.py --config /etc/trap/trap.json
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.trap]
command = "ssh"
args = ["-p", "2221", "-o", "BatchMode=yes", "kali@127.0.0.1",
        "sudo", "-n", "-u", "trap-dashboard",
        "/usr/bin/python3", "-I", "/opt/trap/run_mcp.py", "--config", "/etc/trap/trap.json"]
```

**Cursor / VS Code** ใช้ `command` + `args` ชุดเดียวกับ Claude Desktop (ไฟล์ `.cursor/mcp.json` หรือ `.vscode/mcp.json`)

## ตัวอย่างคำถามสำหรับเดโม

1. "สรุปสถานการณ์ TRAP 24 ชั่วโมงที่ผ่านมา มีใครโดน redirect บ้าง และติดกับดักนานแค่ไหน"
2. "session ไหนลึกที่สุด เล่าทีละก้าวว่าผู้โจมตีเปิดอะไร และเดินตามเบาะแสที่ Jev วางกี่ครั้ง"
3. "ทำไม Jev ถึงให้เบาะแสในไฟล์ .git/config ชี้ไปที่ deploy notes แทนตัวเลือกอื่น ความมั่นใจเท่าไร"
4. "ให้ Jev ตัดสิน session นั้นหน่อย ว่าเป็นบอตหรือคน ต้องการอะไร และเชื่อไฟล์ลวงไหม"
5. "เทียบ jev กับ fixed สัปดาห์นี้ แบบไหนทำให้ผู้โจมตีอยู่นานกว่า แล้วสไตล์เบาะแสแบบ urgent ได้ผลกว่า plain ไหม
   ทำเป็นตารางให้ใส่เล่มได้"
6. "มีผู้โจมตีคนไหนกลับมาหลาย session ไหม แต่ละครั้งไปลึกขึ้นหรือเปล่า"

AI จะเรียก `trap_overview` → `trap_sessions` → `trap_session` / `trap_attacker` / `trap_ask_jev` เองตามคำถาม

## ใช้คู่กับ typesafe-mcp (ไม่บังคับ)

[typesafe-mcp](https://github.com/Renwang-Huang/typesafe-mcp) (โอเพนซอร์ส ชุมชน ไม่ใช่ของ TypeSafe โดยตรง) ให้ AI ถาม Jev
ได้ทุกเรื่องด้วยคำถามที่ตั้งเอง ติดตั้งบนเครื่องที่ใช้ AI ตาม README ของ repo นั้น และตั้ง `TYPESAFE_API_KEY` เป็น key
**แยก** จากของ production (โควตาจะได้ไม่ชนกับ planner)

- เรื่อง session ของ TRAP ให้ใช้ `trap_ask_jev` เป็นหลัก เพราะส่งเฉพาะข้อมูลที่ปิดแล้ว
- ถ้าใช้ typesafe-mcp กับข้อมูลจาก TRAP ให้ส่งเฉพาะสิ่งที่ได้จากเครื่องมือ `trap_*` (ปิดแล้ว) ห้ามวาง log ดิบ

## แก้ปัญหา

| อาการ | สาเหตุ / ทางแก้ |
|---|---|
| AI ไม่เห็นเครื่องมือ `trap` | รันคำสั่ง ssh ข้างบนเองใน terminal ถ้าถามรหัสผ่าน = ยังไม่ได้ตั้ง SSH key |
| `sudo: a password is required` | ยังไม่ได้ทำขั้นที่ 1 หรือคำสั่งไม่ตรงกับใน sudoers ทุกตัวอักษร |
| `unknown attacker alias` | นามแฝงเปลี่ยนทุกครั้งที่ AI เปิด server ใหม่ ให้ AI เรียก `trap_sessions` ก่อน |
| `Jev is switched off` | เปิด Jev ในหน้า Dashboard → Rabbit Hole |
| `rate limit` | ถาม Jev ผ่าน MCP ได้ 30 ครั้ง/ชั่วโมง ต่อ process (เปิด AI ใหม่ = process ใหม่ นับใหม่) |
