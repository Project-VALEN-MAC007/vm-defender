# รายการกฎ Default: ET Open ครบทุกกฎของ HTTP, HTTPS/TLS, SSH และ Telnet

ชุดเริ่มต้นคือ `rules/et-open-selected.rules` มี **8,496 กฎ** ทุกกฎเป็นกฎที่ ET Open เปิดใช้อยู่ (enabled)
และเกี่ยวกับบริการ 4 อย่างที่ TRAP ป้องกัน คือ HTTP, HTTPS/TLS, SSH และ Telnet
ไฟล์นี้สร้างด้วย `tools/build_et_open.py` ห้ามแก้ด้วยมือ ให้สร้างใหม่ตามหัวข้อ [อัปเดตกฎ](#อัปเดตกฎ)

| | |
|---|---|
| ต้นทาง | [ET Open สำหรับ Suricata 7.0.3](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz) |
| รุ่น | 11347 (ออก 2 ธันวาคม 2026) ดึงเมื่อ 4 ธันวาคม 2026 |
| MD5 ของไฟล์ที่ดึงมา | `86f559f211b6d113ad0e613ade0206af` ตรงกับไฟล์ `.md5` ที่ ET ประกาศ |
| รายละเอียดรายกฎ | `et-open-manifest.json` (SID, rev, ไฟล์ต้นทาง, บริการ, บทบาท, signature_severity, SHA-256) |
| กฎที่ตรวจคำตอบจากเซิร์ฟเวอร์ | `et-open-response-sids.json` (Decision Engine ใช้ไฟล์นี้) |

## จำนวนกฎ

| บริการ | ฝั่งผู้โจมตีส่งมา (inbound) | คำตอบจากเซิร์ฟเวอร์ (response) |
|---|---:|---:|
| HTTP (รวม HTTPS ที่ถอดรหัสแล้วบน loopback) | 8,038 | 347 |
| TLS (handshake ที่พอร์ต 443) | 10 | 27 |
| SSH | 11 | 8 |
| Telnet | 45 | 8 |
| หลายบริการในกฎเดียว | 1 | - |
| กฎที่ตั้ง flowbit ให้กฎอื่น (dependency) | 1 | |

แยกตามหมวดของ ET: WEB_SPECIFIC_APPS 6,047 · EXPLOIT 1,105 · WEB_SERVER 669 · SCAN 195 · MALWARE 175
(webshell และ backdoor ฝั่งเซิร์ฟเวอร์) · INFO 77 · HUNTING 74 · SCADA 46 · ATTACK_RESPONSE 40 · DOS 17 ·
PHISHING 9 · WEB_CLIENT 9 · TELNET 8 · USER_AGENTS 8 · EXPLOIT_KIT 6 · หมวดอื่นรวม 11

13 กฎของชุดเดิมอยู่ครบทุก SID รวมถึงการปรับกฎ 2006546 ของ TRAP (ดูด้านล่าง)

## วิธีคัด

ตรวจกฎที่เปิดใช้ทั้ง 52,707 กฎของ ET Open แล้วเลือกกฎที่ผ่านทั้งสองข้อ

1. **บริการ**: ใช้ app-layer `http`, `http1`, `http2`, `tls`, `ssh` หรือ `telnet` หรือเป็นกฎ `tcp` ที่ระบุพอร์ตฝั่งเซิร์ฟเวอร์
   80, 8080, `$HTTP_PORTS`, 443, 8443, 22, 2222, `$SSH_PORTS`, 23 หรือ 2323
2. **ทิศทาง**: เครื่องของเราต้องเป็นฝั่งเซิร์ฟเวอร์
   - `inbound` ผู้โจมตี → เซิร์ฟเวอร์ของเรา (ผู้โจมตีคือ `src_ip`)
   - `response` เซิร์ฟเวอร์ของเรา → ผู้โจมตี เช่น ผลคำสั่ง `id`, หน้า webshell, banner รุ่นที่มีช่องโหว่ (ผู้โจมตีคือ `dest_ip`)
   - ทิศทางดูจาก `flow:` ก่อน ถ้าไม่มีจึงดูจาก buffer ที่กฎตรวจ เช่น `http.stat_code` หรือ `tls.cert_subject` เป็นฝั่งคำตอบ

กฎที่ไม่ได้เลือก

| เหตุผล | จำนวน |
|---|---:|
| โปรโตคอลอื่น (DNS, SMTP, SMB, RDP, ICMP ฯลฯ) | 19,346 |
| เครื่องเราเป็นฝั่ง client ที่ออกไปข้างนอก (มัลแวร์ติดต่อ C2, ส่งข้อมูลออก) | 20,195 |
| เนื้อหาอันตรายที่ส่งเข้ามาให้ browser ของเรา (phishing landing, exploit kit) | 4,668 |
| ต้องใช้ flowbit ที่ตั้งได้เฉพาะตอนเครื่องเราเป็น client (กฎ JA3 ของ C2, phishing สำเร็จ) | 9 |
| ข้อความกฎอ่านไม่ได้ (`2061845` PHISHING ฝั่ง client) | 1 |

ET ยังมีกฎในขอบเขตนี้ที่ปิดไว้เป็นค่าเริ่มต้นอีก 1,363 กฎ (HTTP 1,313, TLS 18, SSH 17, Telnet 13 และอื่นๆ)
ส่วนใหญ่ปิดเพราะ false positive หรือกินทรัพยากรสูง จึงไม่ได้ใส่ ถ้าต้องการให้เปิดเพิ่มทีละ SID ผ่าน Dashboard

## กันกฎทับกัน

- **SID ไม่ซ้ำ**: ตรวจทั้งชุดต้นทางและไฟล์ผลลัพธ์ และไม่ชนกับ SID ของกฎ candidate/feedback ของ TRAP
  (2200401, 2200901, 2200902, 9900001, 9901001, 9901101)
- **เงื่อนไขตรวจซ้ำ**: กฎที่ตรวจเหมือนกันทุกเงื่อนไข (ต่างกันแค่ชื่อ, SID, metadata หรือกลุ่ม address)
  จะเก็บไว้กฎเดียว ทิ้งไป 2 กฎ: 2027881 (ซ้ำกับ 2027882) และ 2102061 (ซ้ำกับ 2101055)
- **flowbits/xbits**: ทุก `isset` มีกฎที่ `set` อยู่ในไฟล์เดียวกัน
- **โหลดไฟล์เดียว**: ไฟล์นี้แทนที่ชุด 13 กฎเดิมในชื่อเดิม ห้ามโหลด ET Open ทั้งชุด (`suricata.rules`) คู่กัน เพราะ SID จะซ้ำ
- **คำขอเดียวตรงหลายกฎ**: Decision Engine นับคะแนนครั้งเดียวต่อคำขอ (`flow_id` + `tx_id`) โดยใช้คะแนนของกฎที่สูงที่สุด
  กฎที่ตรงเพิ่มจะได้เหตุผล `same_request_already_counted` และไม่เพิ่มคะแนน
  ถ้ากฎที่มาทีหลังคะแนนสูงกว่า จะบวกเฉพาะส่วนต่าง

ทุกข้อด้านบนมีชุดทดสอบใน `tests/test_et_open_rules.py`

## คะแนนความเสี่ยงของกฎ

Decision Engine ใช้ทั้ง priority ของ `classtype` (Suricata ส่งมาเป็น `alert.severity`) และ `signature_severity` ใน metadata ของ ET

| เงื่อนไข | คะแนน |
|---|---|
| `signature_severity Critical` (128 กฎ) | อย่างน้อย +40 จึง redirect ได้ใน alert เดียว |
| หมวด INFO / POLICY / HUNTING ที่เป็น `Informational` | +5 |
| หมวด INFO / POLICY / HUNTING ที่เป็น `Minor` | +10 |
| กรณีอื่น (Major 7,812 กฎ และหมวดโจมตีทั้งหมด) | ตาม classtype: priority 1 → +35, 2 → +25, 3 → +12 |

บวกคะแนนตามโปรโตคอลเหมือนเดิม (SSH/Telnet +10, HTTP/HTTPS/TLS +5) ดู `docs/redirect-policy.md`
EVE ต้องเปิด `metadata` ใน alert (ค่าเริ่มต้นของ Suricata 7 เปิดอยู่แล้ว) ถ้าไม่มี metadata ระบบจะใช้ classtype อย่างเดียว

## คำตอบจากเซิร์ฟเวอร์

กฎ `response` เกิดบนแพ็กเก็ตที่เซิร์ฟเวอร์ส่งกลับ Decision Engine จึงคิดคะแนนให้ `dest_ip` ซึ่งเป็น client
ถ้า EVE มีฟิลด์ `direction` ระบบจะใช้ค่านั้นก่อน ถ้าไม่มีจะใช้รายการ SID ใน `et-open-response-sids.json`
คำตอบบน hop ตรวจ HTTPS (127.0.0.1:18443 → 127.0.0.2 บน `lo`) จะใช้ IP จาก `X-Trap-Client-IP` เหมือนฝั่งคำขอ

## การปรับกฎ 2006546 (TRAP)

กฎต้นฉบับ rev 9 ใช้ `content:"SSH-"; content:"libssh"; within:20;` บน stream ดิบ
ซึ่งไม่เกิด alert บน Suricata 7.0.3 แม้ pcap (`ssh-retest.pcap`) จะมี banner `SSH-2.0-libssh_0.10.6` ครบ 6 ครั้ง
TRAP จึงเปลี่ยนเป็น `ssh.software; content:"libssh"; nocase;` คง SID, msg, threshold (5 ครั้ง/30 วินาที by_src)
และ classtype เดิม เปลี่ยนเป็น rev 10 และติด metadata `trap_adapted ssh_software_buffer`
ตัวสร้างทำขั้นตอนนี้ให้อัตโนมัติ และหยุดทำงานถ้า ET เปลี่ยนข้อความกฎจนการปรับใช้ไม่ได้

## ค่าที่ต้องตั้งใน suricata.yaml

- `HOME_NET`, `HTTP_SERVERS`, `TELNET_SERVERS` ต้องครอบคลุม IP ที่ Suricata เห็นของ Real Web, Honeypot และ `127.0.0.1` ของ hop ตรวจ HTTPS
- `HTTP_PORTS` ต้องมี `18443` (กฎ `tcp` บน `$HTTP_PORTS` 20 กฎจะได้ทำงานกับ HTTPS ที่ถอดรหัสแล้ว) ดู `https-inspection.yaml`
- `SSH_PORTS` อย่างน้อย `22`

## ทดสอบบนเครื่อง Defender ก่อนใช้งาน

ชุดทดสอบใน repository ตรวจรูปแบบกฎ, SID, flowbits, ทิศทาง และการซ้ำได้ แต่ยังไม่ได้รัน Suricata จริง
เพราะเครื่องที่ใช้สร้างไม่มี Suricata ต้องรันบน Defender (หรือติดตั้งผ่าน Dashboard ซึ่งรัน `suricata -T` และ rollback ให้เอง)

```bash
sudo install -m 0644 defender/suricata/rules/et-open-selected.rules /etc/suricata/rules/et-open-selected.rules.new
sudo suricata -T -c /etc/suricata/suricata.yaml -S /etc/suricata/rules/et-open-selected.rules.new -v
# ผ่านแล้วจึงแทนไฟล์เดิมและ reload ตาม docs/root-operations.md
```

ดูเวลาโหลดและหน่วยความจำใน log ของ `suricata -T` ด้วย กฎ 8.5 พันข้อใช้ RAM มากกว่าชุด 13 กฎอย่างชัดเจน
และหลังเปิดใช้ควรดูจำนวน alert ของผู้ใช้ปกติใน Dashboard สักระยะ

## อัปเดตกฎ

```bash
# ดาวน์โหลด emerging.rules.tar.gz และ .md5 จาก URL ต้นทาง แล้วตรวจ md5 ให้ตรง
mkdir /tmp/etopen && tar xzf emerging.rules.tar.gz -C /tmp/etopen
python3 tools/build_et_open.py /tmp/etopen/rules --version <รุ่นจาก version.txt บนเว็บ ET> --md5 <md5>
python3 -m unittest discover -s tests -p "test_et_open_rules.py"
```

แล้วทำตามหัวข้อทดสอบบน Defender ด้านบน `suricata-update` ไม่อัปเดตไฟล์ใน repository ให้

## ข้อความสำหรับรายงาน

ระบบใช้ชุดกฎสำเร็จรูป Emerging Threats Open เป็นกฎเริ่มต้น โดยคัดกฎที่เปิดใช้ทั้งหมดซึ่งเกี่ยวกับบริการ HTTP, HTTPS, SSH และ Telnet
ในทิศทางที่เครื่องของระบบเป็นฝั่งเซิร์ฟเวอร์ ได้แก่ การโจมตีที่ส่งเข้ามาและคำตอบของเซิร์ฟเวอร์ที่บ่งชี้ว่าถูกโจมตีสำเร็จ
รวม 8,496 กฎ ระบบตรวจ SID ซ้ำ เงื่อนไขตรวจซ้ำ และ flowbits ทุกครั้งที่สร้างชุดกฎ
Decision Engine ประเมินความเสี่ยงจาก classtype และระดับความรุนแรงของกฎ และนับคะแนนครั้งเดียวต่อคำขอ
เมื่อหลายกฎตรงกับคำขอเดียวกัน
