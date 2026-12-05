# การตั้งค่า nftables สำหรับเปลี่ยนเส้นทาง

nftables รับคำสั่งจาก Decision Engine ผ่าน set ที่มี timeout เพื่อเปลี่ยนเส้นทาง
SSH/Telnet

## Allowlist: นัดแรกของ SSH/Telnet ไม่ถึงเครื่องจริง

เดิมทุก IP ไปเครื่องจริงก่อน แล้วค่อยถูกส่งไป Cowrie หลัง Suricata จับได้ ตอนนี้กลับด้าน:
**IP ที่อยู่ใน `admin_allow` (แอดมิน, VPN บริษัท) เท่านั้นที่ไปเครื่องจริง ที่เหลือไป Cowrie ตั้งแต่การเชื่อมต่อแรก**

- IP ใน allowlist ที่ Decision Engine จับได้ (`ssh_redirect`/`telnet_redirect`) ยังถูกส่งไป Cowrie
- forward chain รับทางไปเครื่องจริงเฉพาะ source ที่อยู่ใน `admin_allow`
- SSH/Telnet ทาง IPv6 ที่ไม่อยู่ใน `admin_allow6` ถูก drop (DNAT ไป lab ได้แค่ IPv4) ไม่ให้หลุดไปถึง sshd ของ Defender
- Decision Engine เติม `admin_allow`/`admin_allow6` จาก `shell_allowlist` ตอนเริ่ม และทุกครั้งที่ค่าเปลี่ยน
  ในหนึ่ง transaction ของ nft แก้ได้จาก Dashboard (การ์ด "นโยบาย SSH/Telnet") หรือใน config ของ engine
- allowlist ว่าง = ทุกคนไป Cowrie NIC management ไม่ถูกแตะ แอดมินจึงไม่ถูกล็อกออกจากเครื่อง

ทดสอบกับ nftables จริงใน namespace (ไม่ต้องเป็น root):

```bash
unshare -rn --kill-child bash defender/nftables/netns-test-allowlist.sh defender/nftables
```

ทุกบรรทัดต้องขึ้น `ok` (12 กรณี: allowlist ว่าง, แอดมิน, คนแปลกหน้า, แอดมินที่ถูกจับได้, IPv6)

## ชุดข้อมูลที่ระบบใช้

| Set | หน้าที่ |
|---|---|
| `admin_allow` / `admin_allow6` | IP ที่เข้า SSH/Telnet เครื่องจริงได้ (engine เป็นคนเติม) |
| `ssh_redirect` | ส่ง SSH ของ IP ที่ถูกจับได้ไป Cowrie แม้อยู่ใน allowlist |
| `telnet_redirect` | ส่ง Telnet ของ IP ที่ถูกจับได้ไป Cowrie แม้อยู่ใน allowlist |

set ของการ redirect ต้องใช้ `flags timeout` และมีอายุไม่เกินค่าที่กำหนดใน config

## ไฟล์

| ไฟล์ | การใช้งาน |
|---|---|
| `ssh-redirect.nft.template` | template หลัก ห้าม apply โดยตรง |
| `generated/ssh-redirect.cowrie-2222.ssh-only.nft` | ตัวอย่าง SSH-only ที่ยังต้องใส่ชื่อ interface |
| `generated/ssh-redirect.cowrie-2222.partial.nft` | partial render ห้าม apply จนแทน token ครบ |

## ขั้นตอนเตรียมไฟล์ก่อนนำไปใช้

```bash
cp defender/nftables/ssh-redirect.nft.template /tmp/trap.nft
$EDITOR /tmp/trap.nft
rg '__[A-Z0-9_]+__|PARTIAL RENDER' /tmp/trap.nft
sudo nft --check --file /tmp/trap.nft
```

คำสั่ง `rg` ต้องไม่พบข้อความ และ syntax check ต้องผ่านก่อน apply

## ขั้นตอนนำไปใช้

ต้องสำรอง ruleset และตั้ง timed rollback ตาม `docs/root-operations.md` ก่อน

```bash
sudo nft --file /tmp/trap.nft
sudo nft list table inet adaptive_defender
```

ทดสอบด้วย source IP ในเครือข่ายที่ได้รับอนุญาตเท่านั้น:

```bash
sudo nft add element inet adaptive_defender ssh_redirect \
  '{ 192.0.2.30 timeout 1800s }'
sudo nft list set inet adaptive_defender ssh_redirect
```

## การตรวจแพ็กเก็ต

ตรวจทั้งสอง interface พร้อมกัน:

```bash
sudo tcpdump -ni OUTER_INTERFACE 'tcp port 22 or tcp port 23'
sudo tcpdump -ni INNER_INTERFACE 'tcp port 2222 or tcp port 2323'
sudo conntrack -L
```

แทนชื่อ interface ด้วยค่าจริง ห้ามใช้ข้อความตัวอย่างใน production

## การย้อนคืน

ลบเฉพาะ table ของโครงการ แล้วคืน ruleset เดิม:

```bash
sudo nft flush table inet adaptive_defender 2>/dev/null || true
sudo nft -f /root/trap-backup/nftables.before.nft
```

ห้ามใช้ `nft flush ruleset` เพราะจะลบกฎของระบบอื่นด้วย

## Round 4 deployed lab

Render the template with outer `trap-out`, inner `enp0s8`, production
`10.10.10.3`, Cowrie SSH `10.10.10.2:2222` and Telnet `10.10.10.2:2223`.
Keep source-specific redirect-set DNAT rules before unconditional
production DNAT for TCP 22 and 23. Forward permits only established traffic
and the specified DNAT destinations, including production ports 22/23.
Preserve source addresses; both downstream VMs route 192.168.56.0/24 back
via 10.10.10.1. Management SSH enters the NAT NIC and does not match
`iifname trap-out`. Validate atomically with `nft -c -f` and keep a timed
rollback while applying. Persistent rules are `/etc/trap/redirect.nft`,
loaded by `trap-firewall.service`. Temporary redirect sets are managed
by the existing Engine.
