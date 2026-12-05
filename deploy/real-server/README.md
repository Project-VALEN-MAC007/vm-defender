# ตั้งค่าเครื่องจริง (Project-Web) ให้เข้ากับ TRAP

## SSH

ฝั่ง Defender ส่งทุก IP ที่ไม่อยู่ใน allowlist ไป Cowrie อยู่แล้ว (ดู `defender/nftables/README.md`)
แต่ SSH เข้ารหัส Suricata จึงไม่เห็นว่าคนที่อยู่ใน allowlist ทำอะไร
ถ้ามีคนได้รหัสผ่านของแอดมินไป (หลุด, เดาได้, ใช้ซ้ำ) จะเข้าได้เหมือนผู้ใช้ปกติ
`50-trap-hardening.conf` ปิดการ login ด้วยรหัสผ่าน ให้ใช้ key เท่านั้น และห้าม root login ตรง

```bash
# บนเครื่องจริง ทำจาก console หรือเปิด SSH ค้างไว้อีกหน้าต่างหนึ่ง
ssh-copy-id <admin>@<เครื่องจริง>          # จากเครื่องแอดมิน ก่อนเปิดใช้
sudo install -m 0644 50-trap-hardening.conf /etc/ssh/sshd_config.d/
sudo sed -i 's/__ADMIN_USERS__/<บัญชีแอดมิน คั่นด้วยเว้นวรรค>/' /etc/ssh/sshd_config.d/50-trap-hardening.conf
sudo sshd -t && sudo systemctl reload ssh
ssh -o PreferredAuthentications=password <admin>@<เครื่องจริง>   # ต้องถูกปฏิเสธ
ssh <admin>@<เครื่องจริง>                                         # ด้วย key ต้องเข้าได้
```

`sshd -t` ล้มเหลวถ้ายังไม่ได้แทน `__ADMIN_USERS__` ซึ่งตั้งใจไว้แบบนั้น

## Telnet

Telnet ส่งรหัสผ่านเป็นข้อความธรรมดา ถ้าไม่ได้ต้องใช้เพื่อการทดลอง ควรปิด Telnet บนเครื่องจริง
แล้วให้พอร์ต 23 ไป Cowrie อย่างเดียว คนนอก allowlist ไป Cowrie อยู่แล้ว ส่วนแอดมินใช้ SSH แทน

```bash
sudo systemctl disable --now inetutils-inetd   # หรือ service ที่รัน telnetd บนเครื่องนั้น
```

## IPv6

Defender ยัง DNAT ได้แค่ IPv4 template ของ nftables จึง drop SSH/Telnet ขาเข้าทาง IPv6
ที่ไม่อยู่ใน `admin_allow6` ไม่ให้หลุดไปถึง sshd ของ Defender เอง
ถ้าเครื่องจริงมี IPv6 ที่ออกอินเทอร์เน็ตได้โดยไม่ผ่าน Defender ให้ปิด หรือกั้นด้วย firewall ของเครื่องนั้นด้วย
