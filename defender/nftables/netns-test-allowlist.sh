#!/bin/bash
# Offline check of the SSH/Telnet allowlist in ssh-redirect.nft.template, in
# throw-away network namespaces (no root, touches nothing on the machine):
#
#   unshare -rn --kill-child bash defender/nftables/netns-test-allowlist.sh defender/nftables
#
# This namespace plays the outside clients (192.168.56.20 allowlisted admin,
# 192.168.56.30 stranger, fd00::20 IPv6). Child namespaces play the Defender
# (outer 192.168.56.10 / fd00::10, inner 10.10.10.1), the real server
# (10.10.10.3:22/23) and the Honeypot (Cowrie 10.10.10.2:2222/2223).
# Each server answers with its name, so the probe shows where a connection landed.
# Every line must start with "ok".
set -u
DIR=$(cd "$1" && pwd)
spawn() { unshare -n sleep 120 >/dev/null 2>&1 & echo $!; }
DEF=$(spawn); WEB=$(spawn); HP=$(spawn); sleep 0.3
inns() { nsenter -t $1 -n "${@:2}"; }

ip link set lo up
ip link add att0 type veth peer name outer0; ip link set outer0 netns $DEF
ip addr add 192.168.56.20/24 dev att0; ip addr add 192.168.56.30/24 dev att0
ip -6 addr add fd00::20/64 dev att0 nodad; ip link set att0 up
ip route add 10.10.10.0/24 via 192.168.56.10
inns $DEF ip link set lo up
inns $DEF ip addr add 192.168.56.10/24 dev outer0; inns $DEF ip -6 addr add fd00::10/64 dev outer0 nodad
inns $DEF ip link set outer0 up
inns $DEF ip link add inner0 type bridge; inns $DEF ip addr add 10.10.10.1/24 dev inner0; inns $DEF ip link set inner0 up
for p in WEB HP; do pid=${!p}
  inns $DEF ip link add v$p type veth peer name e$p
  inns $DEF ip link set v$p master inner0 up
  inns $DEF ip link set e$p netns $pid
done
inns $WEB ip link set lo up; inns $WEB ip link set eWEB name eth0; inns $WEB ip addr add 10.10.10.3/24 dev eth0
inns $WEB ip link set eth0 up; inns $WEB ip route add 192.168.56.0/24 via 10.10.10.1
inns $HP ip link set lo up; inns $HP ip link set eHP name eth0; inns $HP ip addr add 10.10.10.2/24 dev eth0
inns $HP ip link set eth0 up; inns $HP ip route add 192.168.56.0/24 via 10.10.10.1
inns $DEF sysctl -qw net.ipv4.ip_forward=1 2>/dev/null || echo 1 | inns $DEF tee /proc/sys/net/ipv4/ip_forward >/dev/null

sed -e 's/__OUTER_INTERFACE__/outer0/g' -e 's/__INNER_INTERFACE__/inner0/g' \
    -e 's/__COWRIE_IP__/10.10.10.2/g' -e 's/__COWRIE_PORT__/2222/g' \
    -e 's/__TELNET_IP__/10.10.10.2/g' -e 's/__TELNET_PORT__/2223/g' \
    -e 's/__PRODUCTION_IP__/10.10.10.3/g' "$DIR/ssh-redirect.nft.template" > /tmp/trap-allowlist-test.nft
if grep -q '__[A-Z_]*__' /tmp/trap-allowlist-test.nft; then echo "FAIL template has unrendered tokens"; fi
inns $DEF nft -f /tmp/trap-allowlist-test.nft || echo "FAIL template does not load"

srv() { # pid family name port...
  inns $1 python3 -c "
import socket,sys,threading,time
fam = socket.AF_INET6 if sys.argv[1] == '6' else socket.AF_INET
for p in sys.argv[3:]:
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('::' if fam == socket.AF_INET6 else '0.0.0.0', int(p))); s.listen(8)
    def loop(s=s):
        while True:
            c, _ = s.accept(); c.sendall(sys.argv[2].encode()); c.close()
    threading.Thread(target=loop, daemon=True).start()
time.sleep(120)" "$2" "$3" "${@:4}" >/dev/null 2>&1 & }
srv $WEB 4 REAL 22 23; srv $HP 4 COWRIE 2222 2223; srv $DEF 6 DEFENDER 22
sleep 0.8

probe() { # name source dest port expect
  r=$(python3 -c "
import socket,sys
fam = socket.AF_INET6 if ':' in sys.argv[2] else socket.AF_INET
s = socket.socket(fam); s.settimeout(1.5)
try:
    s.bind((sys.argv[1], 0)); s.connect((sys.argv[2], int(sys.argv[3]))); print(s.recv(16).decode() or 'EMPTY')
except Exception:
    print('BLOCKED')" "$2" "$3" "$4")
  ok=FAIL; [ "$r" = "$5" ] && ok=ok
  printf '%-4s %-44s %-9s expect %s\n' $ok "$1" "$r" "$5"; }

T="inet adaptive_defender"
echo "### empty allowlist: everyone to Cowrie"
probe "admin 192.168.56.20 ssh" 192.168.56.20 192.168.56.10 22 COWRIE
probe "stranger 192.168.56.30 ssh" 192.168.56.30 192.168.56.10 22 COWRIE
probe "stranger 192.168.56.30 telnet" 192.168.56.30 192.168.56.10 23 COWRIE
echo "### admin 192.168.56.20 allowlisted"
inns $DEF nft add element $T admin_allow '{ 192.168.56.20 }'
probe "admin ssh" 192.168.56.20 192.168.56.10 22 REAL
probe "admin telnet" 192.168.56.20 192.168.56.10 23 REAL
probe "stranger ssh (first connection)" 192.168.56.30 192.168.56.10 22 COWRIE
probe "stranger telnet (first connection)" 192.168.56.30 192.168.56.10 23 COWRIE
echo "### Decision Engine flags the admin address"
inns $DEF nft add element $T ssh_redirect '{ 192.168.56.20 timeout 60s }'
probe "flagged admin ssh" 192.168.56.20 192.168.56.10 22 COWRIE
probe "flagged admin telnet (not flagged for telnet)" 192.168.56.20 192.168.56.10 23 REAL
echo "### stranger may not reach the real server directly through the Defender"
probe "stranger aiming at 10.10.10.3:22 directly" 192.168.56.30 10.10.10.3 22 COWRIE
echo "### IPv6"
probe "ipv6 stranger ssh" fd00::20 fd00::10 22 BLOCKED
inns $DEF nft add element $T admin_allow6 '{ fd00::20 }'
probe "ipv6 allowlisted admin ssh" fd00::20 fd00::10 22 DEFENDER
kill $DEF $WEB $HP 2>/dev/null; kill $(jobs -p) 2>/dev/null
rm -f /tmp/trap-allowlist-test.nft
