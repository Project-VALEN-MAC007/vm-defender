#!/usr/bin/env bash
# Pro 1 demo rehearsal, run on Kali against the Defender. Writes when each tool
# started and stopped, so tools/demo_report.py on the Defender can say which SIDs,
# scores and actions each tool caused.
#   bash tools/demo_rehearsal.sh <defender-ip> [out.jsonl]
# Before: release this Kali IP in the Dashboard (Redirects -> release) so the run
# starts from 0 points. Tools missing on this machine are skipped.
set -u
T=${1:?usage: demo_rehearsal.sh <defender-ip> [out.jsonl]}
OUT=${2:-demo-timeline.jsonl}
URL="http://$T"
WORDLIST=${WORDLIST:-/usr/share/wordlists/dirb/common.txt}
: > "$OUT"
mark() { printf '{"tool":"%s","event":"%s","time":"%s","cmd":%s}\n' "$1" "$2" "$(date -u +%FT%T.%3NZ)" "$(printf '%s' "$3" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')" >> "$OUT"; }
run() {
  local name=$1; shift; local cmd="$*"
  if ! command -v "${1}" >/dev/null 2>&1; then echo "skip $name: $1 not installed"; mark "$name" skipped "$cmd"; return; fi
  echo; echo "=== $name: $cmd"; mark "$name" start "$cmd"
  timeout 600 bash -c "$cmd" > "demo-$name.log" 2>&1; local rc=$?
  mark "$name" end "$cmd"; echo "    exit $rc, output in demo-$name.log"; sleep 15   # let Suricata, the engine and the planner catch up
}
run baseline   curl -s -o /dev/null -w '%{http_code}\n' -A "Mozilla/5.0" "$URL/"
run nmap-scan  nmap -sS -Pn -p 22,23,80,443 "$T"
run nmap-nse   nmap -Pn -p 80 --script http-enum,http-headers "$T"
run wpscan     wpscan --url "$URL" -e u,vp --throttle 300 --no-update --disable-tls-checks
run gobuster   gobuster dir -u "$URL" -w "$WORDLIST" -t 2 --delay 150ms -b 404,429 -q
run nikto      nikto -h "$URL" -Pause 1 -maxtime 120s
run sqlmap     sqlmap -u "$URL/?p=1" --batch --delay 0.2 --level 1 --risk 1 --flush-session
run xss        curl -s -o /dev/null -w '%{http_code}\n' "$URL/?s=%3Cscript%3Ealert(1)%3C/script%3E"
run xmlrpc     curl -s -o /dev/null -w '%{http_code}\n' -H 'Content-Type: text/xml' --data '<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value>admin</value></param><param><value>password</value></param></params></methodCall>' "$URL/xmlrpc.php"
echo; echo "timeline: $OUT  -> copy it to the Defender and run tools/demo_report.py"
