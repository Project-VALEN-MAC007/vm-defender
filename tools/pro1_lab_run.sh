#!/usr/bin/env bash
# Pro 1 numbers, run on the Defender from /opt/trap (needs outbound HTTPS to api.typesafe.ai).
#   bash tools/pro1_lab_run.sh            # Jev A/B/C with the real API, 10 rounds
# Results go to evidence/ab/ ; paste the table into the slides and the thesis.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p evidence/ab
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
# The key the Dashboard saved (ai.api_key_path, default config/jev.key under the project root).
for KEY_FILE in ${KEY_FILE:-} config/jev.key /opt/trap/config/jev.key /var/lib/trap/config/jev.key /etc/trap/jev.key; do
  if [ -z "${TYPESAFE_API_KEY:-}" ] && [ -r "$KEY_FILE" ]; then export TYPESAFE_API_KEY=$(tr -d '\r\n' < "$KEY_FILE"); fi
done
[ -n "${TYPESAFE_API_KEY:-}" ] || { echo "set TYPESAFE_API_KEY or KEY_FILE"; exit 1; }
echo "== check Jev is reachable"
python3 - <<'EOF'
import os, sys, urllib.request
try:
    urllib.request.urlopen(urllib.request.Request("https://api.typesafe.ai/", method="HEAD"), timeout=8)
except urllib.error.HTTPError:
    pass                      # any HTTP answer means the host is reachable
except Exception as exc:
    sys.exit(f"cannot reach api.typesafe.ai: {exc}")
print("ok")
EOF
echo "== Jev A/B/C (real API, 10 rounds, WordPress pack) — a few minutes"
python3 -I tools/jev_ab_demo.py lab --jev real --industry wordpress --repeat 10 \
    --personas credential,data,admin,scanner --budget 30 \
    --json "evidence/ab/lab-real-$STAMP.json" | tee "evidence/ab/lab-real-$STAMP.md"
echo
echo "saved evidence/ab/lab-real-$STAMP.{json,md}"
