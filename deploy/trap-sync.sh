#!/bin/sh
# Run on the Defender every minute (cron or systemd timer).
# Pushes Rabbit Hole settings edited in the Dashboard to the Honeypot,
# and pulls Honeypot logs back so the Dashboard can read them.
#   trap-sync.sh plan  push only the Jev clue plan (the planner calls this when the plan changes)
#   trap-sync.sh logs  pull only the Honeypot logs (trap-sync-logs.timer, every few seconds), so the
#                      planner and the Dashboard see what an attacker opened within seconds, not a minute
set -eu
HONEYPOT="${TRAP_HONEYPOT:-trapsync@10.10.10.2}"
KEY="${TRAP_SYNC_KEY:-/etc/trap/trapsync_ed25519}"
SSH="ssh -i $KEY -o BatchMode=yes -o StrictHostKeyChecking=yes"
PLAN=/var/lib/trap/rabbit-hole-plan.json

# "trap-sync.sh plan": push only the Jev clue plan, called by the planner right after it changes.
if [ "${1:-}" = "plan" ]; then
  [ -f "$PLAN" ] && rsync -t -e "$SSH" "$PLAN" "$HONEYPOT:$PLAN"
  # The Cowrie container only sees /var/lib/trap/cowrie-fs (read-only).
  [ -f "$PLAN" ] && rsync -t -e "$SSH" "$PLAN" "$HONEYPOT:/var/lib/trap/cowrie-fs/rabbit-hole-plan.json"
  exit 0
fi

# One pull at a time: the minute run and the fast log timer both append to the same files.
LOCK=/run/lock/trap-sync.lock
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK"
  flock -w 30 9 || exit 0
fi

pull_logs() {
mkdir -p /var/log/trap/honeypot
rsync -t --append-verify -e "$SSH" \
  "$HONEYPOT:/var/log/trap/rabbit-hole-web.jsonl" \
  "$HONEYPOT:/var/log/cowrie/cowrie.json" \
  "$HONEYPOT:/var/log/cowrie/trap-rabbit-shell.jsonl" \
  /var/log/trap/honeypot/ || true
# SNARE/TANNER web honeypot requests (TANNER writes them through the compose volume).
rsync -t --append-verify -e "$SSH" \
  "$HONEYPOT:/opt/trap/honeypot/snare-tanner/data/tanner/events.jsonl" \
  /var/log/trap/honeypot/tanner-events.jsonl || true
chmod 0640 /var/log/trap/honeypot/* 2>/dev/null || true
}

if [ "${1:-}" = "logs" ]; then
  pull_logs
  exit 0
fi

rsync -t -e "$SSH" /var/lib/trap/rabbit-hole.json "$HONEYPOT:/var/lib/trap/rabbit-hole.json"
rsync -rt --delete --exclude .backups -e "$SSH" /var/lib/trap/rabbit-hole-scenarios/ "$HONEYPOT:/var/lib/trap/rabbit-hole-scenarios/"
rsync -rt --delete --exclude .backups -e "$SSH" /var/lib/trap/rabbit-hole-pool/ "$HONEYPOT:/var/lib/trap/rabbit-hole-pool/" 2>/dev/null || true
[ -f "$PLAN" ] && rsync -t -e "$SSH" "$PLAN" "$HONEYPOT:$PLAN" || true
[ -f "$PLAN" ] && rsync -t -e "$SSH" "$PLAN" "$HONEYPOT:/var/lib/trap/cowrie-fs/rabbit-hole-plan.json" || true
pull_logs
