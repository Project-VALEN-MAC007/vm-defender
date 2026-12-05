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
PLAN="${TRAP_PLAN:-/var/lib/trap/rabbit-hole-plan.json}"
REMOTE_PLAN=/var/lib/trap/rabbit-hole-plan.json
LOGDIR="${TRAP_SYNC_LOG_DIR:-/var/log/trap/honeypot}"
# The lock lives in /var/log/trap/honeypot (already written by this account): every unit that runs
# this script (trap-sync, trap-sync-logs, trap-rabbit-planner) has it in ReadWritePaths under
# ProtectSystem=strict, and the logrotate rule only matches *.jsonl. /run/lock is read-only there.
LOCK="${TRAP_SYNC_LOCK:-/var/log/trap/honeypot/.trap-sync.lock}"
# SNARE/TANNER events are optional: not every Honeypot runs SNARE/TANNER at this path.
# Set TRAP_SYNC_TANNER=off to never ask for it.
TANNER="${TRAP_SYNC_TANNER:-/opt/trap/honeypot/snare-tanner/data/tanner/events.jsonl}"
# After the Honeypot says the file (or its folder) does not exist, wait this long before asking again.
MISSING_RETRY_MIN="${TRAP_SYNC_MISSING_RETRY_MIN:-10}"

# One run at a time: the minute run, the 5 s log timer and the planner's plan push share the
# SSH key and the same files. If the lock cannot be created, warn and carry on unlocked
# rather than stop syncing.
take_lock() {
  command -v flock >/dev/null 2>&1 || return 0
  if ! touch "$LOCK" 2>/dev/null || [ ! -w "$LOCK" ]; then
    echo "trap-sync: cannot write lock $LOCK, running without it" >&2
    return 0
  fi
  exec 9>>"$LOCK"
  flock -w "$1" 9 || { echo "trap-sync: another run holds $LOCK, skipping" >&2; exit 0; }
}

# "trap-sync.sh plan": push only the Jev clue plan, called by the planner right after it changes.
if [ "${1:-}" = "plan" ]; then
  [ -f "$PLAN" ] || exit 0
  take_lock 10
  rsync -t -e "$SSH" "$PLAN" "$HONEYPOT:$REMOTE_PLAN"
  # The Cowrie container only sees /var/lib/trap/cowrie-fs (read-only).
  rsync -t -e "$SSH" "$PLAN" "$HONEYPOT:/var/lib/trap/cowrie-fs/rabbit-hole-plan.json"
  exit 0
fi

take_lock 30

# Pull one optional file. rsync's --ignore-missing-args does not cover a missing parent folder
# (it still prints "change_dir ... failed" and exits 23), so the output is captured instead:
# "No such file or directory" is remembered in a marker and stays out of the journal; any other
# failure is still reported. Always returns 0.
pull_optional() {
  [ -n "$1" ] && [ "$1" != "off" ] || return 0
  marker="$LOGDIR/.missing-$(basename "$2")"
  if [ -f "$marker" ] && [ -n "$(find "$marker" -mmin "-$MISSING_RETRY_MIN" 2>/dev/null)" ]; then
    return 0
  fi
  if out=$(rsync -t --append-verify -e "$SSH" "$HONEYPOT:$1" "$2" 2>&1); then
    rm -f "$marker"
    return 0
  fi
  case "$out" in
    *"No such file or directory"*) touch "$marker" 2>/dev/null || true ;;
    *) printf '%s\n' "$out" >&2 ;;
  esac
  return 0
}

pull_logs() {
mkdir -p "$LOGDIR"
rsync -t --append-verify --ignore-missing-args -e "$SSH" \
  "$HONEYPOT:/var/log/trap/rabbit-hole-web.jsonl" \
  "$HONEYPOT:/var/log/cowrie/cowrie.json" \
  "$HONEYPOT:/var/log/cowrie/trap-rabbit-shell.jsonl" \
  "$LOGDIR/" || true
# SNARE/TANNER web honeypot requests (TANNER writes them through the compose volume).
pull_optional "$TANNER" "$LOGDIR/tanner-events.jsonl"
chmod 0640 "$LOGDIR"/* 2>/dev/null || true
}

if [ "${1:-}" = "logs" ]; then
  pull_logs
  exit 0
fi

rsync -t -e "$SSH" /var/lib/trap/rabbit-hole.json "$HONEYPOT:/var/lib/trap/rabbit-hole.json"
rsync -rt --delete --exclude .backups -e "$SSH" /var/lib/trap/rabbit-hole-scenarios/ "$HONEYPOT:/var/lib/trap/rabbit-hole-scenarios/"
rsync -rt --delete --exclude .backups -e "$SSH" /var/lib/trap/rabbit-hole-pool/ "$HONEYPOT:/var/lib/trap/rabbit-hole-pool/" 2>/dev/null || true
[ -f "$PLAN" ] && rsync -t -e "$SSH" "$PLAN" "$HONEYPOT:$REMOTE_PLAN" || true
[ -f "$PLAN" ] && rsync -t -e "$SSH" "$PLAN" "$HONEYPOT:/var/lib/trap/cowrie-fs/rabbit-hole-plan.json" || true
pull_logs
