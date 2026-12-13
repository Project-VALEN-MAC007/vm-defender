#!/usr/bin/env bash
# Remove what the TRAP MCP left on the Defender (the code is gone from the repo).
#   sudo bash deploy/remove-trap-mcp.sh            # show what would change
#   sudo bash deploy/remove-trap-mcp.sh --apply    # change it
# Backs up every file it changes to /var/backups/trap-mcp-removal-<time>/.
set -euo pipefail
APPLY=0; [ "${1:-}" = "--apply" ] && APPLY=1
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
STAMP=$(date -u +%Y%m%dT%H%M%SZ); BACKUP=/var/backups/trap-mcp-removal-$STAMP
KEYS=/home/kali/.ssh/authorized_keys
do_or_say() { if [ $APPLY -eq 1 ]; then "$@"; else echo "would run: $*"; fi; }

echo "== sudoers"
if [ -e /etc/sudoers.d/trap-mcp ]; then
  cat /etc/sudoers.d/trap-mcp
  do_or_say mkdir -p "$BACKUP"; do_or_say cp -a /etc/sudoers.d/trap-mcp "$BACKUP/"
  do_or_say rm -f /etc/sudoers.d/trap-mcp
else echo "not present"; fi

echo "== code on the host"
for path in /opt/trap/run_mcp.py /opt/trap/defender/mcp; do
  if [ -e "$path" ]; then do_or_say mkdir -p "$BACKUP"; do_or_say cp -a "$path" "$BACKUP/"; do_or_say rm -rf "$path"
  else echo "$path not present"; fi
done

echo "== SSH key for the MCP (lines that run run_mcp.py or are named trap_mcp)"
if [ -f "$KEYS" ] && grep -nE 'run_mcp|trap_mcp|trap-mcp' "$KEYS"; then
  if [ $APPLY -eq 1 ]; then
    mkdir -p "$BACKUP"; cp -a "$KEYS" "$BACKUP/authorized_keys"
    grep -vE 'run_mcp|trap_mcp|trap-mcp' "$KEYS" > "$KEYS.new" || true
    chown kali:kali "$KEYS.new"; chmod 600 "$KEYS.new"; mv "$KEYS.new" "$KEYS"
  fi
else echo "no MCP key lines"; fi

echo "== check"
visudo -c >/dev/null && echo "sudoers OK"
if [ $APPLY -eq 1 ]; then
  ! sudo -l -U kali 2>/dev/null | grep -q run_mcp && echo "kali can no longer run run_mcp.py"
  echo "backup: $BACKUP"
  echo "Also remove the trap MCP entry from Codex (~/.codex/config.toml) and Claude Desktop (claude_desktop_config.json) on the laptop."
else
  echo "dry run only: add --apply to change anything"
fi
