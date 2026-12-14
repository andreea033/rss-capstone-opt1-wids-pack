#!/usr/bin/env bash
# Live demo: append corpus lines to the watched log, with the CURRENT time,
# so they reach the dashboard (Session 2, Steps 9-11). Run on the Wazuh VM:
#   sudo bash send_live.sh            # all blocks, 1 line per second
#   sudo bash send_live.sh S C        # only blocks S and C
#   DELAY=0.3 sudo -E bash send_live.sh B
# Then: Threat Hunting -> rule.groups:wids_pack (Last 15 minutes).
set -euo pipefail
cd "$(dirname "$0")"
LOG="${LOG:-/var/log/wids-lab.log}"
DELAY="${DELAY:-1}"
blocks=("$@")

sent=0
while IFS= read -r line; do
  [[ -z "${line// }" || "$line" =~ ^[[:space:]]*# ]] && continue
  block=$(echo "$line" | cut -d'|' -f2 | tr -d ' ')
  if (( ${#blocks[@]} )) && [[ ! " ${blocks[*]} " =~ " $block " ]]; then continue; fi
  msg=$(echo "$line" | cut -d'|' -f5- | sed 's/^ *//')
  # replace the 15-character syslog timestamp with the current time
  echo "$(date '+%b %e %H:%M:%S')${msg:15}" >> "$LOG"
  sent=$((sent + 1))
  sleep "$DELAY"
done < corpus/corpus.txt
echo "Appended $sent lines to $LOG at $(date '+%H:%M:%S')"
