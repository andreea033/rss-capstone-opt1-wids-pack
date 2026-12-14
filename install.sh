#!/usr/bin/env bash
# Install the WIDS pack on the Wazuh manager (Wazuh VM). Run as root:
#   sudo bash install.sh
# - backs up local_decoder.xml / local_rules.xml if they still hold the Session 2
#   wids-lab decoder (its program name WIDS would compete with this pack)
# - installs the pack decoders and rules
# - makes sure the manager watches /var/log/wids-lab.log (Session 2, Step 9)
# - validates the configuration, and restarts the manager only if it is valid
set -euo pipefail
cd "$(dirname "$0")"
OSSEC=/var/ossec
BK="$OSSEC/etc/wids-pack-backup-$(date +%Y%m%d-%H%M%S)"

[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
mkdir -p "$BK"
cp -a "$OSSEC/etc/ossec.conf" "$BK/"

# 1. Session 2 decoder/rules use program name WIDS too: move them aside
if grep -q 'wids-lab' "$OSSEC/etc/decoders/local_decoder.xml" 2>/dev/null; then
  cp -a "$OSSEC/etc/decoders/local_decoder.xml" "$BK/"
  cat > "$OSSEC/etc/decoders/local_decoder.xml" <<'EOF'
<!-- Local decoders. The Session 2 wids-lab decoder was moved to the wids-pack backup folder. -->
<decoder name="local_decoder_example">
    <program_name>local_decoder_example</program_name>
</decoder>
EOF
  echo "Session 2 local_decoder.xml backed up to $BK"
fi
if grep -q 'wids-lab' "$OSSEC/etc/rules/local_rules.xml" 2>/dev/null; then
  cp -a "$OSSEC/etc/rules/local_rules.xml" "$BK/"
  cat > "$OSSEC/etc/rules/local_rules.xml" <<'EOF'
<!-- Local rules. The Session 2 rules 100100/100101 were moved to the wids-pack backup folder. -->
<group name="local,">
</group>
EOF
  echo "Session 2 local_rules.xml backed up to $BK"
fi
chown wazuh:wazuh "$OSSEC/etc/decoders/local_decoder.xml" "$OSSEC/etc/rules/local_rules.xml"

# 2. Install the pack
install -o wazuh -g wazuh -m 660 decoders/wids_pack_decoders.xml "$OSSEC/etc/decoders/wids_pack_decoders.xml"
install -o wazuh -g wazuh -m 660 rules/wids_pack_rules.xml       "$OSSEC/etc/rules/wids_pack_rules.xml"

# 3. Watched log file (Session 2, Step 9) - add only if missing
touch /var/log/wids-lab.log
if ! grep -q '/var/log/wids-lab.log' "$OSSEC/etc/ossec.conf"; then
  cat >> "$OSSEC/etc/ossec.conf" <<'EOF'

<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/wids-lab.log</location>
  </localfile>
</ossec_config>
EOF
  echo "Added localfile /var/log/wids-lab.log to ossec.conf"
fi

# 4. Validate, then restart
if "$OSSEC/bin/wazuh-analysisd" -t; then
  systemctl restart wazuh-manager
  echo "OK: configuration valid, wazuh-manager restarted. Backup: $BK"
else
  echo "Configuration test FAILED - manager NOT restarted. Fix the error above." >&2
  echo "To undo: cp $BK/* back and remove $OSSEC/etc/{decoders,rules}/wids_pack_*.xml" >&2
  exit 1
fi
