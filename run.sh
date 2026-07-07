#!/usr/bin/env bash
# Launch the WiFi Audit UI.
#
# The GUI itself is unprivileged. The aircrack-ng commands it invokes are
# prefixed with `sudo` internally, so you will be prompted for a password the
# first time a privileged action runs (or configure passwordless sudo for the
# aircrack-ng tools). Run on Linux with a monitor-mode-capable WiFi adapter.
set -euo pipefail
cd "$(dirname "$0")"
[ -d out ] || ./build.sh
java -cp out com.wifiaudit.WifiAuditApp
