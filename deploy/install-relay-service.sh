#!/usr/bin/env bash
# Install and start the comms relay as a systemd user service that starts at boot.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p ~/.config/systemd/user
cp "$here/comms-relay.service" ~/.config/systemd/user/comms-relay.service
# Lingering lets the user's services run without a login session (starts them at boot).
[ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" = yes ] || loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now comms-relay.service
systemctl --user --no-pager status comms-relay.service | head -5
echo "Logs: journalctl --user -u comms-relay -f"
