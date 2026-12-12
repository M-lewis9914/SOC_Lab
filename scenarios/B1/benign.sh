#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
ansible -i "$ANSIBLE_DIR/inventory/lab.ini" --vault-password-file ../../secrets/vault_pass win-victim01 \
  -m ansible.windows.win_shell -a "foreach (\$p in 'Wintr2026!','Winter2026','winter2026!') { net use \\\\localhost\\IPC\$ /user:jdoe \$p 2>\$null }; net use \\\\localhost\\IPC\$ /user:jdoe '$JDOE_PASS'; net use \\\\localhost\\IPC\$ /delete /y"
