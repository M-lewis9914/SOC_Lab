#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
ansible -i "$ANSIBLE_DIR/inventory/lab.ini" --vault-password-file ../../secrets/vault_pass win-victim01 -m ansible.windows.win_shell -a   'New-Item -ItemType Directory -Force C:\admin | Out-Null; Set-Content C:\admin\backup.ps1 "Get-Date | Out-File C:\admin\last_backup.txt"; powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\admin\backup.ps1'
