#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
echo "Run from the authorized scanner IP 10.10.0.50 (add it as an alias on the control host if needed):"
sudo nmap -sS -T4 --top-ports 200 "$VICTIM_NET" -S 10.10.0.50 -e "${SCAN_IFACE:-eth0}" -Pn
