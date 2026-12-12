#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
echo "[S1] TCP SYN scan of $VICTIM_NET (Suricata sid 9000001 on lnx-web01)"
sudo nmap -sS -T4 --top-ports 200 "$VICTIM_NET" -oN /tmp/s1_scan.txt
