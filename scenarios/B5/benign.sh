#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
echo "B5 is time-based: use WIN-VICTIM01 normally (browse, Windows Update, admin logons) for >= 8 h,"
echo "then count incidents: curl -s -H \"Authorization: Bearer $SOC_API_TOKEN\" http://10.10.0.20:8000/api/v1/incidents | jq length"
