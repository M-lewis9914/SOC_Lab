#!/usr/bin/env python3
import json
import os
import sys
import urllib.request

scenario = sys.argv[1] if len(sys.argv) > 1 else "S4"
base = (sys.argv[2] if len(sys.argv) > 2 else os.environ.get("SOC_URL", "http://localhost:8000")).rstrip("/")
token = os.environ.get("SOC_API_TOKEN") or sys.exit("set SOC_API_TOKEN (make token)")
req = urllib.request.Request(f"{base}/api/v1/demo/replay/{scenario}", method="POST", data=b"",
                             headers={"Authorization": f"Bearer {token}"})
with urllib.request.urlopen(req, timeout=30) as r:
    print(json.dumps(json.load(r), indent=2))
