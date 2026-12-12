#!/usr/bin/env python3
import os
import sys
import urllib.request

base = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SOC_URL", "http://localhost:8000")).rstrip("/")
token = os.environ.get("SOC_API_TOKEN") or sys.exit("set SOC_API_TOKEN (make token)")
req = urllib.request.Request(f"{base}/api/v1/demo/reset", method="POST", data=b"", headers={"Authorization": f"Bearer {token}"})
with urllib.request.urlopen(req, timeout=30) as r:
    print(r.read().decode())
