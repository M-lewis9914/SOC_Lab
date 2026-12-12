#!/usr/bin/env python3
import base64
import json
import os
import pathlib
import urllib.request

url = os.environ.get("GRAFANA_URL", "http://localhost:3000").rstrip("/")
auth = base64.b64encode(os.environ["GRAFANA_AUTH"].encode()).decode()
for f in sorted(pathlib.Path(__file__).resolve().parents[1].glob("grafana/dashboards/*.json")):
    body = json.dumps({"dashboard": json.loads(f.read_text()), "overwrite": True, "folderUid": ""}).encode()
    req = urllib.request.Request(f"{url}/api/dashboards/db", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Basic {auth}"})
    with urllib.request.urlopen(req, timeout=15) as r:
        print(f.name, json.load(r).get("status"))
