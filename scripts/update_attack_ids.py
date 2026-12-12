#!/usr/bin/env python3
import json
import pathlib
import urllib.request

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
out = pathlib.Path(__file__).resolve().parents[1] / "backend/app/core/attack_ids.json"
with urllib.request.urlopen(URL, timeout=60) as r:
    bundle = json.load(r)
ids = {}
for o in bundle["objects"]:
    if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
        for ref in o.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                ids[ref["external_id"]] = o["name"]
out.write_text(json.dumps(dict(sorted(ids.items())), indent=0))
print(f"wrote {len(ids)} technique ids to {out}")
