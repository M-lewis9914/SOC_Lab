#!/usr/bin/env python3
import argparse
import json
from datetime import datetime, timezone

WANTED = {"fwd_fastapi", "suricata", "syscheck"}


def ts(s: str) -> datetime:
    s = s.replace("Z", "+00:00")
    if len(s) > 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


ap = argparse.ArgumentParser()
ap.add_argument("--alerts", required=True)
ap.add_argument("--since", required=True)
ap.add_argument("--until", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--agents", help="comma-separated agent names to keep")
a = ap.parse_args()
since, until = ts(a.since), ts(a.until)
agents = set(a.agents.split(",")) if a.agents else None
out = []
with open(a.alerts, encoding="utf-8") as f:
    for line in f:
        try:
            alert = json.loads(line)
        except ValueError:
            continue
        if not WANTED & set(alert.get("rule", {}).get("groups", [])):
            continue
        if agents and alert.get("agent", {}).get("name") not in agents:
            continue
        if since <= ts(alert["timestamp"]) <= until:
            out.append(alert)
with open(a.out, "w", encoding="utf-8") as f:
    json.dump(out, f, indent=1)
print(f"wrote {len(out)} alerts to {a.out}")
