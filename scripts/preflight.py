#!/usr/bin/env python3
import json
import sys
import urllib.request

GREEN, YELLOW = "\033[32m OK \033[0m", "\033[33mWARN\033[0m"
base = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000").rstrip("/")
try:
    with urllib.request.urlopen(f"{base}/api/v1/health", timeout=10) as r:
        h = json.load(r)
except Exception as exc:
    print(f"\033[31mFAIL\033[0m control plane unreachable at {base}: {exc}")
    sys.exit(1)

checks = [
    ("database", h["database"] == "ok", h["database"]),
    ("ollama", h["ollama"] == "ok", f"{h['ollama']} ({h.get('model')})"),
    ("telemetry < 5 min old", (h["telemetry_last_ingest_s"] or 10**9) < 300, f"{h['telemetry_last_ingest_s']} s"),
    ("sigma rules", not h["sigma"]["rejected"], f"{h['sigma']['loaded']} loaded, rejected {h['sigma']['rejected']}"),
    ("executions not paused", not h["execution_paused"], "paused" if h["execution_paused"] else "running"),
    ("workers", all(h["workers"].values()) and h["workers"], str(h["workers"])),
]
checks += [(f"executor {k}", v == "live", v) for k, v in h["executors"].items()]
bad = 0
for name, ok, detail in checks:
    label = GREEN if ok else YELLOW
    print(f"{label} {name:28} {detail}")
    bad += not ok
print("\nAll green." if not bad else f"\n{bad} warning(s): DRY RUN executors and missing telemetry are visible to the audience.")
sys.exit(0)
