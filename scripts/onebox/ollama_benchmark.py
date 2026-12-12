#!/usr/bin/env python3
import argparse
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def generate(url: str, model: str, prompt: str, num_predict: int) -> dict:
    body = json.dumps({"model": model, "prompt": prompt, "stream": False,
                       "options": {"temperature": 0, "num_predict": num_predict}}).encode()
    req = urllib.request.Request(f"{url}/api/generate", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.load(r)


def rate(count, ns):
    return round(count / (ns / 1e9), 1) if count and ns else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("models", nargs="*", default=["qwen2.5:3b", "qwen2.5:7b"])
    ap.add_argument("--url", default="http://localhost:11434")
    a = ap.parse_args()
    rows = []
    for m in a.models:
        print(f"\n=== {m}")
        generate(a.url, m, "Say OK.", 4)
        long_prompt = "Summarize this security log line by line.\n" + "\n".join(
            f"2026-11-29T10:{i % 60:02d}:00Z WIN-VICTIM01 4625 logon failure user=jdoe src=10.30.0.5" for i in range(150))
        r = generate(a.url, m, long_prompt, 300)
        gen = rate(r.get("eval_count"), r.get("eval_duration"))
        pp = rate(r.get("prompt_eval_count"), r.get("prompt_eval_duration"))
        print(f"prompt processing {pp} tok/s, generation {gen} tok/s")
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "bench.json"
            t0 = time.time()
            subprocess.run([sys.executable, str(ROOT / "eval/run_eval.py"), "--scenarios", "S4,S9", "--ai-url", a.url,
                            "--ai-model", m, "--out", str(out)], check=False, capture_output=True, text=True)
            wall = time.time() - t0
            res = json.loads(out.read_text())["results"] if out.exists() else []
        for x in res:
            ai = x.get("ai") or {}
            rows.append((m, x["scenario"], gen, pp, ai.get("status"), ai.get("latency_ms"), ai.get("retries"),
                         ai.get("citation_valid_rate"), ai.get("blocked"), x.get("top_action"), x.get("passed")))
        print(f"eval wall time {wall:.0f}s (includes several analyses per incident)")
    print("\n| model | scenario | gen tok/s | prompt tok/s | AI status | last analysis ms | retries | citations valid "
          "| blocked | top action | scenario passed |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(str(v) for v in r) + " |")
    print("\nRule of thumb: if 'last analysis ms' is over ~90000 on S4, use the smaller model for the live demo,"
          "\nor narrate the timeline while it finishes (the analysis starts automatically).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
