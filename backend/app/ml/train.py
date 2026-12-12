from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.ingest.wazuh import normalize_wazuh_alert
from app.ml.model import CmdlineAnomalyModel, file_sha256, is_candidate
from app.ml.synth_baseline import generate
from app.models.schemas import SecurityEvent


def load_jsonl(path: str) -> list[dict]:
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        ev = normalize_wazuh_alert(obj) if "rule" in obj or "data" in obj else SecurityEvent(**obj)
        if is_candidate(ev):
            rows.append({"cmd": ev.command_line, "image": ev.process, "parent": ev.parent_process})
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--synthetic", action="store_true")
    src.add_argument("--baseline-jsonl")
    ap.add_argument("--out", default="models/ml_exec_001.joblib")
    ap.add_argument("--contamination", type=float, default=0.01)
    args = ap.parse_args(argv)
    if args.synthetic:
        records, label = generate(), "SYNTHETIC baseline (app/ml/synth_baseline.py) - retrain on real data"
    else:
        records, label = load_jsonl(args.baseline_jsonl), f"real baseline from {Path(args.baseline_jsonl).name}"
    if len(records) < 200:
        raise SystemExit(f"only {len(records)} usable events; collect more baseline first")
    model = CmdlineAnomalyModel(contamination=args.contamination).fit(records, label)
    model.save(args.out)
    Path(args.out).with_suffix(".json").write_text(json.dumps(model.meta, indent=2))
    print(json.dumps(model.meta, indent=2))
    print(f"\nML_MODEL_SHA256={file_sha256(args.out)}\n(add this line to .env; the backend refuses to load an unpinned model)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
