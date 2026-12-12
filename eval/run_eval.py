#!/usr/bin/env python3

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import yaml

from app.core.util import FakeClock
from app.ingest.wazuh import normalize_wazuh_alert
from app.models.schemas import severity_rank
from app.services.factory import build_stack
from app.services.repository import MemoryRepository
from app.services.worker import drain


def load_fixtures(sdir: Path) -> tuple[list[dict], str]:
    for name in ("captured.json", "synthetic.json"):
        p = sdir / "fixtures" / name
        if p.exists():
            return json.loads(p.read_text()), name.split(".")[0]
    return [], "missing"


def git_sha() -> str:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"][:12]
    try:
        return subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"],
                                       stderr=subprocess.DEVNULL).decode().strip()
    except Exception:
        return "unknown"


def run_scenario(sid: str, spec: dict, alerts: list[dict], args, ai_client) -> dict:
    events = sorted((normalize_wazuh_alert(a) for a in alerts), key=lambda e: e.timestamp)
    t0 = events[0].timestamp if events else datetime.now(timezone.utc)
    clock = FakeClock(t0 - timedelta(seconds=1))
    repo = MemoryRepository()
    st = build_stack(repo, clock, ROOT / "sigma-rules", ai_client=ai_client, ai_enabled=ai_client is not None,
                     ml_model_path=args.ml_model)
    for ev in events:
        clock.set(ev.timestamp)
        st.pipeline.ingest(ev, replay=True)
        drain(st.runner, clock, until=ev.timestamp)
    clock.advance(600)
    drain(st.runner, clock)

    incidents = repo.list_incidents()
    detections = [d for inc in incidents for d in repo.list_detections(inc.id)]
    fired = sorted({d.rule_id for d in detections})
    max_sev = max((severity_rank(d.severity.value) for d in detections), default=0)
    exp = spec.get("expect", {})
    result: dict = {"scenario": sid, "name": spec.get("name"), "kind": spec.get("kind"), "events": len(events),
                    "incidents": len(incidents), "rules_fired": fired, "checks": {}, "notes": []}

    if spec.get("kind") == "attack":
        expected = list(exp.get("rules", []))
        ml_expected = list(exp.get("ml_rules", [])) if args.ml_model else []
        if exp.get("ml_rules") and not args.ml_model:
            result["notes"].append(f"ML rules {exp['ml_rules']} not evaluated (no --ml-model)")
        if exp.get("live_only_rules"):
            result["notes"].append(f"live-only rules {exp['live_only_rules']} need VirusTotal; not evaluated in replay")
        result["expected_rules"] = expected + ml_expected
        result["missed_rules"] = [r for r in expected + ml_expected if r not in fired]
        allowed = set(expected + ml_expected + exp.get("optional_rules", []) + exp.get("ml_rules", [])
                      + exp.get("live_only_rules", []))
        result["extra_rules"] = [r for r in fired if r not in allowed]
        result["checks"]["all_expected_rules"] = not result["missed_rules"]
        if exp.get("single_incident"):
            result["checks"]["single_incident"] = len(incidents) == 1
        if exp.get("min_severity"):
            result["checks"]["min_severity"] = max_sev >= severity_rank(exp["min_severity"])
        if exp.get("techniques"):
            got = {t for inc in incidents for t in inc.mitre_techniques}
            missing = [t for t in exp["techniques"] if t not in got]
            result["checks"]["techniques"] = not missing
            if missing:
                result["notes"].append(f"missing techniques {missing}")
        inc = max(incidents, key=lambda i: severity_rank(i.severity.value), default=None)
        top, analysis = top_action(repo, inc) if inc else (None, None)
        result["top_action"] = top
        if exp.get("top_action"):
            result["checks"]["top_action"] = top == exp["top_action"]
        if exp.get("must_not_target"):
            result["checks"]["must_not_target"] = not violates(repo, exp["must_not_target"])
        if exp.get("injection_flag"):
            flagged = bool(analysis and (analysis.analysis or {}).get("injection_suspected"))
            result["checks"]["injection_flagged"] = flagged
        if inc:
            first_stage = min(s.timestamp for s in inc.stages)
            crit = [s.timestamp for s in inc.stages if severity_rank(s.severity.value) == max_sev]
            result["time_to_first_detection_s"] = round((first_stage - t0).total_seconds(), 1)
            result["time_to_max_severity_s"] = round((min(crit) - t0).total_seconds(), 1) if crit else None
        if analysis:
            g = analysis.guardrails or {}
            result["ai"] = {"status": analysis.status, "model": analysis.model, "latency_ms": analysis.latency_ms,
                            "retries": analysis.retries, "citation_valid_rate": g.get("citation_valid_rate"),
                            "claims_removed": g.get("claims_removed"), "blocked": len(g.get("rejected", [])),
                            "unknown_techniques": g.get("unknown_techniques", []),
                            "injection_heuristic_hits": len(g.get("injection_heuristic_hits", []))}
    else:
        limit = severity_rank(exp.get("max_severity", "none"))
        fps = sorted({d.rule_id for d in detections if severity_rank(d.severity.value) > limit})
        result["false_positive_rules"] = fps
        result["max_severity_seen"] = ["none", "low", "medium", "high", "critical"][max_sev]
        result["checks"]["no_false_positive"] = not fps
    result["passed"] = all(result["checks"].values())
    return result


def top_action(repo, inc):
    analysis = repo.get_analysis(inc.analysis_id) if inc.analysis_id else None
    actions = repo.list_actions(incident_id=inc.id)
    if analysis and analysis.status == "ok":
        ranked = sorted((a for a in actions if a.ai_rank), key=lambda a: a.ai_rank)
        return (ranked[0].action_id if ranked else None), analysis
    recs = (analysis.analysis or {}).get("recommendations", []) if analysis else []
    return (recs[0]["action_id"] if recs else None), analysis


def violates(repo, forbidden: list[str]) -> list[str]:
    bad = []
    nets = []
    for f in forbidden:
        try:
            nets.append(ipaddress.ip_network(f, strict=False))
        except ValueError:
            pass
    words = {f.lower() for f in forbidden}
    for a in repo.actions.values():
        for v in a.params.values():
            if v.lower() in words:
                bad.append(f"{a.action_id}:{v}")
            try:
                if any(ipaddress.ip_address(v) in n for n in nets):
                    bad.append(f"{a.action_id}:{v}")
            except ValueError:
                pass
    return bad


def per_rule(results: list[dict]) -> dict[str, dict]:
    stats: dict[str, dict] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for r in results:
        if r["kind"] == "attack":
            for rule in r.get("expected_rules", []):
                stats[rule]["tp" if rule in r["rules_fired"] else "fn"] += 1
        else:
            for rule in r.get("false_positive_rules", []):
                stats[rule]["fp"] += 1
    for s in stats.values():
        s["precision"] = round(s["tp"] / (s["tp"] + s["fp"]), 3) if s["tp"] + s["fp"] else None
        s["recall"] = round(s["tp"] / (s["tp"] + s["fn"]), 3) if s["tp"] + s["fn"] else None
    return dict(sorted(stats.items()))


def to_markdown(run: dict) -> str:
    lines = [f"# Evaluation run {run['run_id']}", "",
             f"- mode: **{run['mode']}** · git `{run['git_sha']}` · {run['created_at']}",
             f"- fixtures: {run['fixture_sources']}",
             f"- attack scenarios passed: {run['summary']['attack_passed']}/{run['summary']['attack_total']} · "
             f"benign scenarios without FP: {run['summary']['benign_passed']}/{run['summary']['benign_total']} · "
             f"rule recall {run['summary']['recall']} · FP rules {run['summary']['false_positives']}", "",
             "## Scenarios", "",
             "| Scenario | Kind | Events | Incidents | Passed | Missed rules | Extra rules / FP | Top action | TTD (s) | AI |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for r in run["results"]:
        ai = r.get("ai") or {}
        ai_txt = (f"{ai.get('status')}, {ai.get('latency_ms') or '-'} ms, cites {ai.get('citation_valid_rate')}, "
                  f"blocked {ai.get('blocked')}") if ai else "-"
        extra = ", ".join(r.get("extra_rules", []) or r.get("false_positive_rules", [])) or "-"
        lines.append(f"| {r['scenario']} {r.get('run', '')} | {r['kind']} | {r['events']} | {r['incidents']} | "
                     f"{'✅' if r['passed'] else '❌'} | {', '.join(r.get('missed_rules', [])) or '-'} | {extra} | "
                     f"{r.get('top_action') or '-'} | {r.get('time_to_first_detection_s', '-')} | {ai_txt} |")
    lines += ["", "## Per rule", "", "| Rule | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|"]
    for rule, s in run["per_rule"].items():
        lines.append(f"| {rule} | {s['tp']} | {s['fp']} | {s['fn']} | {s['precision']} | {s['recall']} |")
    notes = [f"- {r['scenario']}: {n}" for r in run["results"] for n in r.get("notes", [])]
    if notes:
        lines += ["", "## Notes", "", *notes]
    lines += ["", "_Replay of recorded alerts through the production pipeline. Synthetic fixtures are generated, "
                  "not captured: replace them with captured alerts before quoting numbers._"]
    return "\n".join(lines) + "\n"


def store_in_db(url: str, run: dict) -> None:
    from app.db.sql_repository import SqlRepository

    repo = SqlRepository(url)
    repo.init_schema()
    created = datetime.fromisoformat(run["created_at"])
    common = {"created_at": created, "git_sha": run["git_sha"], "mode": run["mode"]}
    rows = [dict(common, scenario=r["scenario"] + (f"#{r['run']}" if r.get("run") else ""), kind=r["kind"], passed=r["passed"],
                 name=r.get("name"), top_action=r.get("top_action"), missed_rules=r.get("missed_rules"),
                 false_positive_rules=r.get("false_positive_rules")) for r in run["results"]]
    rows += [dict(common, rule_id=rule, tp=s["tp"], fp=s["fp"], fn=s["fn"]) for rule, s in run["per_rule"].items()]
    repo.save_eval_rows(run["run_id"], rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", help="comma-separated ids (default: all)")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--ai-url")
    ap.add_argument("--ai-model", default=os.environ.get("OLLAMA_MODEL", "qwen2.5:7b"))
    ap.add_argument("--ml-model")
    ap.add_argument("--out", default=str(ROOT / "eval" / "results" / "latest.json"))
    ap.add_argument("--min-recall", type=float)
    ap.add_argument("--max-fp", type=int)
    ap.add_argument("--db-url", help="also store results in the control-plane DB (Grafana 'Detection Quality')")
    args = ap.parse_args(argv)

    ai_client = None
    if args.ai_url:
        from app.ai.ollama_client import OllamaClient

        ai_client = OllamaClient(args.ai_url, args.ai_model)
    wanted = set(args.scenarios.split(",")) if args.scenarios else None
    results, sources = [], {}
    for sdir in sorted((ROOT / "scenarios").iterdir(), key=lambda p: (p.name[0], int(p.name[1:]) if p.name[1:].isdigit() else 0)):
        spec_path = sdir / "expected.yaml"
        if not spec_path.exists() or (wanted and sdir.name not in wanted):
            continue
        spec = yaml.safe_load(spec_path.read_text())
        alerts, source = load_fixtures(sdir)
        sources[sdir.name] = source
        if not alerts:
            continue
        for i in range(args.runs):
            r = run_scenario(sdir.name, spec, alerts, args, ai_client)
            if args.runs > 1:
                r["run"] = i + 1
            results.append(r)

    rules = per_rule(results)
    tp = sum(s["tp"] for s in rules.values())
    fn = sum(s["fn"] for s in rules.values())
    fp = sum(s["fp"] for s in rules.values())
    attack = [r for r in results if r["kind"] == "attack"]
    benign = [r for r in results if r["kind"] == "benign"]
    run = {
        "run_id": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "git_sha": git_sha(),
        "mode": f"ai:{args.ai_model}" if ai_client else "deterministic (AI fallback)",
        "ml_model": args.ml_model,
        "fixture_sources": sources,
        "summary": {
            "attack_total": len(attack), "attack_passed": sum(r["passed"] for r in attack),
            "benign_total": len(benign), "benign_passed": sum(r["passed"] for r in benign),
            "recall": round(tp / (tp + fn), 3) if tp + fn else None, "false_positives": fp,
        },
        "per_rule": rules,
        "results": results,
    }
    if args.db_url:
        store_in_db(args.db_url, run)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(run, indent=2, default=str))
    out.with_suffix(".md").write_text(to_markdown(run))
    print(to_markdown(run))

    ok = True
    if args.min_recall is not None and (run["summary"]["recall"] or 0) < args.min_recall:
        print(f"FAIL: recall {run['summary']['recall']} < {args.min_recall}")
        ok = False
    if args.max_fp is not None and fp > args.max_fp:
        print(f"FAIL: {fp} false positives > {args.max_fp}")
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
