#!/usr/bin/env python3

from __future__ import annotations

import json
from pathlib import Path

DS = {"type": "grafana-postgresql-datasource", "uid": "soc-pg"}
OUT = Path(__file__).resolve().parent / "dashboards"
CONTAINMENT = "('block_ip_perimeter','disable_local_account','remove_from_local_admins','host_block_ip')"
DECIDED = "('approved','executing','succeeded','verified','verification_failed','failed','rolled_back','unknown')"


def target(sql: str, fmt: str = "table", ref: str = "A") -> dict:
    return {"refId": ref, "datasource": DS, "rawSql": sql.strip(), "format": fmt, "rawQuery": True, "editorMode": "code"}


def panel(pid, ptype, title, sql, x, y, w, h, fmt="table", unit=None, extra=None, description=None):
    p = {"id": pid, "type": ptype, "title": title, "datasource": DS, "gridPos": {"x": x, "y": y, "w": w, "h": h},
         "targets": [target(sql, fmt)], "fieldConfig": {"defaults": {}, "overrides": []}, "options": {}}
    if unit:
        p["fieldConfig"]["defaults"]["unit"] = unit
    if description:
        p["description"] = description
    if ptype == "stat":
        p["options"] = {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "value",
                        "graphMode": "none", "textMode": "auto"}
    if ptype == "timeseries":
        p["fieldConfig"]["defaults"]["custom"] = {"drawStyle": "line", "lineWidth": 2, "fillOpacity": 10, "spanNulls": False}
    if ptype == "table":
        p["options"] = {"showHeader": True, "cellHeight": "sm"}
    if extra:
        p.update(extra)
    return p


APPROVAL_ANNOTATION = {
    "name": "Approvals", "datasource": DS, "enable": True, "iconColor": "orange",
    "rawQuery": "", "target": target(f"""
SELECT decided_at AS time,
       action_id || ' ' || coalesce(params->>'ip', params->>'user', '') || ' - ' || status || ' by ' || coalesce(decided_by,'?') AS text,
       'approval' AS tags
FROM actions WHERE decided_at IS NOT NULL AND status IN {DECIDED} AND $__timeFilter(decided_at)""", ref="Anno"),
}


def dashboard(uid, title, panels, refresh="5s", time_from="now-3h", annotations=True):
    return {"uid": uid, "title": title, "tags": ["soc", "lab"], "timezone": "utc", "schemaVersion": 39, "version": 1,
            "editable": True, "refresh": refresh, "time": {"from": time_from, "to": "now"}, "panels": panels,
            "annotations": {"list": [APPROVAL_ANNOTATION] if annotations else []}, "templating": {"list": []}}


def soc_overview():
    return dashboard("soc-overview", "SOC Overview", [
        panel(1, "stat", "Open incidents", "SELECT count(*) FROM incidents WHERE status IN ('open','investigating')", 0, 0, 4, 4),
        panel(2, "stat", "Critical (time range)", "SELECT count(*) FROM incidents WHERE severity='critical' AND $__timeFilter(created_at)",
              4, 0, 4, 4),
        panel(3, "stat", "Contained", "SELECT count(*) FROM incidents WHERE status='contained' AND $__timeFilter(created_at)", 8, 0, 4, 4),
        panel(4, "stat", "MTTD (first event → incident)",
              "SELECT avg(extract(epoch FROM (created_at - first_seen))) FROM incidents WHERE NOT replay AND $__timeFilter(created_at)",
              12, 0, 6, 4, unit="s", description="Wall-clock incident creation minus event time of the first malicious event. Replayed incidents excluded."),
        panel(5, "stat", "MTTR (first event → verified containment)", f"""
SELECT avg(extract(epoch FROM (a.verified_at - i.first_seen))) FROM actions a JOIN incidents i ON i.id = a.incident_id
WHERE a.status='verified' AND a.action_id IN {CONTAINMENT} AND NOT i.replay AND $__timeFilter(a.verified_at)""",
              18, 0, 6, 4, unit="s"),
        panel(6, "timeseries", "Failed logons by source IP (watch it flatten after the approved block)", """
SELECT $__timeGroupAlias(ts, '15s'), coalesce(src_ip, 'unknown') AS metric, count(*) AS value
FROM events WHERE event_id IN ('4625', 'ssh_failed') AND $__timeFilter(ts) GROUP BY 1, 2 ORDER BY 1""",
              0, 4, 16, 9, fmt="time_series"),
        panel(7, "barchart", "Detections by rule (time range)", """
SELECT rule_id, count(*) AS detections FROM detections WHERE $__timeFilter(first_ts) GROUP BY 1 ORDER BY 2 DESC LIMIT 15""",
              16, 4, 8, 9, extra={"options": {"orientation": "horizontal", "xField": "rule_id"}}),
        panel(8, "timeseries", "Telemetry volume by channel", """
SELECT $__timeGroupAlias(ts, '1m'), coalesce(channel, 'other') AS metric, count(*) AS value
FROM events WHERE $__timeFilter(ts) GROUP BY 1, 2 ORDER BY 1""", 0, 13, 12, 8, fmt="time_series"),
        panel(9, "table", "Latest incidents", """
SELECT created_at AS "created", severity, status, title, stage_count AS stages, analysis_status AS ai,
       CASE WHEN replay THEN 'REPLAY' ELSE 'live' END AS source
FROM incidents ORDER BY created_at DESC LIMIT 20""", 12, 13, 12, 8),
        panel(10, "barchart", "Top MITRE techniques (from detections)", """
SELECT t AS technique, count(*) AS n FROM detections, jsonb_array_elements_text(doc->'mitre_techniques') AS t
WHERE $__timeFilter(first_ts) GROUP BY 1 ORDER BY 2 DESC LIMIT 12""", 0, 21, 24, 7,
              extra={"options": {"orientation": "horizontal", "xField": "technique"}}),
    ])


def response_audit():
    return dashboard("soc-response", "Response & Approval Audit", [
        panel(1, "stat", "Pending approvals", "SELECT count(*) FROM actions WHERE status='proposed'", 0, 0, 4, 4),
        panel(2, "stat", "Verified containment actions",
              f"SELECT count(*) FROM actions WHERE status='verified' AND action_id IN {CONTAINMENT} AND $__timeFilter(verified_at)",
              4, 0, 5, 4),
        panel(3, "stat", "Median decision time", """
SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM (decided_at - proposed_at)))
FROM actions WHERE decided_at IS NOT NULL AND decided_by NOT LIKE 'system:%' AND $__timeFilter(decided_at)""",
              9, 0, 5, 4, unit="s"),
        panel(4, "stat", "AI recommendation acceptance", f"""
SELECT 100.0 * count(*) FILTER (WHERE status IN {DECIDED}) / nullif(count(*) FILTER (WHERE decided_at IS NOT NULL), 0)
FROM actions WHERE ai_rank IS NOT NULL AND $__timeFilter(proposed_at)""", 14, 0, 5, 4, unit="percent",
              description="Share of decided AI recommendations that a human approved. 100% would be a rubber-stamping warning sign."),
        panel(5, "stat", "Rejected / expired", "SELECT count(*) FROM actions WHERE status IN ('rejected','expired') AND $__timeFilter(proposed_at)",
              19, 0, 5, 4),
        panel(6, "table", "Actions (who approved what, why, and what happened)", """
SELECT a.proposed_at AS proposed, a.action_id AS action, a.params::text AS target, a.source,
       a.ai_rank AS "AI rank", a.doc->>'risk_tier' AS risk, a.status, a.decided_by AS "decided by",
       a.doc->>'decision_reason' AS reason, extract(epoch FROM (a.decided_at - a.proposed_at))::int AS "decision s",
       a.adapter, a.doc->>'result_summary' AS result
FROM actions a WHERE $__timeFilter(a.proposed_at) ORDER BY a.proposed_at DESC LIMIT 100""", 0, 4, 24, 12),
        panel(7, "table", "Audit trail", """
SELECT ts, actor, event, incident_id, action_ref, details::text AS details FROM audit_log
WHERE $__timeFilter(ts) ORDER BY ts DESC LIMIT 200""", 0, 16, 24, 10),
    ])


def detection_quality():
    return dashboard("soc-detection-quality", "Detection Quality (evaluation runs)", [
        panel(1, "stat", "Last eval run", "SELECT max(created_at) FROM eval_results", 0, 0, 6, 4, unit="dateTimeAsIso"),
        panel(2, "stat", "Scenarios passed (last run)", """
SELECT 100.0 * avg(CASE WHEN passed THEN 1 ELSE 0 END) FROM eval_results
WHERE scenario IS NOT NULL AND run_id = (SELECT max(run_id) FROM eval_results)""", 6, 0, 6, 4, unit="percent"),
        panel(3, "stat", "False positives (last run)", """
SELECT coalesce(sum(fp), 0) FROM eval_results WHERE rule_id IS NOT NULL AND run_id = (SELECT max(run_id) FROM eval_results)""",
              12, 0, 6, 4),
        panel(4, "stat", "Mode / git", """
SELECT mode || ' @ ' || git_sha FROM eval_results WHERE run_id = (SELECT max(run_id) FROM eval_results) LIMIT 1""", 18, 0, 6, 4),
        panel(5, "table", "Per rule (last run)", """
SELECT rule_id, tp, fp, fn,
       round(tp::numeric / nullif(tp + fp, 0), 3) AS precision, round(tp::numeric / nullif(tp + fn, 0), 3) AS recall
FROM eval_results WHERE rule_id IS NOT NULL AND run_id = (SELECT max(run_id) FROM eval_results) ORDER BY rule_id""",
              0, 4, 12, 14),
        panel(6, "table", "Per scenario (last run)", """
SELECT scenario, kind, passed, doc->>'name' AS name, doc->>'top_action' AS "top action",
       doc->>'missed_rules' AS missed, doc->>'false_positive_rules' AS fp
FROM eval_results WHERE scenario IS NOT NULL AND run_id = (SELECT max(run_id) FROM eval_results) ORDER BY scenario""",
              12, 4, 12, 14),
    ], refresh="1m", time_from="now-30d", annotations=False)


def ai_health():
    return dashboard("soc-ai-health", "AI Assistant Health (local Ollama)", [
        panel(1, "stat", "Analyses (time range)", "SELECT count(*) FROM ai_analyses WHERE $__timeFilter(created_at)", 0, 0, 4, 4),
        panel(2, "stat", "Schema-valid first try", """
SELECT 100.0 * avg(CASE WHEN status='ok' AND retries=0 THEN 1 ELSE 0 END) FROM ai_analyses
WHERE status <> 'fallback' AND $__timeFilter(created_at)""", 4, 0, 5, 4, unit="percent"),
        panel(3, "stat", "Citation validity", "SELECT 100.0 * avg(citation_valid_rate) FROM ai_analyses WHERE status='ok' AND $__timeFilter(created_at)",
              9, 0, 5, 4, unit="percent"),
        panel(4, "stat", "Unsafe recommendations blocked", "SELECT coalesce(sum(blocked_recommendations),0) FROM ai_analyses WHERE $__timeFilter(created_at)",
              14, 0, 5, 4),
        panel(5, "stat", "Fallbacks (AI down/invalid)", "SELECT count(*) FROM ai_analyses WHERE status <> 'ok' AND $__timeFilter(created_at)",
              19, 0, 5, 4),
        panel(6, "timeseries", "Latency (ms)", """
SELECT created_at AS time, latency_ms AS value, coalesce(model, 'n/a') AS metric FROM ai_analyses
WHERE status='ok' AND $__timeFilter(created_at) ORDER BY 1""", 0, 4, 14, 9, fmt="time_series", unit="ms"),
        panel(7, "table", "Recent analyses", """
SELECT created_at, incident_id, status, model, prompt_version, latency_ms, retries, citation_valid_rate,
       claims_removed, blocked_recommendations, injection_flag
FROM ai_analyses ORDER BY created_at DESC LIMIT 30""", 14, 4, 10, 9),
        panel(8, "table", "Blocked recommendations (why the guardrails said no)", """
SELECT a.created_at, a.incident_id, r->>'action_id' AS action, (r->'target')::text AS target, r->>'reason' AS reason
FROM ai_analyses a, jsonb_array_elements(a.doc->'guardrails'->'rejected') AS r
WHERE $__timeFilter(a.created_at) ORDER BY a.created_at DESC LIMIT 50""", 0, 13, 24, 8),
    ], refresh="10s")


def telemetry_health():
    return dashboard("soc-telemetry", "Telemetry Health", [
        panel(1, "stat", "Last event (age)", "SELECT extract(epoch FROM (now() - max(ingested_at))) FROM events", 0, 0, 6, 4, unit="s"),
        panel(2, "stat", "Events (time range)", "SELECT count(*) FROM events WHERE $__timeFilter(ts)", 6, 0, 6, 4),
        panel(3, "stat", "Ingest lag p95", """
SELECT percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM (ingested_at - ts))) FROM events
WHERE NOT synthetic AND $__timeFilter(ts)""", 12, 0, 6, 4, unit="s"),
        panel(4, "stat", "Hosts reporting (1 h)", "SELECT count(DISTINCT host) FROM events WHERE ingested_at > now() - interval '1 hour'",
              18, 0, 6, 4),
        panel(5, "timeseries", "Events/min by channel", """
SELECT $__timeGroupAlias(ts, '1m'), coalesce(channel, 'other') AS metric, count(*) AS value FROM events
WHERE $__timeFilter(ts) GROUP BY 1, 2 ORDER BY 1""", 0, 4, 24, 9, fmt="time_series"),
        panel(6, "table", "Last event per host and channel", """
SELECT host, channel, max(ts) AS last_event, count(*) AS events FROM events WHERE $__timeFilter(ts)
GROUP BY 1, 2 ORDER BY 3 DESC""", 0, 13, 24, 8),
    ], refresh="30s", annotations=False)


def main():
    OUT.mkdir(exist_ok=True)
    for d in (soc_overview(), response_audit(), detection_quality(), ai_health(), telemetry_health()):
        (OUT / f"{d['uid']}.json").write_text(json.dumps(d, indent=2) + "\n")
        print("wrote", d["uid"], len(d["panels"]), "panels")


if __name__ == "__main__":
    main()
