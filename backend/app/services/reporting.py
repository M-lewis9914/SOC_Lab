from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from jinja2 import Environment

from app.core.mitre import format_techniques
from app.services.repository import Repository

TEMPLATE = """# Incident report – {{ inc.id }}
{% if inc.replay %}
> **REPLAY MODE** – this incident was produced from recorded/synthetic telemetry, not live events.
{% endif %}
| | |
|---|---|
| Title | {{ inc.title }} |
| Severity | **{{ inc.severity.value | upper }}** |
| Status | {{ inc.status.value }} |
| Category | {{ inc.category }} |
| First / last activity | {{ inc.first_seen.isoformat() }} / {{ inc.last_seen.isoformat() }} |
| Primary host | {{ inc.host }} |
| Source IP | {{ inc.src_ip or "n/a" }} |
| Entities | IPs: {{ inc.entities.ips | join(", ") or "-" }} · users: {{ inc.entities.users | join(", ") or "-" }} · hosts: {{ inc.entities.hosts | join(", ") or "-" }} |

## Attack timeline (detections)

| Time (UTC) | Rule | Engine | Severity | Hits | Description | Evidence |
|---|---|---|---|---|---|---|
{% for d in detections -%}
| {{ d.first_ts.strftime("%H:%M:%S") }} | {{ d.rule_id }} | {{ d.engine }} | {{ d.severity.value }} | {{ d.hit_count }} | {{ d.description | replace("|", "/") }} | {{ d.evidence_ids[:3] | join(", ") }} |
{% endfor %}

## MITRE ATT&CK
{% for t in techniques %}
- **{{ t.id }}** {{ t.name }} ({{ t.tactic }})
{%- endfor %}

## Threat intelligence
{% if inc.enrichment %}
| Indicator | Kind | Malicious | Label | Note |
|---|---|---|---|---|
{% for r in inc.enrichment -%}
| `{{ r.indicator }}` | {{ r.kind }} | {{ r.malicious if r.malicious is not none else "-" }} | {{ r.label or "-" }} | {{ r.skipped_reason or r.error or ("cached" if r.cached else "") }} |
{% endfor %}
{% else %}
No enrichment.
{% endif %}

## AI analysis
{% if analysis %}
- Status: **{{ analysis.status }}**{% if analysis.status != "ok" %} ({{ analysis.fallback_reason }}){% endif %}
- Model: {{ analysis.model or "n/a" }} {{ ("(" ~ analysis.model_digest[:19] ~ ")") if analysis.model_digest else "" }} · prompt {{ analysis.prompt_version }} · latency {{ analysis.latency_ms or "-" }} ms
- Guardrails: citation validity {{ analysis.guardrails.get("citation_valid_rate") }}, claims removed {{ analysis.guardrails.get("claims_removed") }}, recommendations blocked {{ analysis.guardrails.get("rejected", []) | length }}, injection suspected {{ a.injection_suspected if a else "-" }}

{% if a %}
**Verdict:** {{ a.verdict }} · **assessed severity:** {{ a.severity }}

{{ a.summary }}

**Key findings**
{% for c in a.key_findings %}
- {{ c.text }} _(evidence: {{ c.evidence_ids | join(", ") }})_
{%- endfor %}

**Open questions**
{% for q in a.open_questions %}
- {{ q }}
{%- endfor %}
{% endif %}
{% for r in analysis.guardrails.get("rejected", []) %}
- Blocked by guardrails: rank {{ r.rank }} `{{ r.action_id }}` {{ r.target }} – {{ r.reason }}
{%- endfor %}
{% else %}
No analysis yet.
{% endif %}

## Response actions

| Action | Target | Source | Risk | Status | Decided by | Reason | Result |
|---|---|---|---|---|---|---|---|
{% for x in actions -%}
| {{ x.action_id }} | {{ x.params }} | {{ x.source }}{% if x.ai_rank %} (AI #{{ x.ai_rank }}){% endif %} | {{ x.risk_tier }} | {{ x.status.value }} | {{ x.decided_by or "-" }} | {{ (x.decision_reason or "-") | replace("|", "/") }} | {{ (x.result_summary or "-") | replace("|", "/") }}{% if x.adapter == "dry-run" %} **[DRY RUN]**{% endif %} |
{% endfor %}

### Execution evidence
{% for e in executions %}
- `{{ e.started_at.strftime("%H:%M:%S") }}` {{ e.kind }} via **{{ e.adapter }}** → {{ "ok" if e.ok else ("pending" if e.pending else ("not verifiable" if e.ok is none else "FAILED")) }}: {{ e.summary }}
{%- endfor %}

## Audit trail
{% for x in audit %}
- {{ x.ts.strftime("%Y-%m-%d %H:%M:%S") }} · {{ x.actor }} · **{{ x.event }}**{% if x.action_ref %} · {{ x.action_ref }}{% endif %}{% if x.details.get("reason") %} · reason: {{ x.details.get("reason") }}{% endif %}
{%- endfor %}

---
*Generated {{ generated_at }} by SOC_Lab.*
"""

_MD_SPECIAL = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;", "|": "\\|", "[": "\\[", "]": "\\]",
                             "`": "'", "\r": " ", "\n": " "})


def _md_safe(value):
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value).translate(_MD_SPECIAL)


_env = Environment(autoescape=False, finalize=_md_safe)
_template = _env.from_string(TEMPLATE)


def render_report(repo: Repository, incident_id: str) -> Optional[tuple[str, dict]]:
    inc = repo.get_incident(incident_id)
    if inc is None:
        return None
    detections = repo.list_detections(incident_id)
    analysis = repo.get_analysis(inc.analysis_id) if inc.analysis_id else None
    actions = repo.list_actions(incident_id=incident_id)
    executions = sorted((e for a in actions for e in repo.list_executions(a.id)), key=lambda e: e.started_at)
    audit = list(reversed(repo.list_audit(incident_id=incident_id, limit=1000)))
    md = _template.render(
        inc=inc, detections=detections, techniques=format_techniques(inc.mitre_techniques), analysis=analysis,
        a=_AttrDict(analysis.analysis) if analysis and analysis.analysis else None, actions=actions,
        executions=executions, audit=audit, generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    data = {
        "incident": inc.model_dump(mode="json"),
        "detections": [d.model_dump(mode="json") for d in detections],
        "analysis": analysis.model_dump(mode="json") if analysis else None,
        "actions": [a.model_dump(mode="json") for a in actions],
        "executions": [e.model_dump(mode="json") for e in executions],
        "audit": [x.model_dump(mode="json") for x in audit],
    }
    return md, data


def write_report(repo: Repository, incident_id: str, reports_dir: str) -> Optional[tuple[str, str]]:
    rendered = render_report(repo, incident_id)
    if rendered is None:
        return None
    md, data = rendered
    d = Path(reports_dir)
    d.mkdir(parents=True, exist_ok=True)
    md_path, json_path = d / f"{incident_id}.md", d / f"{incident_id}.json"
    md_path.write_text(md, encoding="utf-8")
    json_path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return str(md_path), str(json_path)


class _AttrDict(dict):

    def __getattr__(self, item):
        v = self.get(item)
        if isinstance(v, dict):
            return _AttrDict(v)
        if isinstance(v, list):
            return [_AttrDict(x) if isinstance(x, dict) else x for x in v]
        return v
