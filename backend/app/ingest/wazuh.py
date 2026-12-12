from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from app.core.util import normalize_user, parse_ts
from app.models.schemas import LogSource, SecurityEvent

CHANNELS = {
    "security": "security",
    "system": "system",
    "microsoft-windows-sysmon/operational": "sysmon",
    "microsoft-windows-powershell/operational": "powershell",
    "windows powershell": "powershell",
}

_BAD_IPS = {"-", "", "::1", "127.0.0.1", "0.0.0.0", "::"}
_SSHD_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_SSHD_OK = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")


def _get(d: dict, path: str, default: Any = None) -> Any:
    cur: Any = d
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def _ip(value: Any) -> str | None:
    if value is None:
        return None
    v = str(value).strip()
    if v.startswith("::ffff:"):
        v = v[7:]
    return None if v in _BAD_IPS else v


def _int(value: Any) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def parse_hashes(value: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not value:
        return out
    for part in str(value).split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip().lower()
    return out


def evidence_id_for(alert: dict) -> str:
    key = "|".join(
        str(x) for x in (_get(alert, "agent.id", ""), alert.get("id", ""), alert.get("timestamp", ""))
    )
    if key.strip("|") == "":
        key = json.dumps(alert, sort_keys=True, default=str)
    return "ev-" + hashlib.sha256(key.encode()).hexdigest()[:12]


def normalize_wazuh_alert(alert: dict) -> SecurityEvent:
    rule = alert.get("rule", {}) or {}
    host = _get(alert, "agent.name") or _get(alert, "data.win.system.computer") or alert.get("hostname") or "unknown"
    base: dict[str, Any] = dict(
        evidence_id=evidence_id_for(alert),
        host=str(host),
        wazuh_rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
        wazuh_rule_level=_int(rule.get("level")),
        message=str(rule.get("description") or alert.get("full_log") or "")[:2000],
        raw=alert,
        synthetic=bool(alert.get("_synthetic", False)),
    )
    alert_ts = parse_ts(alert.get("timestamp")) or datetime.now(timezone.utc)

    if isinstance(_get(alert, "data.win"), dict):
        return _windows(alert, base, alert_ts)
    if isinstance(alert.get("syscheck"), dict):
        return _fim(alert, base, alert_ts)
    if _get(alert, "data.event_type") is not None or isinstance(_get(alert, "data.alert"), dict):
        return _suricata(alert, base, alert_ts)
    return _linux_or_generic(alert, base, alert_ts)


def _windows(alert: dict, base: dict, alert_ts) -> SecurityEvent:
    system = _get(alert, "data.win.system", {}) or {}
    ed = _get(alert, "data.win.eventdata", {}) or {}
    channel_raw = str(system.get("channel", "")).lower()
    channel = CHANNELS.get(channel_raw, channel_raw or None)
    eid = str(system.get("eventID", "")) or None
    ts = parse_ts(system.get("systemTime")) or alert_ts

    ev: dict[str, Any] = dict(base, timestamp=ts, source=LogSource.windows, channel=channel, event_id=eid)
    fields: dict[str, Any] = {}

    if channel == "sysmon":
        ev["user"] = normalize_user(ed.get("user"))
        ev["process"] = ed.get("image") or ed.get("sourceImage")
        ev["parent_process"] = ed.get("parentImage")
        ev["command_line"] = ed.get("commandLine")
        ev["hashes"] = parse_hashes(ed.get("hashes"))
        if eid == "3":
            ev["src_ip"] = _ip(ed.get("sourceIp"))
            ev["dst_ip"] = _ip(ed.get("destinationIp"))
            ev["dst_port"] = _int(ed.get("destinationPort"))
        elif eid == "10":
            fields.update(
                source_image=ed.get("sourceImage"),
                target_image=ed.get("targetImage"),
                granted_access=str(ed.get("grantedAccess", "")).lower(),
            )
        elif eid in ("12", "13", "14"):
            fields.update(target_object=ed.get("targetObject"), details=ed.get("details"))
        elif eid == "22":
            fields.update(query_name=ed.get("queryName"))
        elif eid == "11":
            fields.update(target_filename=ed.get("targetFilename"))
        if ed.get("parentCommandLine"):
            fields["parent_command_line"] = ed.get("parentCommandLine")
    elif channel == "powershell":
        ev["process"] = "powershell.exe"
        ev["user"] = normalize_user(_get(alert, "data.win.system.security.userID"))
        fields["script_block"] = ed.get("scriptBlockText")
    else:
        ev["src_ip"] = _ip(ed.get("ipAddress"))
        ev["logon_type"] = str(ed["logonType"]) if ed.get("logonType") is not None else None
        ev["subject_user"] = normalize_user(ed.get("subjectUserName"))
        if eid in ("4624", "4625", "4648", "4720", "4722", "4725", "4726", "4740"):
            ev["user"] = normalize_user(ed.get("targetUserName"))
        if eid in ("4720", "4722", "4725", "4726"):
            fields["target_sid"] = ed.get("targetSid")
        if eid in ("4728", "4732", "4756"):
            ev["user"] = normalize_user(ed.get("memberName")) if ed.get("memberName") not in (None, "-") else None
            fields.update(group_name=ed.get("targetUserName"), group_sid=ed.get("targetSid"), member_sid=ed.get("memberSid"))
        if eid == "4688":
            ev["process"] = ed.get("newProcessName")
            ev["parent_process"] = ed.get("parentProcessName")
            ev["command_line"] = ed.get("commandLine")
            ev["user"] = normalize_user(ed.get("subjectUserName"))
        if eid == "4698":
            fields.update(task_name=ed.get("taskName"))
        if eid == "7045":
            fields.update(service_name=ed.get("serviceName"), image_path=ed.get("imagePath"))
        if ed.get("workstationName"):
            fields["workstation"] = ed.get("workstationName")
    ev["fields"] = {k: v for k, v in fields.items() if v is not None}
    return SecurityEvent(**ev)


def _suricata(alert: dict, base: dict, alert_ts) -> SecurityEvent:
    d = alert.get("data", {}) or {}
    a = d.get("alert", {}) or {}
    ts = parse_ts(d.get("timestamp")) or alert_ts
    return SecurityEvent(
        **dict(
            base,
            timestamp=ts,
            source=LogSource.suricata,
            channel="suricata",
            event_id=str(d.get("event_type") or "alert"),
            src_ip=_ip(d.get("src_ip")),
            dst_ip=_ip(d.get("dest_ip")),
            dst_port=_int(d.get("dest_port")),
            signature=a.get("signature"),
            signature_id=_int(a.get("signature_id")),
            message=str(a.get("signature") or base["message"]),
            fields={k: v for k, v in dict(category=a.get("category"), ids_severity=_int(a.get("severity")),
                                           proto=d.get("proto")).items() if v is not None},
        )
    )


def _fim(alert: dict, base: dict, alert_ts) -> SecurityEvent:
    s = alert["syscheck"]
    fields = {
        "path": s.get("path"),
        "fim_event": s.get("event"),
        "size": s.get("size_after"),
    }
    hashes = {}
    if s.get("sha256_after"):
        hashes["sha256"] = str(s["sha256_after"]).lower()
    return SecurityEvent(
        **dict(
            base,
            timestamp=alert_ts,
            source=LogSource.windows if ":\\" in str(s.get("path", "")) else LogSource.linux,
            channel="fim",
            event_id=f"syscheck_{s.get('event', 'unknown')}",
            hashes=hashes,
            user=normalize_user(s.get("uname_after")),
            fields={k: v for k, v in fields.items() if v is not None},
        )
    )


def _linux_or_generic(alert: dict, base: dict, alert_ts) -> SecurityEvent:
    d = alert.get("data", {}) or {}
    full_log = str(alert.get("full_log", ""))
    program = _get(alert, "predecoder.program_name")
    groups = set((alert.get("rule") or {}).get("groups") or [])
    src_ip = _ip(d.get("srcip"))
    user = normalize_user(d.get("dstuser") or d.get("srcuser"))
    event_id = None
    if program == "sshd" or "sshd" in groups:
        m = _SSHD_FAIL.search(full_log)
        ok = _SSHD_OK.search(full_log)
        if m:
            src_ip = src_ip or _ip(m.group("ip"))
            user = user or m.group("user")
            event_id = "ssh_failed"
        elif ok:
            src_ip = src_ip or _ip(ok.group("ip"))
            user = user or ok.group("user")
            event_id = "ssh_success"
        elif "authentication_failed" in groups:
            event_id = "ssh_failed"
    elif "authentication_failed" in groups:
        event_id = "auth_failed"
    return SecurityEvent(
        **dict(
            base,
            timestamp=alert_ts,
            source=LogSource.linux,
            channel="auth" if event_id else None,
            event_id=event_id,
            src_ip=src_ip,
            user=user,
            message=full_log[:2000] or base["message"],
        )
    )
