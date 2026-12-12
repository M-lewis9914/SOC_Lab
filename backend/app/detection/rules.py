from __future__ import annotations

import hashlib
from typing import Callable

from app.core.util import basename, is_interesting_user
from app.detection import powershell
from app.detection.state import DetectionSettings, DetectionState
from app.models.schemas import DetectionResult, Entities, SecurityEvent, Severity

Rule = Callable[[SecurityEvent, DetectionState, DetectionSettings], list[DetectionResult]]

ADMINISTRATORS_SID = "S-1-5-32-544"
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "rundll32.exe", "regsvr32.exe"}
SUSPICIOUS_PARENTS = {
    "wsmprovhost.exe": ("T1021.006", "Lateral Movement"),
    "winword.exe": ("T1204.002", "Execution"),
    "excel.exe": ("T1204.002", "Execution"),
    "powerpnt.exe": ("T1204.002", "Execution"),
    "outlook.exe": ("T1566.001", "Initial Access"),
    "wmiprvse.exe": ("T1047", "Execution"),
}


def entities_for(ev: SecurityEvent, *extra_users: str | None) -> Entities:
    users = {u.lower() for u in (ev.user, ev.subject_user, *extra_users) if is_interesting_user(u)}
    ips = {ev.src_ip} if ev.src_ip else set()
    return Entities(ips=sorted(ips), users=sorted(users), hosts=[ev.host.lower()] if ev.host else [])


def make(ev: SecurityEvent, *, rule_id: str, name: str, severity: str | Severity, confidence: float,
         description: str, techniques: list[str], tactics: list[str], dedup: str,
         matched: dict | None = None, continuation: bool = False, host_scoped: bool = False,
         entities: Entities | None = None, tags: list[str] | None = None) -> DetectionResult:
    return DetectionResult(
        rule_id=rule_id, rule_name=name, engine="python", severity=Severity(severity), confidence=confidence,
        description=description, mitre_techniques=techniques, tactics=tactics,
        matched_fields={k: v for k, v in (matched or {}).items() if v is not None},
        evidence_ids=[ev.evidence_id] if ev.evidence_id else [], entities=entities or entities_for(ev),
        timestamp=ev.timestamp, dedup_key=f"{rule_id}|{dedup}", continuation=continuation,
        host_scoped=host_scoped, tags=tags or [],
    )


def _is_failed_logon(ev: SecurityEvent) -> bool:
    if ev.channel == "security" and ev.event_id == "4625":
        return ev.logon_type in (None, "3", "10", "8")
    return ev.channel == "auth" and ev.event_id in ("ssh_failed", "auth_failed")


def _is_success_logon(ev: SecurityEvent) -> bool:
    if ev.channel == "security" and ev.event_id == "4624":
        return ev.logon_type in ("3", "10")
    return ev.channel == "auth" and ev.event_id == "ssh_success"


def auth_brute_force(ev: SecurityEvent, st: DetectionState, s: DetectionSettings) -> list[DetectionResult]:
    if not _is_failed_logon(ev) or not ev.src_ip:
        return []
    key = ev.src_ip
    count = st.failures_by_src.add(key, ev.timestamp)
    out: list[DetectionResult] = []
    if st.brute_cooldown.active(key, ev.timestamp):
        return [make(ev, rule_id="DET-AUTH-001", name="Brute force by source", severity="medium", confidence=0.8,
                     description=f"Additional failed logon from {key}", techniques=["T1110.001"],
                     tactics=["Credential Access"], dedup=f"src:{key}", continuation=True)]
    if count < s.brute_force_threshold:
        return []
    st.brute_cooldown.arm(key, ev.timestamp)
    st.brute_alerted.set(key, ev.timestamp, ev.evidence_id, count=count)
    out.append(make(
        ev, rule_id="DET-AUTH-001", name="Brute force by source", severity="medium", confidence=0.85,
        description=f"{count} failed logons from {key} within {s.brute_force_window_s // 60} min "
                    f"(target host {ev.host}).",
        techniques=["T1110", "T1110.001"], tactics=["Credential Access"], dedup=f"src:{key}",
        matched={"failed_count": count, "window_s": s.brute_force_window_s, "src_ip": key, "last_user": ev.user,
                 "channel": ev.channel},
    ))
    scan = st.scans.recent(key, ev.timestamp, s.scan_then_auth_s)
    if scan:
        out.append(make(
            ev, rule_id="DET-NET-002", name="Scan followed by authentication attack", severity="high",
            confidence=0.85, description=f"{key} scanned the network, then started guessing passwords.",
            techniques=["T1046", "T1110"], tactics=["Discovery", "Credential Access"], dedup=f"src:{key}",
            matched={"scan_evidence": scan.evidence_id, "seconds_after_scan": int((ev.timestamp - scan.ts).total_seconds())},
        ))
    return out


def auth_password_spray(ev: SecurityEvent, st: DetectionState, s: DetectionSettings) -> list[DetectionResult]:
    if not _is_failed_logon(ev) or not ev.src_ip or not ev.user:
        return []
    key = ev.src_ip
    distinct = st.spray_users.add(key, ev.timestamp, ev.user.lower())
    if st.spray_cooldown.active(key, ev.timestamp):
        return []
    if distinct < s.spray_distinct_users:
        return []
    st.spray_cooldown.arm(key, ev.timestamp)
    return [make(ev, rule_id="DET-AUTH-002", name="Password spray", severity="high", confidence=0.85,
                 description=f"{key} failed logons against {distinct} distinct accounts within "
                             f"{s.spray_window_s // 60} min.",
                 techniques=["T1110.003"], tactics=["Credential Access"], dedup=f"src:{key}",
                 matched={"distinct_users": distinct, "src_ip": key})]


def auth_success_after_brute(ev: SecurityEvent, st: DetectionState, s: DetectionSettings) -> list[DetectionResult]:
    if not _is_success_logon(ev) or not ev.src_ip:
        return []
    m = st.brute_alerted.recent(ev.src_ip, ev.timestamp, s.success_after_brute_s)
    if not m:
        return []
    dedup = f"src:{ev.src_ip}|user:{(ev.user or '').lower()}"
    if "DET-AUTH-003|" + dedup in st.fired_once:
        return []
    st.fired_once.add("DET-AUTH-003|" + dedup)
    return [make(ev, rule_id="DET-AUTH-003", name="Successful logon after brute force", severity="critical",
                 confidence=0.92,
                 description=f"{ev.user} logged on to {ev.host} from {ev.src_ip} "
                             f"{int((ev.timestamp - m.ts).total_seconds())} s after a brute-force alert.",
                 techniques=["T1110", "T1078"], tactics=["Credential Access", "Initial Access"], dedup=dedup,
                 matched={"user": ev.user, "logon_type": ev.logon_type, "brute_force_evidence": m.evidence_id,
                          "failed_count": m.data.get("count")})]


def exec_powershell(ev: SecurityEvent, st: DetectionState, s: DetectionSettings) -> list[DetectionResult]:
    proc = basename(ev.process)
    text = ev.command_line or ev.fields.get("script_block") or ""
    if proc not in ("powershell.exe", "pwsh.exe", "powershell_ise.exe") and "powershell" not in text.lower()[:200]:
        return []
    f = powershell.analyze(text)
    sev = powershell.severity_for(f.score)
    if f.score < s.powershell_min_score or not sev:
        return []
    tactics = ["Execution"] + (["Defense Evasion"] if "encoded" in f.families else []) + \
              (["Persistence"] if "account_manipulation" in f.families else [])
    return [make(
        ev, rule_id="DET-EXEC-001", name="Suspicious PowerShell", severity=sev,
        confidence=min(0.97, 0.5 + f.score / 200),
        description=f"PowerShell matched {len(f.families)} indicator families "
                    f"({', '.join(f.families)}); score {f.score}/100."
                    + (" Encoded payload was decoded and rescanned." if f.decoded else ""),
        techniques=f.techniques, tactics=tactics,
        dedup=f"host:{ev.host.lower()}|cmd:{hashlib.sha256(text.encode()).hexdigest()[:12]}",
        matched={"score": f.score, "families": f.families, "decoded_command": f.decoded,
                 "command_line": text[:2000], "parent": ev.parent_process, "user": ev.user},
        host_scoped=True,
    )]


def exec_unusual_parent(ev: SecurityEvent, st: DetectionState, s: DetectionSettings) -> list[DetectionResult]:
    if not ((ev.channel == "sysmon" and ev.event_id == "1") or (ev.channel == "security" and ev.event_id == "4688")):
        return []
    parent, child = basename(ev.parent_process), basename(ev.process)
    if parent not in SUSPICIOUS_PARENTS or child not in SCRIPT_HOSTS:
        return []
    technique, tactic = SUSPICIOUS_PARENTS[parent]
    return [make(ev, rule_id="DET-EXEC-002", name="Shell spawned by unusual parent", severity="high",
                 confidence=0.8, description=f"{child} started by {parent} on {ev.host} as {ev.user}.",
                 techniques=[technique, "T1059"], tactics=[tactic, "Execution"],
                 dedup=f"host:{ev.host.lower()}|{parent}>{child}",
                 matched={"parent": ev.parent_process, "image": ev.process, "command_line": (ev.command_line or "")[:500],
                          "user": ev.user}, host_scoped=True)]


def pers_new_local_admin(ev: SecurityEvent, st: DetectionState, s: DetectionSettings) -> list[DetectionResult]:
    if ev.channel != "security":
        return []
    if ev.event_id == "4720" and ev.fields.get("target_sid"):
        st.created_accounts.set(str(ev.fields["target_sid"]).upper(), ev.timestamp, ev.evidence_id,
                                name=ev.user, creator=ev.subject_user)
        return []
    if ev.event_id != "4732":
        return []
    group_sid = str(ev.fields.get("group_sid", "")).upper()
    group_name = str(ev.fields.get("group_name", "")).lower()
    if group_sid != ADMINISTRATORS_SID and group_name not in ("administrators", "administratoren", "administrateurs"):
        return []
    member_sid = str(ev.fields.get("member_sid", "")).upper()
    created = st.created_accounts.recent(member_sid, ev.timestamp, s.new_admin_window_s)
    if not created:
        return []
    new_user = created.data.get("name") or ev.user
    ents = entities_for(ev, new_user, created.data.get("creator"))
    det = make(ev, rule_id="DET-PERS-001", name="New account added to local Administrators", severity="critical",
               confidence=0.93,
               description=f"Account '{new_user}' was created by {created.data.get('creator')} and added to "
                           f"Administrators {int((ev.timestamp - created.ts).total_seconds())} s later on {ev.host}.",
               techniques=["T1136.001", "T1098"], tactics=["Persistence", "Privilege Escalation"],
               dedup=f"host:{ev.host.lower()}|sid:{member_sid}",
               matched={"new_user": new_user, "member_sid": member_sid, "created_by": created.data.get("creator"),
                        "creation_evidence": created.evidence_id},
               entities=ents)
    if created.evidence_id:
        det.evidence_ids.insert(0, created.evidence_id)
    return [det]


SURICATA_MAP = {
    9000001: ("DET-NET-001", "Port scan", "low", ["T1046"], ["Discovery"]),
    9000002: ("DET-NET-003", "SSH brute force (network)", "medium", ["T1110.001"], ["Credential Access"]),
    9000003: ("DET-NET-004", "Burst of connections to Windows admin services", "medium", ["T1110"], ["Credential Access"]),
}


def net_suricata(ev: SecurityEvent, st: DetectionState, s: DetectionSettings) -> list[DetectionResult]:
    if ev.channel != "suricata" or ev.event_id != "alert" or not ev.src_ip:
        return []
    sid = ev.signature_id or 0
    if sid in SURICATA_MAP:
        rule_id, name, sev, tech, tactics = SURICATA_MAP[sid]
    elif (ev.signature or "").upper().startswith("ET SCAN"):
        rule_id, name, sev, tech, tactics = "DET-NET-001", "Port scan", "low", ["T1046"], ["Discovery"]
    else:
        ids_sev = ev.fields.get("ids_severity") or 3
        sev = {1: "high", 2: "medium"}.get(int(ids_sev), "low")
        rule_id, name, tech, tactics = "DET-NET-900", "IDS alert", [], ["Unknown"]
    key = ev.src_ip
    if rule_id == "DET-NET-001":
        st.scans.set(key, ev.timestamp, ev.evidence_id)
    cooldown_key = f"{rule_id}|{key}"
    cont = st.scan_cooldown.active(cooldown_key, ev.timestamp)
    if not cont:
        st.scan_cooldown.arm(cooldown_key, ev.timestamp)
    return [make(ev, rule_id=rule_id, name=name, severity=sev, confidence=0.75,
                 description=f"Suricata: {ev.signature} ({key} -> {ev.dst_ip}:{ev.dst_port}).",
                 techniques=tech, tactics=tactics, dedup=f"src:{key}", continuation=cont,
                 matched={"signature": ev.signature, "signature_id": sid, "dst_ip": ev.dst_ip, "dst_port": ev.dst_port})]


def file_dropped(ev: SecurityEvent, st: DetectionState, s: DetectionSettings) -> list[DetectionResult]:
    if ev.channel != "fim" or ev.event_id != "syscheck_added":
        return []
    path = str(ev.fields.get("path", ""))
    return [make(ev, rule_id="DET-FILE-001", name="New file in monitored folder", severity="low", confidence=0.5,
                 description=f"New file {path} on {ev.host}.", techniques=["T1105"],
                 tactics=["Command and Control"], dedup=f"host:{ev.host.lower()}|path:{path.lower()}",
                 matched={"path": path, "sha256": ev.hashes.get("sha256")}, host_scoped=True)]


ALL_RULES: list[Rule] = [
    auth_brute_force,
    auth_password_spray,
    auth_success_after_brute,
    exec_powershell,
    exec_unusual_parent,
    pers_new_local_admin,
    net_suricata,
    file_dropped,
]


def authorized_change(ev: SecurityEvent, s: DetectionSettings) -> str | None:
    if ev.subject_user and ev.subject_user.lower() in {a.lower() for a in s.authorized_change_accounts}:
        return f"change made by authorized account {ev.subject_user}"
    if ev.src_ip and ev.src_ip in s.authorized_scanner_ips:
        return f"authorized scanner {ev.src_ip}"
    return None

