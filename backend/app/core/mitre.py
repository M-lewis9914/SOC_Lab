from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

TECHNIQUE_MAP: dict[str, dict[str, str]] = {
    "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access"},
    "T1003.001": {"name": "LSASS Memory", "tactic": "Credential Access"},
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement"},
    "T1021.001": {"name": "Remote Desktop Protocol", "tactic": "Lateral Movement"},
    "T1021.002": {"name": "SMB/Windows Admin Shares", "tactic": "Lateral Movement"},
    "T1021.006": {"name": "Windows Remote Management", "tactic": "Lateral Movement"},
    "T1027": {"name": "Obfuscated Files or Information", "tactic": "Defense Evasion"},
    "T1036": {"name": "Masquerading", "tactic": "Defense Evasion"},
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery"},
    "T1047": {"name": "Windows Management Instrumentation", "tactic": "Execution"},
    "T1053": {"name": "Scheduled Task/Job", "tactic": "Execution, Persistence, Privilege Escalation"},
    "T1053.005": {"name": "Scheduled Task", "tactic": "Execution, Persistence, Privilege Escalation"},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "T1059.001": {"name": "PowerShell", "tactic": "Execution"},
    "T1059.003": {"name": "Windows Command Shell", "tactic": "Execution"},
    "T1069": {"name": "Permission Groups Discovery", "tactic": "Discovery"},
    "T1070": {"name": "Indicator Removal", "tactic": "Defense Evasion"},
    "T1070.001": {"name": "Clear Windows Event Logs", "tactic": "Defense Evasion"},
    "T1078": {"name": "Valid Accounts", "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access"},
    "T1078.003": {"name": "Local Accounts", "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access"},
    "T1082": {"name": "System Information Discovery", "tactic": "Discovery"},
    "T1087": {"name": "Account Discovery", "tactic": "Discovery"},
    "T1098": {"name": "Account Manipulation", "tactic": "Persistence, Privilege Escalation"},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1110.001": {"name": "Password Guessing", "tactic": "Credential Access"},
    "T1110.003": {"name": "Password Spraying", "tactic": "Credential Access"},
    "T1112": {"name": "Modify Registry", "tactic": "Defense Evasion"},
    "T1133": {"name": "External Remote Services", "tactic": "Persistence, Initial Access"},
    "T1136": {"name": "Create Account", "tactic": "Persistence"},
    "T1136.001": {"name": "Local Account", "tactic": "Persistence"},
    "T1140": {"name": "Deobfuscate/Decode Files or Information", "tactic": "Defense Evasion"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "T1204": {"name": "User Execution", "tactic": "Execution"},
    "T1204.002": {"name": "Malicious File", "tactic": "Execution"},
    "T1218": {"name": "System Binary Proxy Execution", "tactic": "Defense Evasion"},
    "T1543": {"name": "Create or Modify System Process", "tactic": "Persistence, Privilege Escalation"},
    "T1543.003": {"name": "Windows Service", "tactic": "Persistence, Privilege Escalation"},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "Persistence, Privilege Escalation"},
    "T1547.001": {"name": "Registry Run Keys / Startup Folder", "tactic": "Persistence, Privilege Escalation"},
    "T1562": {"name": "Impair Defenses", "tactic": "Defense Evasion"},
    "T1562.001": {"name": "Disable or Modify Tools", "tactic": "Defense Evasion"},
    "T1566": {"name": "Phishing", "tactic": "Initial Access"},
    "T1566.001": {"name": "Spearphishing Attachment", "tactic": "Initial Access"},
    "T1569": {"name": "System Services", "tactic": "Execution"},
    "T1569.002": {"name": "Service Execution", "tactic": "Execution"},
    "T1570": {"name": "Lateral Tool Transfer", "tactic": "Lateral Movement"},
    "T1595": {"name": "Active Scanning", "tactic": "Reconnaissance"},
}

_ATTACK_IDS_FILE = Path(__file__).with_name("attack_ids.json")


@lru_cache
def _extra_ids() -> dict[str, str]:
    if _ATTACK_IDS_FILE.exists():
        try:
            return json.loads(_ATTACK_IDS_FILE.read_text())
        except (OSError, ValueError):
            return {}
    return {}


def is_known(tech_id: str) -> bool:
    return tech_id in TECHNIQUE_MAP or tech_id in _extra_ids()


def get_technique(tech_id: str) -> dict:
    if tech_id in TECHNIQUE_MAP:
        return TECHNIQUE_MAP[tech_id]
    if tech_id in _extra_ids():
        return {"name": _extra_ids()[tech_id], "tactic": "see ATT&CK"}
    return {"name": "Unknown", "tactic": "Unknown"}


def format_techniques(tech_ids: list[str]) -> list[dict]:
    return [{"id": t, **get_technique(t)} for t in tech_ids]
