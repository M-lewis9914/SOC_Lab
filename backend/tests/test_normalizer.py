import json

from conftest import ROOT
from app.ingest.wazuh import normalize_wazuh_alert, parse_hashes
from app.core.util import parse_ts


def fixture(sid):
    return json.loads((ROOT / "scenarios" / sid / "fixtures" / "synthetic.json").read_text())


def test_windows_failed_logon():
    ev = normalize_wazuh_alert(fixture("S2")[0])
    assert (ev.channel, ev.event_id, ev.src_ip, ev.logon_type, ev.host) == ("security", "4625", "10.30.0.5", "3", "WIN-VICTIM01")
    assert ev.user in ("jdoe", "administrator") and ev.evidence_id.startswith("ev-") and ev.synthetic


def test_sysmon_process_create():
    alerts = [a for a in fixture("S4") if a.get("data", {}).get("win", {}).get("system", {}).get("eventID") == "1"]
    ev = normalize_wazuh_alert(alerts[0])
    assert ev.channel == "sysmon" and ev.user == "jdoe"
    assert ev.parent_process.endswith("wsmprovhost.exe") and "-enc" in ev.command_line
    assert len(ev.hashes["sha256"]) == 64


def test_group_membership_fields():
    ev = normalize_wazuh_alert(fixture("S4")[-1])
    assert ev.event_id == "4732" and ev.fields["group_sid"] == "S-1-5-32-544" and ev.user is None
    assert ev.subject_user == "jdoe" and ev.fields["member_sid"].endswith("-1009")


def test_suricata_and_fim():
    s = normalize_wazuh_alert(fixture("S1")[0])
    assert (s.channel, s.signature_id, s.src_ip, s.dst_port) == ("suricata", 9000001, "10.30.0.5", 22)
    f = normalize_wazuh_alert(fixture("S5")[1])
    assert f.channel == "fim" and f.event_id == "syscheck_added" and len(f.hashes["sha256"]) == 64


def test_sshd_failed_password():
    alert = {"timestamp": "2026-11-29T16:00:00.000+0000", "agent": {"id": "003", "name": "lnx-web01"},
             "rule": {"id": "5760", "level": 5, "groups": ["syslog", "sshd", "authentication_failed"]},
             "predecoder": {"program_name": "sshd"},
             "full_log": "Nov 29 16:00:00 lnx-web01 sshd[99]: Failed password for invalid user oracle from 10.30.0.5 port 4122 ssh2",
             "data": {}}
    ev = normalize_wazuh_alert(alert)
    assert (ev.channel, ev.event_id, ev.src_ip, ev.user) == ("auth", "ssh_failed", "10.30.0.5", "oracle")


def test_timestamps_and_hashes():
    assert parse_ts("2026-11-29T16:00:00.9876543Z").microsecond == 987654
    assert parse_ts("2026-11-29T16:00:00.123+0000").tzinfo is not None
    assert parse_hashes("SHA1=AA,SHA256=BB")["sha256"] == "bb"


def test_evidence_id_idempotent():
    a = fixture("S2")[0]
    assert normalize_wazuh_alert(a).evidence_id == normalize_wazuh_alert(json.loads(json.dumps(a))).evidence_id
