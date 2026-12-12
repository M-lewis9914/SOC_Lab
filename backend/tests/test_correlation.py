import base64

from conftest import feed


def chain(ev, src="10.30.0.5", host="WIN-VICTIM01", user="jdoe", start=0):
    b64 = base64.b64encode(b"n\x00e\x00t\x00 \x00u\x00s\x00e\x00r\x00 \x00x\x00 \x00y\x00 \x00/\x00a\x00d\x00d\x00").decode()
    evs = [ev(start + i, host=host, channel="security", event_id="4625", user=user, src_ip=src, logon_type="3") for i in range(6)]
    evs.append(ev(start + 10, host=host, channel="security", event_id="4624", user=user, src_ip=src, logon_type="3"))
    evs.append(ev(start + 20, host=host, channel="sysmon", event_id="1", user=user, process="C:\\powershell.exe",
                  parent_process="C:\\Windows\\System32\\wsmprovhost.exe", command_line=f"powershell -enc {b64}"))
    return evs


def test_chain_becomes_one_critical_incident(stack, ev):
    feed(stack, chain(ev))
    incs = stack.repo.list_incidents()
    assert len(incs) == 1
    inc = incs[0]
    assert inc.severity.value == "critical" and inc.category == "multi_stage"
    assert {s.rule_id for s in inc.stages} >= {"DET-AUTH-001", "DET-AUTH-003", "DET-EXEC-001", "DET-EXEC-002"}
    assert "Multi-stage attack from 10.30.0.5" in inc.title


def test_two_attackers_two_incidents(stack, ev):
    feed(stack, chain(ev, src="10.30.0.5", user="jdoe") + chain(ev, src="10.30.0.6", user="asmith", host="WIN-VICTIM02", start=5))
    assert len(stack.repo.list_incidents()) == 2


def test_host_only_join_is_time_limited(stack, ev):
    a = ev(0, channel="sysmon", event_id="1", user="u1", process="C:\\powershell.exe",
           parent_process="C:\\Windows\\System32\\wsmprovhost.exe", command_line="powershell whoami")
    b = ev(3600 * 0.5, channel="sysmon", event_id="1", user="u2", process="C:\\cmd.exe",
           parent_process="C:\\Program Files\\Microsoft Office\\winword.exe", command_line="cmd /c calc")
    feed(stack, [a, b])
    assert len(stack.repo.list_incidents()) == 2


def test_continuation_without_incident_is_dropped(stack, ev):
    from app.detection.correlate import Correlator
    from app.models.schemas import DetectionResult, Entities

    det = DetectionResult(rule_id="DET-AUTH-001", rule_name="x", severity="medium", confidence=0.5, description="x",
                          timestamp=ev().timestamp, dedup_key="DET-AUTH-001|src:1.2.3.4", continuation=True,
                          entities=Entities(ips=["1.2.3.4"]))
    assert Correlator(stack.repo, stack.clock).apply(det) is None
