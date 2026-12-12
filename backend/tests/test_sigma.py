import pytest
import yaml

from conftest import SIGMA_DIR
from app.detection.sigma import SigmaError, load_rules, parse_rule


def test_all_repo_rules_load():
    rules, report = load_rules(SIGMA_DIR)
    assert report.rejected == []
    assert len(rules) >= 10
    assert all(r.rule_id.startswith("DET-") for r in rules)


def _rule(det, logsource=None):
    return parse_rule({"title": "t", "name": "DET-TEST", "level": "high",
                       "logsource": logsource or {"product": "windows", "category": "process_creation"},
                       "detection": det}, "t.yml")


def test_modifiers_and_conditions(ev):
    r = _rule({"sel_img": {"Image|endswith": ["\\cmd.exe", "\\powershell.exe"]},
               "sel_cmd": {"CommandLine|windash|contains": "-create"},
               "filter": {"User": "it_admin"},
               "condition": "1 of sel_* and not filter"})
    hit = ev(channel="sysmon", event_id="1", process="C:\\x\\cmd.exe", command_line="schtasks /create", user="jdoe")
    assert r.matches(hit)
    assert not r.matches(hit.model_copy(update={"user": "IT_ADMIN"}))
    assert not r.matches(hit.model_copy(update={"channel": "security"}))


def test_all_modifier_and_re(ev):
    r = _rule({"sel": {"CommandLine|contains|all": ["urlcache", "http"], "Image|re": r"(?i)certutil\.exe$"},
               "condition": "sel"})
    assert r.matches(ev(channel="sysmon", event_id="1", process="C:\\certutil.exe", command_line="certutil -urlcache http://x"))
    assert not r.matches(ev(channel="sysmon", event_id="1", process="C:\\certutil.exe", command_line="certutil -urlcache"))


def test_brackets_are_literal(ev):
    r = _rule({"sel": {"CommandLine|contains": "[System.Reflection"}, "condition": "sel"})
    assert r.matches(ev(channel="sysmon", event_id="1", command_line="x [System.Reflection.Assembly]::Load"))


@pytest.mark.parametrize("det,msg", [
    ({"sel": {"EventID": 1}, "condition": "sel | count() > 5"}, "aggregation"),
    ({"sel": {"CommandLine|base64offset|contains": "x"}, "condition": "sel"}, "unsupported modifier"),
    ({"sel": {"EventID": 1}, "condition": "sel", "timeframe": "5m"}, "timeframe"),
    ({"sel": {"EventID": 1}, "condition": "other"}, "unknown selection"),
])
def test_unsupported_features_rejected(det, msg):
    with pytest.raises(SigmaError, match=msg):
        _rule(det)


def test_unsupported_logsource_rejected():
    with pytest.raises(SigmaError):
        _rule({"sel": {"EventID": 1}, "condition": "sel"}, {"product": "linux", "service": "auth"})


def test_rejected_file_reported(tmp_path):
    (tmp_path / "bad.yml").write_text(yaml.safe_dump({"title": "x", "logsource": {"product": "windows", "service": "security"},
                                                      "detection": {"s": {"EventID": 1}, "condition": "s | count() > 1"}}))
    rules, report = load_rules(tmp_path)
    assert rules == [] and report.rejected and "aggregation" in report.rejected[0][1]


@pytest.mark.parametrize("source,alerts", [
    (r"C:\Users\Public\procdump64.exe", True),
    (r"C:\Users\Public\svchost.exe", True),
    (r"C:\Temp\MsMpEng.exe", True),
    (r"C:\Windows\System32\svchost.exe", False),
    (r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2405.5-0\MsMpEng.exe", False),
])
def test_lsass_filter_uses_full_path(ev, source, alerts):
    from app.detection.engine import DetectionEngine

    hit = ev(channel="sysmon", event_id="10", process=source,
             fields={"source_image": source, "target_image": r"C:\Windows\System32\lsass.exe", "granted_access": "0x1010"})
    fired = [d.rule_id for d in DetectionEngine(sigma_dir=SIGMA_DIR).evaluate(hit)]
    assert ("DET-CRED-001" in fired) is alerts
