import pytest

pytest.importorskip("sqlalchemy")

from conftest import SIGMA_DIR, T0, feed
from app.core.util import FakeClock
from app.services.factory import build_stack


def test_pipeline_on_sql_repository(tmp_path, ev):
    from app.db.sql_repository import SqlRepository

    repo = SqlRepository(f"sqlite:///{tmp_path / 'soc.db'}")
    repo.init_schema()
    st = build_stack(repo, FakeClock(T0), SIGMA_DIR)
    feed(st, [ev(i, channel="security", event_id="4625", user="jdoe", src_ip="10.30.0.5", logon_type="3") for i in range(7)]
         + [ev(10, channel="security", event_id="4624", user="jdoe", src_ip="10.30.0.5", logon_type="3")])
    incs = repo.list_incidents()
    assert len(incs) == 1 and incs[0].severity.value == "critical"
    block = next(a for a in repo.list_actions(incident_id=incs[0].id) if a.action_id == "block_ip_perimeter")
    st.response.approve(block.id, "boss", "approver", "attacker")
    feed(st, [])
    assert repo.get_action(block.id).status.value == "verified"
    assert repo.find_action_by_hash(block.params_hash).id == block.id
    assert len(repo.list_audit(incident_id=incs[0].id)) >= 5
    repo.reset_demo()
    assert repo.list_incidents() == [] and repo.list_audit()


def test_long_values_fit_their_columns_and_stay_findable(tmp_path):
    from app.db.sql_repository import SqlRepository, _clip, _key

    assert _clip("a" * 300, 64) == "a" * 63 + "\u2026" and len(_clip("a" * 300, 64)) == 64
    long_a, long_b = "K|" + "a" * 400, "K|" + "a" * 399 + "b"
    assert len(_key(long_a)) == 256 and _key(long_a) != _key(long_b)

    repo = SqlRepository(f"sqlite:///{tmp_path / 'soc.db'}")
    repo.init_schema()
    from app.models.schemas import DetectionRecord, Severity

    rec = DetectionRecord(id="det-1", incident_id="inc-1", rule_id="DET-X", rule_name="x", severity=Severity.low,
                          confidence=0.5, description="d", timestamp=T0, first_ts=T0, last_ts=T0, dedup_key=long_a)
    repo.save_detection(rec)
    assert repo.find_detection("inc-1", long_a).id == "det-1"
    assert repo.find_detection("inc-1", long_b) is None
