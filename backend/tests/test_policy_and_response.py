from datetime import timedelta

import pytest

from conftest import feed
from app.models.schemas import ActionStatus, Entities, Incident, IncidentStatus, Severity
from app.response.catalog import CATALOG
from app.response.policy import ResponsePolicy
from app.response.service import PolicyError


def incident(**kw):
    from conftest import T0

    base = dict(id="inc-1", title="t", severity=Severity.high, created_at=T0, updated_at=T0, first_seen=T0, last_seen=T0,
                host="win-victim01", category="multi_stage",
                entities=Entities(ips=["10.30.0.5", "10.10.0.20"], users=["jdoe", "administrator"], hosts=["win-victim01"]))
    base.update(kw)
    return Incident(**base)


@pytest.mark.parametrize("action,params,fragment", [
    ("block_ip_perimeter", {"ip": "10.10.0.20"}, "protected network"),
    ("block_ip_perimeter", {"ip": "10.20.0.1"}, "protected gateway"),
    ("block_ip_perimeter", {"ip": "8.8.8.8"}, "does not appear"),
    ("block_ip_perimeter", {"ip": "not-an-ip"}, "not a valid IP"),
    ("disable_local_account", {"host": "win-victim01", "user": "administrator"}, "protected"),
    ("disable_local_account", {"host": "win-victim01", "user": "eve"}, "does not appear"),
    ("disable_local_account", {"host": "dc01", "user": "jdoe"}, "does not appear"),
    ("disable_local_account", {"host": "win-victim01", "user": "jdoe; rm -rf /"}, "invalid account"),
])
def test_policy_rejects(action, params, fragment):
    errs = ResponsePolicy().validate(CATALOG[action], params, incident())
    assert any(fragment in e for e in errs), errs


def test_policy_allows_entity_targets():
    assert ResponsePolicy().validate(CATALOG["block_ip_perimeter"], {"ip": "10.30.0.5"}, incident()) == []


def _brute(stack, ev):
    feed(stack, [ev(i, channel="security", event_id="4625", user="jdoe", src_ip="10.30.0.5", logon_type="3") for i in range(6)]
         + [ev(10, channel="security", event_id="4624", user="jdoe", src_ip="10.30.0.5", logon_type="3")])
    acts = {a.action_id: a for a in stack.repo.actions.values()}
    return acts


def test_approval_rules(stack, ev):
    acts = _brute(stack, ev)
    block, disable = acts["block_ip_perimeter"], acts["disable_local_account"]
    with pytest.raises(PolicyError, match="cannot approve"):
        stack.response.approve(block.id, "ana", "analyst", "because")
    with pytest.raises(PolicyError, match="reason"):
        stack.response.approve(block.id, "boss", "approver", "")
    with pytest.raises(PolicyError, match="type the target"):
        stack.response.approve(disable.id, "boss", "approver", "compromised", confirm_target="nope")
    stack.response.approve(disable.id, "boss", "approver", "compromised", confirm_target="JDOE")
    stack.response.reject(block.id, "boss", "approver", "shared NAT address")
    with pytest.raises(PolicyError, match="not proposed"):
        stack.response.approve(block.id, "boss", "approver", "changed my mind")


def test_execute_verify_and_dry_run_label(stack, ev):
    from app.services.worker import drain

    acts = _brute(stack, ev)
    stack.response.approve(acts["block_ip_perimeter"].id, "boss", "approver", "attacker")
    drain(stack.runner, stack.clock)
    a = stack.repo.get_action(acts["block_ip_perimeter"].id)
    assert a.status == ActionStatus.verified and a.adapter == "dry-run" and a.ttl_expires_at is not None
    kinds = [e.kind for e in stack.repo.list_executions(a.id)]
    assert kinds == ["execute", "verify"]
    assert stack.repo.get_incident(a.incident_id).status.value == "investigating"
    events = [x.event for x in stack.repo.list_audit(a.incident_id)]
    assert {"proposed", "approved", "executing", "succeeded", "verified"} <= set(events)


def test_integrity_check_blocks_tampered_params(stack, ev):
    acts = _brute(stack, ev)
    a = acts["block_ip_perimeter"]
    stack.response.approve(a.id, "boss", "approver", "attacker")
    tampered = stack.repo.get_action(a.id)
    tampered.params = {"ip": "10.30.0.99"}
    stack.repo.save_action(tampered)
    out = stack.response.execute(a.id)
    assert out.status == ActionStatus.failed and "integrity" in out.result_summary


def test_kill_switch_defers_execution(stack, ev):
    from app.services.worker import drain

    acts = _brute(stack, ev)
    stack.response.set_paused(True, "boss", "demo")
    stack.response.approve(acts["block_ip_perimeter"].id, "boss", "approver", "attacker")
    drain(stack.runner, stack.clock, until=stack.clock.now() + timedelta(seconds=30))
    assert stack.repo.get_action(acts["block_ip_perimeter"].id).status == ActionStatus.approved
    stack.response.set_paused(False, "boss")
    drain(stack.runner, stack.clock)
    assert stack.repo.get_action(acts["block_ip_perimeter"].id).status == ActionStatus.verified


def test_expiry_and_ttl_rollback(stack, ev):
    from app.services.worker import drain

    acts = _brute(stack, ev)
    stack.response.approve(acts["block_ip_perimeter"].id, "boss", "approver", "attacker")
    drain(stack.runner, stack.clock)
    stack.clock.advance(31 * 60)
    stack.response.housekeeping()
    assert stack.repo.get_action(acts["disable_local_account"].id).status == ActionStatus.expired
    stack.clock.advance(24 * 3600)
    assert stack.response.housekeeping()["expired_blocks"] == 1
    assert stack.repo.get_action(acts["block_ip_perimeter"].id).status == ActionStatus.rolled_back


def test_manual_rollback_requires_approver(stack, ev):
    from app.services.worker import drain

    acts = _brute(stack, ev)
    a = acts["block_ip_perimeter"]
    stack.response.approve(a.id, "boss", "approver", "attacker")
    drain(stack.runner, stack.clock)
    with pytest.raises(PolicyError, match="approver"):
        stack.response.rollback(a.id, "ana", "analyst", "oops")
    assert stack.response.rollback(a.id, "boss", "approver", "false positive").status == ActionStatus.rolled_back


class AsyncAdapter:
    name = "fake-shuffle"

    def execute(self, action, spec, ctx):
        from app.response.adapters.base import AdapterResult

        self.token = ctx.callback_token
        return AdapterResult(True, "sent", pending=True)

    def verify(self, *a):
        return None

    def rollback(self, *a):
        raise AssertionError


def test_callback_token_single_use(ev):
    from conftest import SIGMA_DIR, T0
    from app.core.util import FakeClock
    from app.services.factory import build_stack
    from app.services.repository import MemoryRepository
    from app.services.worker import drain

    adapter = AsyncAdapter()
    st = build_stack(MemoryRepository(), FakeClock(T0), SIGMA_DIR, adapters={"shuffle": adapter})
    events = [ev(i, channel="security", event_id="4625", user="jdoe", src_ip="10.30.0.5", logon_type="3") for i in range(6)]
    events.append(ev(10, channel="security", event_id="4624", user="jdoe", src_ip="10.30.0.5", logon_type="3"))
    for e in events:
        st.clock.set(e.timestamp)
        st.pipeline.ingest(e)
        drain(st.runner, st.clock, until=e.timestamp)
    drain(st.runner, st.clock, until=st.clock.now() + timedelta(seconds=60))
    notify = next(a for a in st.repo.actions.values() if a.action_id == "notify_and_ticket")
    assert notify.status == ActionStatus.executing
    ex = st.repo.list_executions(notify.id)[0]
    with pytest.raises(PolicyError, match="invalid callback token"):
        st.response.callback(ex.id, "wrong", True, "ok", {})
    assert st.response.callback(ex.id, adapter.token, True, "posted", {}).status == ActionStatus.verified
    with pytest.raises(PolicyError, match="already completed"):
        st.response.callback(ex.id, adapter.token, True, "again", {})


def test_missing_callback_times_out(ev):
    from conftest import SIGMA_DIR, T0
    from app.core.util import FakeClock
    from app.services.factory import build_stack
    from app.services.repository import MemoryRepository

    st = build_stack(MemoryRepository(), FakeClock(T0), SIGMA_DIR, adapters={"shuffle": AsyncAdapter()})
    feed(st, [ev(i, channel="security", event_id="4625", user="jdoe", src_ip="10.30.0.5", logon_type="3") for i in range(6)]
         + [ev(10, channel="security", event_id="4624", user="jdoe", src_ip="10.30.0.5", logon_type="3")])
    notify = next(a for a in st.repo.actions.values() if a.action_id == "notify_and_ticket")
    assert notify.status == ActionStatus.failed and "no callback" in notify.result_summary


def test_unknown_after_restart(stack, ev):
    acts = _brute(stack, ev)
    a = stack.repo.get_action(acts["block_ip_perimeter"].id)
    a.status = ActionStatus.executing
    stack.repo.save_action(a)
    assert stack.response.mark_unknown_after_restart() == 1
    assert stack.repo.get_action(a.id).status == ActionStatus.unknown


class FakeFirewall:

    name = "opnsense"

    def __init__(self, rollback_ok=True):
        self.rollback_ok, self.rollbacks = rollback_ok, 0

    def execute(self, action, spec, ctx):
        from app.response.adapters.base import AdapterResult

        return AdapterResult(True, "added")

    def verify(self, action, spec, ctx):
        from app.response.adapters.base import AdapterResult

        return AdapterResult(True, "present in alias")

    def rollback(self, action, spec, ctx):
        from app.response.adapters.base import AdapterResult

        self.rollbacks += 1
        return AdapterResult(self.rollback_ok, "removed" if self.rollback_ok else "firewall unreachable")


def _stack_with(adapter):
    from conftest import SIGMA_DIR, T0
    from app.core.util import FakeClock
    from app.services.factory import build_stack
    from app.services.repository import MemoryRepository

    return build_stack(MemoryRepository(), FakeClock(T0 - timedelta(seconds=1)), SIGMA_DIR, adapters={"opnsense": adapter})


def test_live_verified_action_marks_incident_contained(ev):
    from app.services.worker import drain

    st = _stack_with(FakeFirewall())
    acts = _brute(st, ev)
    st.response.approve(acts["block_ip_perimeter"].id, "boss", "approver", "attacker")
    drain(st.runner, st.clock)
    a = st.repo.get_action(acts["block_ip_perimeter"].id)
    assert a.status == ActionStatus.verified and a.adapter == "opnsense"
    assert st.repo.get_incident(a.incident_id).status.value == "contained"


def test_failed_ttl_rollback_backs_off(ev):
    from app.services.worker import drain

    fw = FakeFirewall(rollback_ok=False)
    st = _stack_with(fw)
    acts = _brute(st, ev)
    st.response.approve(acts["block_ip_perimeter"].id, "boss", "approver", "attacker")
    drain(st.runner, st.clock)
    st.clock.advance(24 * 3600 + 1)
    for _ in range(120):
        st.response.housekeeping()
        st.clock.advance(30)
    assert fw.rollbacks <= 7
    a = st.repo.get_action(acts["block_ip_perimeter"].id)
    assert a.status == ActionStatus.verified
    fw.rollback_ok = True
    st.clock.advance(600)
    st.response.housekeeping()
    assert st.repo.get_action(a.id).status == ActionStatus.rolled_back


@pytest.mark.parametrize("closed", [IncidentStatus.false_positive, IncidentStatus.resolved])
def test_no_approval_on_closed_incident(stack, ev, closed):
    acts = _brute(stack, ev)
    inc = stack.repo.get_incident(acts["disable_local_account"].incident_id)
    inc.status = closed
    stack.repo.save_incident(inc)
    with pytest.raises(PolicyError, match="reopen"):
        stack.response.approve(acts["disable_local_account"].id, "boss", "approver", "compromised", confirm_target="jdoe")


def test_approved_action_not_executed_after_incident_closed(stack, ev):
    acts = _brute(stack, ev)
    a = acts["block_ip_perimeter"]
    stack.response.set_paused(True, "boss", "maintenance")
    stack.response.approve(a.id, "boss", "approver", "attacker")
    inc = stack.repo.get_incident(a.incident_id)
    inc.status = IncidentStatus.false_positive
    stack.repo.save_incident(inc)
    stack.response.set_paused(False, "boss")
    out = stack.response.execute(a.id)
    assert out.status == ActionStatus.failed and "closed" in out.result_summary
