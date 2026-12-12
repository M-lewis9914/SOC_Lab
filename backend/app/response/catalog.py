from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ActionSpec:
    action_id: str
    title: str
    description: str
    executor: str
    params: tuple[str, ...]
    risk_tier: str
    approval: str
    reversible: bool
    state_changing: bool
    target_param: str | None = None
    default_ttl_hours: int | None = None
    playbook: str | None = None
    verify_playbook: str | None = None
    rollback_playbook: str | None = None
    categories: tuple[str, ...] = ("*",)
    notes: tuple[str, ...] = field(default_factory=tuple)

    def prompt_view(self) -> dict:
        return {
            "action_id": self.action_id,
            "description": self.description,
            "params": list(self.params),
            "risk_tier": self.risk_tier,
            "reversible": self.reversible,
            "changes_systems": self.state_changing,
        }


CATALOG: dict[str, ActionSpec] = {s.action_id: s for s in [
    ActionSpec(
        action_id="block_ip_perimeter", title="Block IP at the perimeter (OPNsense)",
        description="Add the IP to OPNsense alias soc_blocklist; every connection from it is dropped at the lab "
                    "firewall. Expires automatically after the TTL.",
        executor="opnsense", params=("ip",), risk_tier="medium", approval="approver", reversible=True,
        state_changing=True, target_param="ip", default_ttl_hours=24,
        notes=("Existing pf states survive; new connections are blocked.",),
    ),
    ActionSpec(
        action_id="disable_local_account", title="Disable local account (Ansible)",
        description="Disable a local Windows account on one host via Ansible (win_user account_disabled).",
        executor="responder", params=("host", "user"), risk_tier="high", approval="approver", reversible=True,
        state_changing=True, target_param="user", playbook="ir_disable_account.yml",
        verify_playbook="ir_verify_account_disabled.yml", rollback_playbook="ir_enable_account.yml",
        categories=("auth", "persistence", "execution", "multi_stage"),
    ),
    ActionSpec(
        action_id="remove_from_local_admins", title="Remove account from local Administrators (Ansible)",
        description="Remove an account from the local Administrators group on one host via Ansible.",
        executor="responder", params=("host", "user"), risk_tier="high", approval="approver", reversible=False,
        state_changing=True, target_param="user", playbook="ir_remove_local_admin.yml",
        verify_playbook="ir_verify_not_admin.yml",
        categories=("persistence", "multi_stage"),
        notes=("Rollback is manual: re-add the account if this was a mistake.",),
    ),
    ActionSpec(
        action_id="collect_triage", title="Collect triage package (Ansible)",
        description="Read-only: collect process list, network connections and recent Sysmon events from the host.",
        executor="responder", params=("host",), risk_tier="low", approval="analyst", reversible=True,
        state_changing=False, playbook="ir_collect_triage.yml",
    ),
    ActionSpec(
        action_id="notify_and_ticket", title="Notify SOC + evidence pack (Shuffle)",
        description="Run the Shuffle workflow that notifies the SOC channel, looks up file hashes and attaches the "
                    "incident report. Changes no systems.",
        executor="shuffle", params=(), risk_tier="low", approval="auto", reversible=True, state_changing=False,
    ),
    ActionSpec(
        action_id="host_block_ip", title="Block IP on the host (Wazuh active response)",
        description="Block the IP in the host firewall of one Wazuh agent (netsh / firewall-drop) through the "
                    "Wazuh API. Use when the perimeter block is not possible.",
        executor="wazuh_ar", params=("host", "ip"), risk_tier="medium", approval="approver", reversible=False,
        state_changing=True, target_param="ip",
        notes=("Wazuh AR removes the block after its own timeout; there is no API rollback.",),
    ),
    ActionSpec(
        action_id="monitor_only", title="Monitor only (no containment)",
        description="Take no containment action; keep the incident open and watch for further activity.",
        executor="none", params=(), risk_tier="low", approval="analyst", reversible=True, state_changing=False,
    ),
]}


def get_spec(action_id: str) -> ActionSpec | None:
    return CATALOG.get(action_id)


def allowed_for(category: str) -> list[ActionSpec]:
    return [s for s in CATALOG.values() if "*" in s.categories or category in s.categories]
