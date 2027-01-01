from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter.models import (
    ConditionalRule,
    ConditionalRuleCreate,
    ConditionalRuleUpdate,
)
from api.updates.models import PolicyCatalog


class _Store:

    def __init__(self):
        self.data: dict = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None):
        self.data[key] = value
        return True

    async def delete(self, key):
        self.data.pop(key, None)
        return True


RULE = {
    "id": "fraud-banking-pl",
    "name": "Fraud protection: Polish banks",
    "description": "Messengers and remote desktops blocked during a bank login.",
    "trigger_domains": ["ipko.pl", "mbank.pl"],
    "blocked_domains": ["anydesk.com", "whatsapp.com"],
    "timeout_minutes": 30,
    "block_remote_desktop_ports": True,
}


def _catalog(sequence: int, rules: list[dict]) -> PolicyCatalog:
    return PolicyCatalog.model_validate(
        {
            "schema": 2,
            "generated": "2026-09-25T10:00:00Z",
            "sequence": sequence,
            "conditional_rules": rules,
        }
    )


class _FakeRules:

    def __init__(self):
        self.rules: dict[str, ConditionalRule] = {}

    async def create_rule(self, data: ConditionalRuleCreate) -> ConditionalRule:
        rule = ConditionalRule(**data.model_dump())
        self.rules[rule.rule_id] = rule
        return rule

    async def get_rule(self, rule_id: str):
        return self.rules.get(rule_id)

    async def update_rule(self, rule_id: str, data: ConditionalRuleUpdate):
        rule = self.rules[rule_id]
        for field, value in data.model_dump(exclude_unset=True).items():
            setattr(rule, field, value)
        return rule

    async def delete_rule(self, rule_id: str) -> bool:
        return self.rules.pop(rule_id, None) is not None


@pytest.fixture
def env(monkeypatch):
    from api.core.config import get_config
    from api.updates import policy_catalog as pc

    store = _Store()
    rules = _FakeRules()
    monkeypatch.setattr(pc, "db", store)
    monkeypatch.setattr(pc, "schedule_lbu_commit_debounced", lambda reason: None)
    dns = get_config().dns
    monkeypatch.setattr(dns, "FRAUD_REMOTE_DESKTOP_TCP_PORTS", "3389,5938")
    monkeypatch.setattr(dns, "FRAUD_REMOTE_DESKTOP_UDP_PORTS", "3389")
    with patch(
        "api.network.dns_filter.conditional_manager.conditional_block_manager", rules
    ):
        yield pc, store, rules


def test_catalogue_without_conditional_rules_still_parses():
    catalog = PolicyCatalog.model_validate(
        {"schema": 2, "generated": "2026-09-15T10:00:00Z", "sources": []}
    )
    assert catalog.conditional_rules == []


def test_unknown_fields_on_a_rule_do_not_reject_the_catalogue():
    catalog = _catalog(1, [{**RULE, "future_field": 1}])
    assert catalog.conditional_rules[0].id == "fraud-banking-pl"


@pytest.mark.asyncio
async def test_install_creates_a_rule_with_this_routers_ports(env):
    pc, store, rules = env
    (entry,) = _catalog(1, [RULE]).conditional_rules

    rule_id = await pc.install_conditional(entry, installed_by="admin")

    rule = rules.rules[rule_id]
    assert rule.trigger_domains == ["ipko.pl", "mbank.pl"]
    assert rule.blocked_domains == ["anydesk.com", "whatsapp.com"]
    assert rule.blocked_ports_tcp == ["3389", "5938"]
    assert rule.blocked_ports_udp == ["3389"]
    assert rule.timeout_minutes == 30 and rule.enabled
    assert store.data[pc.INSTALLED_KEY]["fraud-banking-pl"] == {
        "kind": "conditional",
        "local_id": rule_id,
    }
    assert await pc.install_conditional(entry, installed_by="admin") == rule_id
    assert len(rules.rules) == 1


@pytest.mark.asyncio
async def test_rule_without_port_opt_in_gets_no_ports(env):
    pc, _store, rules = env
    (entry,) = _catalog(
        1, [{**RULE, "block_remote_desktop_ports": False}]
    ).conditional_rules
    rule_id = await pc.install_conditional(entry, installed_by="admin")
    assert rules.rules[rule_id].blocked_ports_tcp == []


@pytest.mark.asyncio
async def test_newer_catalogue_moves_domains_but_keeps_admin_settings(env):
    pc, _store, rules = env
    (entry,) = _catalog(1, [RULE]).conditional_rules
    rule_id = await pc.install_conditional(entry, installed_by="admin")
    rule = rules.rules[rule_id]
    rule.enabled = False
    rule.zone_ids = ["kids"]
    rule.timeout_minutes = 10

    newer = _catalog(
        2, [{**RULE, "trigger_domains": ["ipko.pl", "mbank.pl", "erste.pl"]}]
    )
    assert await pc.reconcile_conditional_rules(newer) == [rule_id]

    rule = rules.rules[rule_id]
    assert "erste.pl" in rule.trigger_domains
    assert rule.enabled is False
    assert rule.zone_ids == ["kids"]
    assert rule.timeout_minutes == 10
    assert await pc.reconcile_conditional_rules(newer) == []


@pytest.mark.asyncio
async def test_withdrawn_rule_keeps_enforcing_its_last_domains(env):
    pc, _store, rules = env
    (entry,) = _catalog(1, [RULE]).conditional_rules
    rule_id = await pc.install_conditional(entry, installed_by="admin")

    assert await pc.reconcile_conditional_rules(_catalog(2, [])) == []
    assert rules.rules[rule_id].trigger_domains == ["ipko.pl", "mbank.pl"]


@pytest.mark.asyncio
async def test_cancel_deletes_the_rule_and_the_mapping(env):
    pc, store, rules = env
    (entry,) = _catalog(1, [RULE]).conditional_rules
    await pc.install_conditional(entry, installed_by="admin")

    assert await pc.uninstall("fraud-banking-pl", removed_by="admin")
    assert rules.rules == {}
    assert store.data[pc.INSTALLED_KEY] == {}


@pytest.mark.asyncio
async def test_panel_view_lists_rules_with_their_installed_state(env):
    pc, store, rules = env
    await pc.store_catalog(_catalog(1, [RULE]), None, "t")
    with patch(
        "api.network.dns_filter.manager.dns_filter_manager",
        AsyncMock(),
    ), patch("api.network.dns_filter.category_manager.category_manager", AsyncMock()):
        before = await pc.catalog_view()
        (entry,) = _catalog(1, [RULE]).conditional_rules
        await pc.install_conditional(entry, installed_by="admin")
        after = await pc.catalog_view()

    (row,) = before["conditional_rules"]
    assert (
        row["installed"] is False and row["trigger_domains"] == RULE["trigger_domains"]
    )
    (row,) = after["conditional_rules"]
    assert row["installed"] is True
    assert row["local"] == {"enabled": True, "timeout_minutes": 30}
