from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.monitoring import nft_state
from api.network import firewall_verification as mod
from api.network.netfilter import names, nft


@pytest.fixture
def live(monkeypatch):
    monkeypatch.setattr("api.core.config.IS_DEVELOPMENT", False)
    monkeypatch.setattr("api.core.config.IS_WINDOWS", False)

    chains = [names.BASE_FORWARD, *names.FORWARD_DISPATCH]
    rules = [
        nft.NftRule(
            family="inet",
            table="gadnet",
            chain=names.BASE_FORWARD,
            handle=index,
            comment="",
            packets=0,
            bytes=0,
            expr=[{"jump": {"target": chain}}],
        )
        for index, chain in enumerate(names.FORWARD_DISPATCH)
    ]
    read = AsyncMock(return_value=nft_state.TableView(chains=chains, rules=rules))
    monkeypatch.setattr(nft_state, "read_table", read)
    return read


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "defect",
    [
        None,
        "missing_base",
        "missing_target",
        "missing_jump",
        "reordered",
        "duplicate",
        "early_accept",
        "conditional_jump",
    ],
)
async def test_live_structure_comparison(live, defect):
    view = live.return_value
    if defect == "missing_base":
        view.chains.remove(names.BASE_FORWARD)
    elif defect == "missing_target":
        view.chains.remove(names.FORWARD_DISPATCH[0])
    elif defect == "missing_jump":
        view.rules.pop(0)
    elif defect == "reordered":
        view.rules[0], view.rules[1] = view.rules[1], view.rules[0]
    elif defect == "duplicate":
        view.rules.append(view.rules[0])
    elif defect == "early_accept":
        view.rules.insert(
            0,
            nft.NftRule(
                family="inet",
                table="gadnet",
                chain=names.BASE_FORWARD,
                handle=999,
                comment="",
                packets=0,
                bytes=0,
                expr=[{"accept": None}],
            ),
        )
    elif defect == "conditional_jump":
        view.rules[0].expr.insert(0, {"match": {"op": "==", "left": 1, "right": 2}})
    result = await mod.check_forward_structure(enforced=True)
    assert result.status == ("matches" if defect is None else "mismatch")
    assert result.scope == "forward_dispatch_only"
    live.assert_awaited_once_with(max_age=0)


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [nft.NftError("unavailable"), TimeoutError()])
async def test_failed_read_is_unknown(live, error):
    live.side_effect = error
    result = await mod.check_forward_structure(enforced=True)
    assert result.status == "unknown"
    assert result.owner_dispatch_status == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize("corrupt", [False, True])
async def test_owner_dispatch_uses_same_kernel_snapshot(live, corrupt):
    from api.network.firewall_nft import DISPATCH

    view = live.return_value
    for owner in (names.FW_FORWARD_EARLY, names.FW_FORWARD, names.FW_FORWARD_POST):
        view.chains.extend(DISPATCH[owner])
        targets = (
            reversed(DISPATCH[owner])
            if corrupt and owner == names.FW_FORWARD
            else DISPATCH[owner]
        )
        view.rules.extend(
            nft.NftRule(
                family="inet",
                table="gadnet",
                chain=owner,
                handle=index,
                comment="",
                packets=0,
                bytes=0,
                expr=[{"jump": {"target": target}}],
            )
            for index, target in enumerate(targets)
        )
    result = await mod.check_forward_structure(enforced=True)
    assert result.status == "matches"
    assert result.owner_dispatch_status == ("mismatch" if corrupt else "matches")
    assert result.mismatched_owner_chains == ([names.FW_FORWARD] if corrupt else [])
    live.assert_awaited_once_with(max_age=0)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["setup", "development", "windows"])
async def test_inapplicable_checks_never_read_kernel(live, monkeypatch, mode):
    if mode == "development":
        monkeypatch.setattr("api.core.config.IS_DEVELOPMENT", True)
    elif mode == "windows":
        monkeypatch.setattr("api.core.config.IS_WINDOWS", True)
    result = await mod.check_forward_structure(enforced=mode != "setup")
    assert result.status == ("not_applicable" if mode == "setup" else "unknown")
    live.assert_not_awaited()


@pytest.fixture
def connection_records(monkeypatch, live):
    from api.core.database import db
    from api.network.firewall_models import FirewallRule
    from api.network.firewall_nft import FW_FORWARD_RULES
    from api.network.ui.network_map import network_map_service

    connection = SimpleNamespace(
        from_device="aa:bb:cc:dd:ee:01",
        to_device="AA:BB:CC:DD:EE:02",
        enforced=True,
        firewall_rule_ids=["netmap_test"],
    )
    record = FirewallRule(
        rule_id="netmap_test",
        chain="FORWARD",
        action="ACCEPT",
        created_at=datetime.now(UTC),
        created_by="admin",
        source_mac=connection.from_device,
        dest_ip="192.168.1.20",
        protocol="tcp",
        dest_port="631",
    )
    get_rules = AsyncMock(return_value=[connection])
    mget = AsyncMock(return_value=[record.model_dump()])
    monkeypatch.setattr(
        network_map_service, "get_connection_rules_for_verification", get_rules
    )
    monkeypatch.setattr(db, "mget", mget)
    live.return_value.rules.append(
        nft.NftRule(
            family="inet",
            table="gadnet",
            chain=FW_FORWARD_RULES,
            handle=999,
            comment="gadnet:netmap_test:Printer",
            packets=0,
            bytes=0,
            expr=[{"accept": None}],
        )
    )
    return connection, mget, get_rules


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "defect", [None, "missing", "duplicate", "chain", "action", "prefix_collision"]
)
async def test_record_presence_against_same_snapshot(live, connection_records, defect):
    from dataclasses import replace

    rules = live.return_value.rules
    if defect == "missing":
        rules.pop()
    elif defect == "duplicate":
        rules.append(rules[-1])
    elif defect == "chain":
        rules[-1] = replace(rules[-1], chain="OTHER_CHAIN")
    elif defect == "action":
        rules[-1] = replace(rules[-1], expr=[{"drop": None}])
    elif defect == "prefix_collision":
        rules[-1] = replace(rules[-1], comment="gadnet:netmap_test_extra:Printer")
    result = await mod.check_forward_structure(
        enforced=True, device_mac="AA-BB-CC-DD-EE-01"
    )
    assert result.status == "matches"
    evidence = result.connection_rules
    assert evidence.status == ("present" if defect is None else "mismatch")
    assert evidence.checked_rules == 1
    assert evidence.scope == "connection_rule_tags_chains_verdicts"
    if defect in ("missing", "prefix_collision"):
        assert evidence.missing_rule_ids == ["netmap_test"]
    elif defect:
        assert evidence.mismatched_rule_ids == ["netmap_test"]
    live.assert_awaited_once_with(max_age=0)
    connection_records[1].assert_awaited_once_with(["firewall_rule:netmap_test"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "defect",
    [
        "missing_record",
        "invalid_record",
        "wrong_id",
        "short_batch",
        "database_error",
        "list_error",
    ],
)
async def test_missing_record_evidence_is_unknown(live, connection_records, defect):
    _, mget, get_rules = connection_records
    if defect == "missing_record":
        mget.return_value = [None]
    elif defect == "invalid_record":
        mget.return_value = [{"rule_id": "netmap_test"}]
    elif defect == "wrong_id":
        mget.return_value[0]["rule_id"] = "other"
    elif defect == "short_batch":
        mget.return_value = []
    elif defect == "database_error":
        mget.side_effect = RuntimeError("unavailable")
    elif defect == "list_error":
        get_rules.side_effect = TimeoutError()
    result = await mod.check_forward_structure(
        enforced=True, device_mac="aa:bb:cc:dd:ee:01"
    )
    assert result.status == "matches"
    assert result.connection_rules.status == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["other_device", "not_enforced", "no_ids"])
async def test_unrelated_or_unapplied_connections_are_not_checked(
    live, connection_records, mode
):
    connection, mget, _ = connection_records
    if mode == "not_enforced":
        connection.enforced = False
    elif mode == "no_ids":
        connection.firewall_rule_ids = []
    mac = (
        "AA:BB:CC:DD:EE:99" if mode == "other_device" else connection.to_device.lower()
    )
    result = await mod.check_forward_structure(enforced=True, device_mac=mac)
    assert result.connection_rules.status == "not_applicable"
    mget.assert_not_awaited()


@pytest.mark.asyncio
async def test_connection_alias_is_checked(live, connection_records):
    connection, _, _ = connection_records
    connection.from_aliases = ["AA:BB:CC:DD:EE:03"]
    result = await mod.check_forward_structure(
        enforced=True, device_mac="aa:bb:cc:dd:ee:03"
    )
    assert result.connection_rules.status == "present"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["matches", "mismatch", "unknown"])
async def test_conditions_are_reported_separately_from_record_presence(
    live, connection_records, status
):
    expressions = live.return_value.rules[-1].expr
    expressions[:0] = [
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                "right": "192.168.1.20",
            }
        },
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "ether", "field": "saddr"}},
                "right": "aa:bb:cc:dd:ee:01",
            }
        },
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": 9100 if status == "mismatch" else 631,
            }
        },
    ]
    if status == "unknown":
        expressions.insert(0, {"limit": {"rate": 1}})
    result = await mod.check_forward_structure(
        enforced=True, device_mac="aa:bb:cc:dd:ee:01"
    )
    assert result.connection_rules.status == "present"
    assert result.connection_rules.condition_status == status
    assert result.connection_rules.condition_scope == "recorded_match_conditions_only"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case", ["expired", "invalid", "missing", "short_batch", "scan_error"]
)
async def test_verification_storage_read_is_strict_and_does_not_cleanup(
    monkeypatch, case
):
    from datetime import timedelta

    from api.network.ui import network_map

    async def scan_iter(**kwargs):
        if case == "scan_error":
            raise RuntimeError("storage unavailable")
        yield "connection_rule:test"

    values = (
        []
        if case == "short_batch"
        else [None if case == "missing" else {"rule_id": "test"}]
    )
    pipeline = SimpleNamespace(
        get=lambda key: None, execute=AsyncMock(return_value=values)
    )
    monkeypatch.setattr(
        network_map,
        "db",
        SimpleNamespace(scan_iter=scan_iter, pipeline=lambda: pipeline),
    )
    service = network_map.NetworkMapService.__new__(network_map.NetworkMapService)
    service._cleanup_expired_rule = AsyncMock()
    expired = SimpleNamespace(
        expires_at=datetime.now(UTC) - timedelta(seconds=1), active=True
    )

    def parse(data):
        if case == "invalid":
            raise ValueError("invalid record")
        return expired

    monkeypatch.setattr(network_map.ConnectionRule, "from_storage", parse)
    if case == "expired":
        assert await service.get_connection_rules_for_verification() == []
    else:
        with pytest.raises((ValueError, RuntimeError)):
            await service.get_connection_rules_for_verification()
    service._cleanup_expired_rule.assert_not_awaited()
