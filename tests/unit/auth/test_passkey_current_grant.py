import asyncio
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.auth.services.passkey_binding import refresh_current_grant
from api.certificates.network import ip_binding
from api.network.firewall_models import FirewallRule
from api.network.firewall_nft import FW_INPUT_RULES, rule_chain, rule_tag
from api.network.netfilter import names, nft

SERIAL = "verified-passkey-device"
ADDRESS = "192.168.1.2"


@pytest.fixture
def grant(monkeypatch):
    from api.core import config, database

    now = datetime.now(UTC)
    expires = now + timedelta(hours=2)
    binding = ip_binding.CertificateIPBinding(
        certificate_serial=SERIAL,
        device_uuid=SERIAL,
        ip_address=ADDRESS,
        username="admin",
        zone="admin",
        firewall_rule_id="forward",
        expires_at=expires,
    )
    data = {
        f"cert_ip_binding:{SERIAL}": {"device_uuid": SERIAL},
        f"cert_device_uuid:{SERIAL}": {"device_uuid": SERIAL},
        f"device_uuid_cert:{SERIAL}": {"certificate_serial": SERIAL},
        f"cert_ip_binding:device:{SERIAL}": binding.model_dump(mode="json"),
        f"ip_cert_binding:{ADDRESS}": {
            "device_uuid": SERIAL,
            "certificate_serial": SERIAL,
        },
        f"cert_pin:{SERIAL}": {
            "username": "admin",
            "status": "active",
            "two_fa_method": "passkey",
        },
        f"firewall_cert_rules:{SERIAL}": ["forward", "admin"],
    }
    live = {}
    for rid, chain in [("forward", "FORWARD"), ("admin", "INPUT")]:
        rule = FirewallRule(
            rule_id=rid,
            chain=chain,
            action="ACCEPT",
            source_ip=ADDRESS,
            protocol="tcp" if rid == "admin" else None,
            dest_port="8443" if rid == "admin" else None,
            created_at=now,
            created_by="certificate_auth",
            expires_at=expires,
        )
        data[f"firewall_rule:{rid}"] = rule.model_dump(mode="json")
        expressions = [
            {
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                    "right": ADDRESS,
                }
            }
        ]
        if rid == "admin":
            expressions.append(
                {
                    "match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                        "right": 8443,
                    }
                }
            )
        expressions.append({"accept": None})
        owner = rule_chain(rule)
        live[owner] = [
            nft.NftRule(
                names.FAMILY, names.TABLE, owner, 1, rule_tag(rid), 0, 0, expressions
            )
        ]
    db = AsyncMock()
    db.get.side_effect = lambda key, **kw: data.get(key)
    db.read_durable_records.side_effect = lambda key: (
        deepcopy(data.get(key)),
        deepcopy(data.get(key)),
    )
    db.confirm_durable_value.side_effect = (
        lambda key, expected: data.get(key) == expected
    )

    async def put(key, value, **kwargs):
        data[key] = value
        return True

    db.set.side_effect = put
    db.set_durable.side_effect = put
    db.delete.side_effect = AssertionError(
        "verified repeat login must not wait for store deletion"
    )
    monkeypatch.setattr(database, "db", db)

    original = config._get_system_value
    monkeypatch.setattr(
        config,
        "_get_system_value",
        lambda key, *args, **kwargs: (
            "8443" if key == "GADNET_PORT" else original(key, *args, **kwargs)
        ),
    )
    monkeypatch.setattr(
        nft, "list_chain", AsyncMock(side_effect=lambda chain: live[chain])
    )
    return ip_binding.CertificateIPBindingManager(), data, live, db, binding


@pytest.mark.asyncio
async def test_repeat_login_refreshes_2fa_without_deleting_or_extending_grant(grant):
    manager, data, live, db, binding = grant
    assert await asyncio.wait_for(
        refresh_current_grant(manager, SERIAL, "admin", ADDRESS), 1
    )
    saved = ip_binding.CertificateIPBinding(**data[f"cert_ip_binding:device:{SERIAL}"])
    assert saved.two_fa_verified and saved.two_fa_method == "webauthn"
    assert saved.expires_at == binding.expires_at
    db.set_durable.assert_awaited_once()
    db.delete.assert_not_awaited()


@pytest.mark.parametrize(
    "defect",
    [
        "other-user",
        "moved-ip",
        "wrong-serial",
        "other-zone",
        "expired",
        "near-expiry",
        "revoked",
        "missing-rule",
        "missing-kernel-rule",
        "wrong-kernel-ip",
        "wrong-kernel-port",
        "drop-verdict",
        "wrong-reverse",
        "malformed-index",
    ],
)
@pytest.mark.asyncio
async def test_stale_or_different_grant_is_not_reused(grant, monkeypatch, defect):
    manager, data, live, db, binding = grant

    stored = data[f"cert_ip_binding:device:{SERIAL}"]
    if defect == "other-user":
        stored["username"] = "other"
    if defect == "moved-ip":
        stored["ip_address"] = "192.168.1.9"
    if defect == "wrong-serial":
        stored["certificate_serial"] = "another-key"
    if defect == "other-zone":
        stored["zone"] = "trusted"
    if defect == "expired":
        stored["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    if defect == "near-expiry":
        stored["expires_at"] = (datetime.now(UTC) + timedelta(minutes=1)).isoformat()
    if defect == "revoked":
        data[f"cert_pin:{SERIAL}"]["status"] = "revoked"
    if defect == "missing-rule":
        data.pop("firewall_rule:admin")
    if defect == "missing-kernel-rule":
        live.clear()
        monkeypatch.setattr(nft, "list_chain", AsyncMock(return_value=[]))
    if defect == "wrong-reverse":
        data[f"ip_cert_binding:{ADDRESS}"]["device_uuid"] = "other"
    if defect == "malformed-index":
        data[f"firewall_cert_rules:{SERIAL}"] = [{}]
    for rows in live.values():
        if defect == "wrong-kernel-ip":
            rows[0].expr[0]["match"]["right"] = "192.168.1.9"
        if defect == "wrong-kernel-port" and rows[0].chain == FW_INPUT_RULES:
            rows[0].expr[1]["match"]["right"] = 22
        if defect == "drop-verdict":
            rows[0].expr[-1] = {"drop": None}
    if defect in {"other-user", "wrong-serial"}:
        from api.core.exceptions import NetworkError

        with pytest.raises(NetworkError):
            await refresh_current_grant(manager, SERIAL, "admin", ADDRESS)
    else:
        assert not await refresh_current_grant(manager, SERIAL, "admin", ADDRESS)
    db.set.assert_not_awaited()
    db.set_durable.assert_not_awaited()
    db.delete.assert_not_awaited()


@pytest.mark.parametrize("ack", [None, False, 0, 1, "confirmed", {"ok": True}, True])
@pytest.mark.asyncio
async def test_repeat_login_requires_exact_second_factor_ack(grant, monkeypatch, ack):
    manager, data, live, db, binding = grant
    mark = AsyncMock(return_value=ack)
    monkeypatch.setattr(manager, "mark_2fa_verified", mark)
    from api.core.exceptions import NetworkError

    if ack is True:
        assert await refresh_current_grant(manager, SERIAL, "admin", ADDRESS) is True
    else:
        with pytest.raises(NetworkError):
            await refresh_current_grant(manager, SERIAL, "admin", ADDRESS)
    mark.assert_awaited_once_with(
        SERIAL,
        method="webauthn",
        identifier_type="cert",
        expected_username="admin",
        expected_user_uuid=None,
    )
    db.set.assert_not_awaited()
    db.set_durable.assert_not_awaited()
    db.delete.assert_not_awaited()


@pytest.mark.parametrize("copy_index", [0, 1])
@pytest.mark.parametrize(
    "field,value",
    [
        ("username", "other"),
        ("user_uuid", "old-account"),
        ("certificate_serial", "other-serial"),
    ],
)
@pytest.mark.asyncio
async def test_repeat_login_rejects_divergent_primary_owner(
    grant, monkeypatch, copy_index, field, value
):
    from copy import deepcopy

    from api.core.exceptions import NetworkError

    manager, data, live, db, binding = grant
    copies = [deepcopy(binding.model_dump(mode="json")) for _ in range(2)]
    copies[copy_index][field] = value
    db.read_durable_records.side_effect = None
    db.read_durable_records.return_value = tuple(copies)
    with pytest.raises(NetworkError):
        await refresh_current_grant(manager, SERIAL, "admin", ADDRESS)
    db.set_durable.assert_not_awaited()


@pytest.mark.parametrize(
    "error", [RuntimeError("store unavailable"), OSError("read failed")]
)
@pytest.mark.asyncio
async def test_owner_read_errors_are_fail_closed(grant, monkeypatch, error):
    from api.core.exceptions import NetworkError

    manager, data, live, db, binding = grant
    monkeypatch.setattr(manager, "get_owned_binding", AsyncMock(side_effect=error))
    with pytest.raises(NetworkError):
        await refresh_current_grant(manager, SERIAL, "admin", ADDRESS)
    db.set_durable.assert_not_awaited()


@pytest.mark.asyncio
async def test_refresh_holds_ips_during_kernel_check_and_mark(grant, monkeypatch):
    from api.auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
    from api.auth.services import passkey_binding

    manager, data, live, db, binding = grant
    entered, release, competing = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def inspect(*args):
        entered.set()
        await release.wait()
        return True

    async def competing_mutation():
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            competing.set()
            assert db.set_durable.await_count == 1

    monkeypatch.setattr(passkey_binding, "_confirm_live_grant_rules", inspect)
    refresh = asyncio.create_task(
        refresh_current_grant(manager, SERIAL, "admin", ADDRESS)
    )
    await asyncio.wait_for(entered.wait(), 2)
    competitor = asyncio.create_task(competing_mutation())
    try:
        await asyncio.sleep(0.03)
        assert not competing.is_set()
    finally:
        release.set()
        result, _ = await asyncio.wait_for(asyncio.gather(refresh, competitor), 2)
    assert result is True
    assert competing.is_set()


@pytest.mark.parametrize(
    "error", [TimeoutError("busy"), PermissionError("lock denied")]
)
@pytest.mark.asyncio
async def test_unavailable_ips_lock_denies_refresh(grant, monkeypatch, error):
    from contextlib import asynccontextmanager

    from api.auth import security_lock as locks
    from api.core.exceptions import NetworkError

    manager, data, live, db, binding = grant

    @asynccontextmanager
    async def unavailable(key):
        if error:
            raise error
        yield

    monkeypatch.setattr(locks, "security_lock", unavailable)
    with pytest.raises(NetworkError):
        await refresh_current_grant(manager, SERIAL, "admin", ADDRESS)
    db.set_durable.assert_not_awaited()


@pytest.mark.parametrize(
    "error", [RuntimeError("write unavailable"), OSError("write failed")]
)
@pytest.mark.asyncio
async def test_second_factor_error_does_not_allow_fallback(grant, monkeypatch, error):
    from api.core.exceptions import NetworkError

    manager, data, live, db, binding = grant
    monkeypatch.setattr(manager, "mark_2fa_verified", AsyncMock(side_effect=error))
    with pytest.raises(NetworkError):
        await refresh_current_grant(manager, SERIAL, "admin", ADDRESS)
    db.set_durable.assert_not_awaited()
