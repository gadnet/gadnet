from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def _make_path_factory(
    pem_exists: bool, pem_size: int, key_exists: bool, key_size: int
):
    from pathlib import Path as _RealPath

    def _factory(path_str, *args, **kwargs):
        s = str(path_str)
        if s == "/etc/unbound/unbound_control.pem":
            mock = MagicMock()
            mock.is_file.return_value = pem_exists
            mock.stat.return_value.st_size = pem_size
            return mock
        if s == "/etc/unbound/unbound_control.key":
            mock = MagicMock()
            mock.is_file.return_value = key_exists
            mock.stat.return_value.st_size = key_size
            return mock
        return _RealPath(path_str, *args, **kwargs)

    return _factory


async def _validate_ok():
    return (True, "")


@pytest.mark.asyncio
async def test_tier1_invoked_when_control_bundle_present_and_nonempty():
    from api.network.dns_filter import unbound_utils

    call_log: list[list[str]] = []

    async def fake_run(cmd, **kwargs):
        call_log.append(list(cmd))
        return (0, b"", b"")

    with (
        patch.object(
            unbound_utils,
            "validate_unbound_config",
            new=AsyncMock(side_effect=_validate_ok),
        ),
        patch.object(
            unbound_utils,
            "Path",
            side_effect=_make_path_factory(True, 2048, True, 1024),
        ),
        patch.object(unbound_utils, "run_command_with_timeout", side_effect=fake_run),
        patch.object(unbound_utils, "flush_dnsmasq_cache", new=AsyncMock()),
    ):
        ok = await unbound_utils.reload_unbound()

    assert ok is True
    assert len(call_log) == 1
    assert call_log[0] == [
        "doas",
        "/opt/gadnet/scripts/security/gadnet-priv.sh",
        "unbound-control",
        "reload",
    ]


@pytest.mark.parametrize(
    ("pem_exists", "pem_size", "key_exists", "key_size", "scenario"),
    [
        (False, 0, True, 1024, "pem missing"),
        (True, 0, True, 1024, "pem zero-byte"),
        (True, 2048, False, 0, "key missing"),
        (True, 2048, True, 0, "key zero-byte"),
    ],
)
@pytest.mark.asyncio
async def test_tier1_skipped_when_control_bundle_broken(
    pem_exists, pem_size, key_exists, key_size, scenario, caplog
):
    import logging

    from api.network.dns_filter import unbound_utils

    call_log: list[list[str]] = []

    async def fake_run(cmd, **kwargs):
        call_log.append(list(cmd))
        return (0, b"", b"")

    caplog.set_level(logging.CRITICAL)
    with (
        patch.object(
            unbound_utils,
            "validate_unbound_config",
            new=AsyncMock(side_effect=_validate_ok),
        ),
        patch.object(
            unbound_utils,
            "Path",
            side_effect=_make_path_factory(pem_exists, pem_size, key_exists, key_size),
        ),
        patch.object(unbound_utils, "run_command_with_timeout", side_effect=fake_run),
        patch.object(unbound_utils, "flush_dnsmasq_cache", new=AsyncMock()),
    ):
        ok = await unbound_utils.reload_unbound()

    assert ok is True, f"tier-2 should succeed on scenario={scenario}"
    assert (
        len(call_log) == 1
    ), f"unexpected call_log for scenario={scenario}: {call_log}"
    assert call_log[0] == [
        "doas",
        "/sbin/rc-service",
        "unbound",
        "restart",
    ], f"tier-2 not invoked for scenario={scenario}: {call_log}"
    critical_msgs = [
        rec.message for rec in caplog.records if rec.levelno == logging.CRITICAL
    ]
    assert any(
        "control PKI bundle missing or empty" in m for m in critical_msgs
    ), f"missing CRITICAL log for scenario={scenario}: {critical_msgs}"


@pytest.mark.asyncio
async def test_tier1_skipped_and_tier2_also_fails_returns_false():
    from api.network.dns_filter import unbound_utils

    async def fake_run(cmd, **kwargs):
        return (1, b"", b"restart failed")

    with (
        patch.object(
            unbound_utils,
            "validate_unbound_config",
            new=AsyncMock(side_effect=_validate_ok),
        ),
        patch.object(
            unbound_utils,
            "Path",
            side_effect=_make_path_factory(False, 0, False, 0),
        ),
        patch.object(unbound_utils, "run_command_with_timeout", side_effect=fake_run),
        patch.object(unbound_utils, "flush_dnsmasq_cache", new=AsyncMock()),
    ):
        ok = await unbound_utils.reload_unbound()

    assert ok is False
