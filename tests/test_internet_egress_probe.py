from __future__ import annotations

import asyncio
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

import api.monitoring.health_check as hc
from api.network.netfilter.nft import NftError


def _route_result(stdout: bytes = b"default via 192.168.8.1 dev eth0\n"):
    return SimpleNamespace(returncode=0, stdout=stdout)


def _run_probe(route, table: AsyncMock, *, masquerade: bool = True) -> bool:
    with (
        patch.object(hc, "subprocess") as sub,
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.config.IS_DEVELOPMENT", False),
        patch("api.monitoring.nft_state.read_table", table),
        patch("api.monitoring.nft_state.has_masquerade", return_value=masquerade),
    ):
        sub.TimeoutExpired = subprocess.TimeoutExpired
        if isinstance(route, Exception):
            sub.run.side_effect = route
        else:
            sub.run.return_value = route
        return asyncio.run(hc._check_internet_egress())


@pytest.mark.parametrize("masquerade", [True, False])
def test_readable_table_decides(masquerade):
    assert _run_probe(_route_result(), AsyncMock(), masquerade=masquerade) is (
        masquerade
    )


@pytest.mark.parametrize("error", [NftError("denied"), RuntimeError("no wrapper")])
def test_unreadable_table_fails_open(error):
    table = AsyncMock(side_effect=error)
    assert _run_probe(_route_result(), table, masquerade=False) is True


def test_missing_default_route_fails_closed_without_nat_probe():
    table = AsyncMock()
    assert _run_probe(_route_result(stdout=b""), table) is False
    table.assert_not_awaited()


def test_route_probe_unrunnable_falls_through_to_nat_check():
    table = AsyncMock()
    assert _run_probe(FileNotFoundError("ip"), table) is True
    table.assert_awaited_once()


def test_windows_dev_host_short_circuits_true():
    with patch("api.core.config.IS_WINDOWS", True):
        assert asyncio.run(hc._check_internet_egress()) is True
