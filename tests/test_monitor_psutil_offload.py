#!/usr/bin/env python3

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from api.network import monitor as monitor_module


def test_collect_disk_usage_shape():
    parts = [SimpleNamespace(mountpoint="/"), SimpleNamespace(mountpoint="/boot")]

    def _usage(mount):
        return SimpleNamespace(total=100, used=40, free=60)

    with (
        patch.object(monitor_module.psutil, "disk_partitions", return_value=parts),
        patch.object(monitor_module.psutil, "disk_usage", side_effect=_usage),
    ):
        result = monitor_module._collect_disk_usage()

    assert set(result) == {"/", "/boot"}
    assert result["/"]["percent"] == pytest.approx(40.0)
    assert result["/"]["free"] == 60


def test_collect_disk_usage_skips_permission_errors():
    parts = [SimpleNamespace(mountpoint="/ok"), SimpleNamespace(mountpoint="/denied")]

    def _usage(mount):
        if mount == "/denied":
            raise PermissionError
        return SimpleNamespace(total=10, used=5, free=5)

    with (
        patch.object(monitor_module.psutil, "disk_partitions", return_value=parts),
        patch.object(monitor_module.psutil, "disk_usage", side_effect=_usage),
    ):
        result = monitor_module._collect_disk_usage()

    assert set(result) == {"/ok"}


@pytest.mark.asyncio
async def test_system_stats_offloads_cpu_and_disk(monkeypatch):
    mon = monitor_module.NetworkMonitor()

    calls = {"cpu_interval": None, "disk_walk": 0}

    def _cpu_percent(interval=None):
        calls["cpu_interval"] = interval
        return 12.5

    def _collect_disk():
        calls["disk_walk"] += 1
        return {"/": {"total": 1, "used": 0, "free": 1, "percent": 0.0}}

    monkeypatch.setattr(monitor_module.psutil, "cpu_percent", _cpu_percent)
    monkeypatch.setattr(monitor_module.psutil, "cpu_count", lambda: 4)
    monkeypatch.setattr(monitor_module.psutil, "boot_time", lambda: 0)
    monkeypatch.setattr(
        monitor_module.psutil,
        "virtual_memory",
        lambda: SimpleNamespace(total=8, used=4, available=4, percent=50.0),
    )
    monkeypatch.setattr(monitor_module, "_collect_disk_usage", _collect_disk)

    async def _no_temp():
        return None

    monkeypatch.setattr(mon, "_get_system_temperature", _no_temp)

    stats = await mon._get_system_stats()

    assert calls["cpu_interval"] == 0.5
    assert calls["disk_walk"] == 1
    assert stats.cpu_usage == 12.5
    assert "/" in stats.disk_usage


def test_collect_disk_usage_reports_a_twice_mounted_partition_once():
    from types import SimpleNamespace
    from unittest.mock import patch

    from api.network import monitor as monitor_module

    parts = [
        SimpleNamespace(mountpoint="/", device="/dev/mmcblk0p2"),
        SimpleNamespace(mountpoint="/boot", device="/dev/mmcblk0p1"),
        SimpleNamespace(mountpoint="/media/mmcblk0p1", device="/dev/mmcblk0p1"),
    ]
    usage = SimpleNamespace(total=100, used=92, free=8)
    with (
        patch.object(monitor_module.psutil, "disk_partitions", return_value=parts),
        patch.object(monitor_module.psutil, "disk_usage", return_value=usage),
    ):
        result = monitor_module._collect_disk_usage()
    assert set(result) == {"/", "/boot"}
