from __future__ import annotations

import sys
import time
from types import SimpleNamespace

import pytest
from _cov_monitoring_helpers import fake_open_factory

from api.core import config as core_config
from api.monitoring import system_info as si

GB = 1024**3


@pytest.fixture
def files(monkeypatch):
    store: dict[str, object] = {}
    monkeypatch.setattr(si, "open", fake_open_factory(store), raising=False)
    real_exists = si.os.path.exists

    def _exists(p):
        p = str(p)
        if p.startswith(("/proc", "/sys", "/etc")):
            return p in store
        return real_exists(p)

    monkeypatch.setattr(si.os.path, "exists", _exists)
    return store


def _psutil(monkeypatch, **overrides):
    mod = SimpleNamespace(
        cpu_percent=lambda interval=None: 12.34,
        cpu_count=lambda logical=True: 4,
        virtual_memory=lambda: SimpleNamespace(
            percent=50.0, total=4 * GB, used=2 * GB, available=2 * GB
        ),
        disk_usage=lambda p: SimpleNamespace(total=10 * GB, used=4 * GB, free=6 * GB),
        boot_time=lambda: time.time() - (2 * 86400 + 3 * 3600 + 5 * 60),
        sensors_temperatures=lambda: {"cpu_thermal": [SimpleNamespace(current=48.26)]},
    )
    for k, v in overrides.items():
        setattr(mod, k, v)
    monkeypatch.setitem(sys.modules, "psutil", mod)
    return mod


def _no_psutil(monkeypatch):
    monkeypatch.setitem(sys.modules, "psutil", None)


async def test_get_system_info_with_psutil(monkeypatch, files):
    _psutil(monkeypatch)
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "ALPINE_VERSION", "3.24")
    files["/proc/version"] = "Linux version 6.18.1-rpi #1 SMP"
    files["/proc/cpuinfo"] = "processor\t: 0\nModel\t\t: Raspberry Pi 5\n"
    files["/etc/hostname"] = "gadnet\n"
    info = await si.SystemInfoCollector().get_system_info()
    assert info["versions"]["kernel_version"] == "6.18.1-rpi"
    assert info["versions"]["alpine_version"] == "3.24"
    assert info["cpu"] == {"usage_percent": 12.3, "cores": 4, "model": "Raspberry Pi 5"}
    assert info["memory"]["total_gb"] == 4.0 and info["memory"]["usage_percent"] == 50.0
    assert info["disk"] == {
        "usage_percent": 40.0,
        "total_gb": 10.0,
        "used_gb": 4.0,
        "free_gb": 6.0,
    }
    assert info["uptime"]["uptime_formatted"].startswith("2d 3h")
    assert info["hostname"] == "gadnet"
    assert info["cpu_temperature"] == {
        "available": True,
        "celsius": 48.3,
        "source": "cpu_thermal",
    }


async def test_versions_error_returns_unknowns(monkeypatch):
    c = si.SystemInfoCollector()

    async def boom():
        raise RuntimeError("x")

    monkeypatch.setattr(c, "_get_kernel_version", boom)
    assert await c.get_versions() == {
        "app_version": "unknown",
        "alpine_version": "unknown",
        "kernel_version": "unknown",
    }


async def test_kernel_version_fallbacks(monkeypatch, files):
    monkeypatch.setattr(si.platform, "release", lambda: "plat-rel")
    c = si.SystemInfoCollector()
    assert await c._get_kernel_version() == "plat-rel"
    files["/proc/version"] = "short"
    assert await c._get_kernel_version() == "plat-rel"
    files["/proc/version"] = PermissionError("denied")
    assert await c._get_kernel_version() == "plat-rel"


async def test_cpu_model_fallbacks(monkeypatch, files):
    monkeypatch.setattr(si.platform, "processor", lambda: "")
    c = si.SystemInfoCollector()
    assert await c._get_cpu_model() == "unknown"
    files["/proc/cpuinfo"] = "model name\t: Cortex-A76\n"
    assert await c._get_cpu_model() == "Cortex-A76"
    files["/proc/cpuinfo"] = "nothing useful\n"
    assert await c._get_cpu_model() == "unknown"
    files["/proc/cpuinfo"] = OSError("io")
    assert await c._get_cpu_model() == "unknown"


async def test_cpu_info_fallback_without_psutil(monkeypatch, files):
    _no_psutil(monkeypatch)
    monkeypatch.setattr(si.os, "cpu_count", lambda: 8)
    files["/proc/stat"] = "cpu 30 0 20 50\n"
    files["/proc/cpuinfo"] = "model name : X\n"
    out = await si.SystemInfoCollector()._get_cpu_info()
    assert out == {"usage_percent": 50.0, "cores": 8, "model": "X"}
    del files["/proc/stat"]
    assert (await si.SystemInfoCollector()._get_cpu_info())["model"] == "unknown"


async def test_cpu_info_error(monkeypatch):
    def boom(interval=None):
        raise RuntimeError("x")

    _psutil(monkeypatch, cpu_percent=boom)
    assert await si.SystemInfoCollector()._get_cpu_info() == {
        "usage_percent": 0.0,
        "cores": 1,
        "model": "unknown",
    }


_ZERO = {"usage_percent": 0.0, "total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0}


async def test_memory_fallback_paths(monkeypatch, files):
    _no_psutil(monkeypatch)
    c = si.SystemInfoCollector()
    files["/proc/meminfo"] = (
        "MemTotal:  4194304 kB\nMemFree:  1048576 kB\nMemAvailable: 2097152 kB\n"
        "Weird line\n"
    )
    assert await c.get_memory_info() == {
        "usage_percent": 50.0,
        "total_gb": 4.0,
        "used_gb": 2.0,
        "free_gb": 2.0,
    }
    files["/proc/meminfo"] = "MemFree: 10 kB\n"
    assert await c.get_memory_info() == _ZERO
    del files["/proc/meminfo"]
    assert await c.get_memory_info() == _ZERO


async def test_memory_error(monkeypatch):
    def boom():
        raise RuntimeError("x")

    _psutil(monkeypatch, virtual_memory=boom)
    assert await si.SystemInfoCollector().get_memory_info() == _ZERO


async def test_disk_error_and_fallback(monkeypatch):
    def boom(p):
        raise RuntimeError("x")

    _psutil(monkeypatch, disk_usage=boom)
    c = si.SystemInfoCollector()
    assert await c._get_disk_info() == _ZERO

    _no_psutil(monkeypatch)
    monkeypatch.setattr(sys, "platform", "win32")
    assert await c._get_disk_info() == _ZERO

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        si.os,
        "statvfs",
        lambda p: SimpleNamespace(
            f_frsize=1024, f_blocks=4 * 1024**2, f_bavail=1024**2
        ),
        raising=False,
    )
    assert await c._get_disk_info_fallback() == {
        "usage_percent": 75.0,
        "total_gb": 4.0,
        "used_gb": 3.0,
        "free_gb": 1.0,
    }
    monkeypatch.setattr(
        si.os,
        "statvfs",
        lambda p: SimpleNamespace(f_frsize=0, f_blocks=0, f_bavail=0),
        raising=False,
    )
    assert await c._get_disk_info_fallback() == _ZERO

    def raise_os(p):
        raise OSError("no fs")

    monkeypatch.setattr(si.os, "statvfs", raise_os, raising=False)
    assert await c._get_disk_info_fallback() == _ZERO


async def test_uptime_paths(monkeypatch, files):
    def boom():
        raise RuntimeError("x")

    _psutil(monkeypatch, boot_time=boom)
    c = si.SystemInfoCollector()
    assert await c._get_uptime_info() == {
        "uptime_seconds": 0,
        "uptime_formatted": "unknown",
        "boot_time": None,
    }
    _no_psutil(monkeypatch)
    files["/proc/uptime"] = "3725.5 100.0\n"
    up = await c._get_uptime_info()
    assert up["uptime_seconds"] == 3725 and up["uptime_formatted"] == "1h 2m"
    files["/proc/uptime"] = "garbage"
    assert (await c._get_uptime_info())["boot_time"] is None
    del files["/proc/uptime"]
    assert (await c._get_uptime_info())["uptime_formatted"] == "unknown"


def test_format_uptime():
    c = si.SystemInfoCollector()
    assert c._format_uptime(59) == "0m"
    assert c._format_uptime(3 * 3600 + 60) == "3h 1m"
    assert c._format_uptime(86400 + 61) == "1d 0h 1m"


async def test_hostname_fallbacks(monkeypatch, files):
    monkeypatch.setattr(si.platform, "node", lambda: "")
    c = si.SystemInfoCollector()
    assert await c._get_hostname() == "unknown"
    files["/etc/hostname"] = "  \n"
    assert await c._get_hostname() == "unknown"
    files["/etc/hostname"] = OSError("io")
    monkeypatch.setattr(si.platform, "node", lambda: "nodename")
    assert await c._get_hostname() == "nodename"


async def test_temperature_fallbacks(monkeypatch, files):
    c = si.SystemInfoCollector()
    _psutil(monkeypatch, sensors_temperatures=lambda: {"other": []})
    files["/sys/class/thermal/thermal_zone1/temp"] = "55250\n"
    assert await c._get_cpu_temperature() == {
        "available": True,
        "celsius": 55.2,
        "source": "/sys/class/thermal/thermal_zone1/temp",
    }
    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace())
    files.clear()
    assert await c._get_cpu_temperature() == {
        "available": False,
        "celsius": None,
        "source": None,
    }
    _no_psutil(monkeypatch)
    assert (await c._get_cpu_temperature())["available"] is False

    def boom():
        raise RuntimeError("i2c")

    _psutil(monkeypatch, sensors_temperatures=boom)
    files["/sys/class/thermal/thermal_zone0/temp"] = "not-a-number"
    assert (await c._get_cpu_temperature())["available"] is False
