from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from api.infrastructure.system import subprocess_manager
from api.infrastructure.system.privileged import (
    RC_SERVICE_GUARD,
    guard_privileged_argv,
    guard_rc_service_argv,
)

REPO = Path(__file__).resolve().parents[2]
GUARD = REPO / "scripts" / "security" / "rc-service-guard.sh"
DOAS_CONF = REPO / "scripts" / "deployment" / "doas.conf"
SYNC = REPO / "scripts" / "deployment" / "sync-initd-from-gadnet-tree.sh"


@pytest.mark.parametrize(
    "binary", ["/sbin/rc-service", "/usr/sbin/rc-service", "rc-service"]
)
def test_rc_service_argv_goes_through_the_guard(binary: str) -> None:
    assert guard_rc_service_argv(["doas", binary, "dnsmasq", "restart"]) == [
        "doas",
        RC_SERVICE_GUARD,
        "dnsmasq",
        "restart",
    ]


@pytest.mark.parametrize(
    "cmd",
    [
        ["/sbin/rc-service", "dnsmasq", "status"],
        ["doas", "/tmp/rc-service", "dnsmasq", "restart"],
        ["doas", "/sbin/rc-update", "add", "hostapd", "default"],
        ["doas", "/sbin/rc-service"],
    ],
)
def test_other_argv_is_left_alone(cmd: list[str]) -> None:
    assert guard_rc_service_argv(cmd) is cmd


def test_guard_privileged_argv_names_the_guard() -> None:
    _, _, guard = guard_privileged_argv(
        ["doas", "/sbin/rc-service", "unbound", "restart"]
    )
    assert guard == RC_SERVICE_GUARD
    cmd = ["doas", "/usr/sbin/unbound-control", "status"]
    assert guard_privileged_argv(cmd) == (cmd, None, None)


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(subprocess_manager, "_RC_SERVICE_GUARD_DENIED", False)
    manager = subprocess_manager.SubprocessManager()
    calls: list[list[str]] = []
    replies: list[tuple[int, bytes, bytes]] = []

    async def fake_run_once(cmd, timeout=30.0, input_data=None, **_kwargs):
        calls.append(list(cmd))
        return replies.pop(0) if replies else (0, b"", b"")

    monkeypatch.setattr(manager, "_run_once", fake_run_once)
    return manager, calls, replies


async def test_runner_applies_the_guard(runner) -> None:
    manager, calls, _ = runner
    await manager.run_with_timeout(["doas", "/sbin/rc-service", "dnsmasq", "reload"])
    assert calls == [["doas", RC_SERVICE_GUARD, "dnsmasq", "reload"]]


async def test_runner_falls_back_once_when_guard_denied(runner) -> None:
    manager, calls, replies = runner
    replies.append((1, b"", b"doas: Operation not permitted\n"))
    cmd = ["doas", "/sbin/rc-service", "dnsmasq", "reload"]
    assert await manager.run_with_timeout(cmd) == (0, b"", b"")
    assert calls == [["doas", RC_SERVICE_GUARD, "dnsmasq", "reload"], cmd]
    calls.clear()
    await manager.run_with_timeout(cmd)
    assert calls == [cmd]


async def test_runner_keeps_a_guard_refusal(runner) -> None:
    manager, calls, replies = runner
    replies.append((64, b"", b"rc-service-guard: argument '/tmp/x' is not allowed\n"))
    code, _, _ = await manager.run_with_timeout(
        ["doas", "/sbin/rc-service", "/tmp/x", "start"]
    )
    assert code == 64 and len(calls) == 1
    assert subprocess_manager._RC_SERVICE_GUARD_DENIED is False


SH = shutil.which("sh")
needs_sh = pytest.mark.skipif(
    SH is None or not Path("/bin/sh").exists(), reason="needs a POSIX sh"
)


def _guard(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603
        [SH or "sh", str(GUARD), *args], capture_output=True, timeout=10, check=False
    )


@needs_sh
@pytest.mark.parametrize(
    "args",
    [
        ("/tmp/x", "start"),
        ("dnsmasq", "/tmp/x"),
        ("../../tmp/x", "start"),
        ("-s", "/home/gadnet/x", "start"),
        ("dnsmasq", ""),
        (),
        ("--probe", "x"),
    ],
)
def test_guard_refuses(args: tuple[str, ...]) -> None:
    result = _guard(*args)
    assert result.returncode == 64, result.stderr
    assert b"not installed" not in result.stderr


@needs_sh
@pytest.mark.parametrize(
    "args",
    [
        ("dnsmasq", "restart"),
        ("avahi-daemon", "reload"),
        ("--exists", "unbound"),
        ("-s", "hostapd", "stop"),
    ],
)
def test_guard_passes_a_service_name(args: tuple[str, ...]) -> None:
    result = _guard(*args)
    if result.returncode == 64:
        assert b"rc-service is not installed" in result.stderr, result.stderr


@needs_sh
def test_guard_probe() -> None:
    assert _guard("--probe").returncode == 0


def _permits() -> list[str]:
    return [
        line.strip()
        for line in DOAS_CONF.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("permit")
    ]


@pytest.mark.parametrize("name", ["rc-service", "service", "unbound-anchor"])
def test_no_args_less_permit(name: str) -> None:
    pattern = re.compile(rf"\bcmd /(usr/)?s?bin/{re.escape(name)}\s*$")
    offenders = [p for p in _permits() if pattern.search(p)]
    assert not offenders, offenders


def test_guard_permit_is_present_and_synced_to_ota_cards() -> None:
    permit = f"permit nopass gadnet as root cmd {RC_SERVICE_GUARD}"
    assert permit in _permits()
    assert SYNC.read_text(encoding="utf-8").count(f"'{permit}'") == 2


def test_guard_is_executable_in_git() -> None:
    out = subprocess.run(  # noqa: S603,S607
        [
            "git",
            "-C",
            str(REPO),
            "ls-files",
            "-s",
            "scripts/security/rc-service-guard.sh",
        ],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    if not out:
        pytest.skip("not in a git checkout")
    assert out.startswith("100755"), out
