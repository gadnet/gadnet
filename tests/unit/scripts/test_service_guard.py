from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_GUARD = _ROOT / "router" / "scripts" / "maintenance" / "gadnet-service-guard.sh"

pytestmark = pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX sh")


def _posix(p: Path) -> str:
    s = str(p).replace("\\", "/")
    if len(s) > 1 and s[1] == ":":
        s = f"/{s[0].lower()}{s[2:]}"
    return s


_RC_SERVICE = """#!/bin/sh
svc="$1"; action="$2"
case "$action" in
  status)
    echo "$svc" >> "$STUB/status_calls"
    echo " * GADNET service is running (PID: 4242)"
    [ "$(cat "$STUB/state_$svc" 2>/dev/null)" = started ] && exit 0
    exit 32 ;;
  restart)
    echo "restart $svc" >> "$STUB/calls"
    ( : >&8 ) 2>/dev/null && echo "fd8 inherited by $svc" >> "$STUB/calls"
    echo started > "$STUB/state_$svc"
    for d in starting stopping inactive; do rm -f "$OPENRC/$d/$svc"; done
    : > "$OPENRC/started/$svc" ;;
esac
exit 0
"""

_PROBE = """#!/bin/sh
rc=$(cat "$STUB/probe_{tool}" 2>/dev/null || echo 0)
[ "{tool}" = "redis-cli" ] && [ "$rc" = 0 ] && echo PONG
exit "$rc"
"""


class Device:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.stub = root / "stub"
        self.stub.mkdir()
        self.run_dir = root / "run"
        self.runlevels = root / "runlevels" / "default"
        self.runlevels.mkdir(parents=True)
        self.openrc = root / "openrc"
        for d in ("started", "starting", "stopping", "inactive"):
            (self.openrc / d).mkdir(parents=True)
        (root / "setup-complete").write_text("", encoding="utf-8")
        self.uptime(4000)
        self._exe("rc-service", _RC_SERVICE)
        self._exe(
            "pgrep", '#!/bin/sh\nexit "$(cat "$STUB/pgrep_rc" 2>/dev/null || echo 1)"\n'
        )
        for tool in ("redis-cli", "curl", "dig"):
            self._exe(tool, _PROBE.replace("{tool}", tool))
        for tool in ("logger", "pidof", "sysctl"):
            self._exe(tool, "#!/bin/sh\nexit 0\n")

    def _exe(self, name: str, body: str) -> None:
        path = self.stub / name
        path.write_bytes(body.encode())
        path.chmod(0o755)

    def uptime(self, seconds: int) -> None:
        (self.root / "uptime").write_text(f"{seconds}.00 1.00\n", encoding="utf-8")

    def service(self, name: str, state: str) -> None:
        (self.runlevels / name).write_text("", encoding="utf-8")
        (self.stub / f"state_{name}").write_text(state, encoding="utf-8")
        for d in ("started", "starting", "stopping", "inactive"):
            (self.openrc / d / name).unlink(missing_ok=True)
        marker = "started" if state == "crashed" else state
        if marker in ("started", "starting", "stopping", "inactive"):
            (self.openrc / marker / name).write_text("", encoding="utf-8")

    def set(self, name: str, value: str) -> None:
        (self.stub / name).write_text(value, encoding="utf-8")

    def run(self, **env: str) -> subprocess.CompletedProcess:
        base = {
            "STUB": _posix(self.stub),
            "OPENRC": _posix(self.openrc),
            "GUARD_OPENRC_DIR": _posix(self.openrc),
            "PATH": f"{_posix(self.stub)}:{os.environ.get('PATH', '')}",
            "GUARD_RUN_DIR": _posix(self.run_dir),
            "GUARD_SETUP_MARKER": _posix(self.root / "setup-complete"),
            "GUARD_UPTIME_FILE": _posix(self.root / "uptime"),
            "GUARD_RUNLEVEL_ROOT": _posix(self.root / "runlevels"),
            "GUARD_CONFIG_ENV": _posix(self.root / "config.env"),
            "GUARD_REBOOT_CMD": f"touch {_posix(self.root / 'rebooted')}",
            "GUARD_LBU_COMMIT_CMD": "true",
            "SERVICE_GUARD_REBOOT_NOTICE_SECONDS": "0",
            "SERVICE_GUARD_STATE_PATH": _posix(self.root / "state.json"),
            "SERVICE_GUARD_REBOOT_LOG": _posix(self.root / "reboots"),
            "SERVICE_GUARD_SERVICES": "redis gadnet unbound",
        }
        base.update(env)
        full = {**os.environ, **base}
        return subprocess.run(
            ["sh", _posix(_GUARD)], env=full, capture_output=True, text=True, timeout=60
        )

    @property
    def calls(self) -> list[str]:
        path = self.stub / "calls"
        return (
            path.read_text(encoding="utf-8").split("\n")[:-1] if path.exists() else []
        )

    @property
    def state(self) -> dict:
        return json.loads((self.root / "state.json").read_text(encoding="utf-8"))

    @property
    def rebooted(self) -> bool:
        return (self.root / "rebooted").exists()


@pytest.fixture
def device(tmp_path: Path) -> Device:
    return Device(tmp_path)


def test_crashed_service_is_restarted(device):
    device.service("redis", "crashed")
    device.service("gadnet", "started")
    assert device.run().returncode == 0
    assert device.calls == ["restart redis"]
    assert device.state["services"]["redis"]["action"] == "restarted"
    assert device.state["services"]["gadnet"]["action"] == "none"


def test_service_openrc_is_starting_is_left_alone(device):
    device.service("gadnet", "starting")
    device.run()
    assert device.calls == []


def test_service_outside_the_runlevel_is_ignored(device):
    device.set("state_unbound", "stopped")
    device.run()
    assert device.calls == []
    assert "unbound" not in device.state["services"]


def test_running_update_or_restart_skips_the_whole_run(device):
    device.service("redis", "crashed")
    device.set("pgrep_rc", "0")
    device.run()
    assert device.calls == []


def test_boot_grace_period_and_stage1(device):
    device.service("redis", "crashed")
    device.uptime(100)
    device.run()
    assert device.calls == []
    device.uptime(4000)
    (device.root / "setup-complete").unlink()
    device.run()
    assert device.calls == []


def test_hung_service_is_restarted_after_repeated_probe_failures(device):
    device.service("redis", "started")
    device.set("probe_redis-cli", "1")
    device.run()
    device.run()
    assert device.calls == []
    assert device.state["services"]["redis"]["state"] == "unresponsive"
    device.run()
    assert device.calls == ["restart redis"]


def test_restart_cap_then_escalation_reboot(device):
    device.service("redis", "crashed")
    device.set("probe_redis-cli", "1")
    env = {"SERVICE_GUARD_MAX_RESTARTS_PER_HOUR": "1"}
    device.run(**env)
    assert device.calls == ["restart redis"]
    device.service("redis", "crashed")
    device.run(**env)
    assert device.calls == ["restart redis"]
    assert device.state["services"]["redis"]["action"] == "gave_up"
    assert device.state["reboot"] == "rebooting"
    assert device.rebooted
    assert (device.root / "reboots").read_text(encoding="utf-8").split()[1] == "redis"


def test_no_escalation_soon_after_boot_or_when_disabled(device):
    device.service("gadnet", "crashed")
    device.set("probe_curl", "7")
    env = {"SERVICE_GUARD_MAX_RESTARTS_PER_HOUR": "0"}
    device.uptime(900)
    device.run(**env)
    assert device.state["reboot"] == "blocked_uptime"
    device.uptime(4000)
    device.run(SERVICE_GUARD_REBOOT_ENABLED="false", **env)
    assert device.state["reboot"] == "disabled"
    assert not device.rebooted


def test_escalation_waits_for_the_minimum_interval(device):
    import time

    device.service("gadnet", "crashed")
    device.set("probe_curl", "7")
    (device.root / "reboots").write_text(
        f"{int(time.time()) - 600} gadnet\n", encoding="utf-8"
    )
    device.run(SERVICE_GUARD_MAX_RESTARTS_PER_HOUR="0")
    assert device.state["reboot"] == "blocked_interval"
    assert not device.rebooted


def test_stopped_but_answering_gadnet_never_reboots(device):
    device.service("gadnet", "stopped")
    device.run(SERVICE_GUARD_MAX_RESTARTS_PER_HOUR="0")
    assert device.state["services"]["gadnet"]["action"] == "gave_up"
    assert device.state["escalate"] == ""
    assert device.state["reboot"] == "none"
    assert not device.rebooted


def test_stopped_and_silent_gadnet_still_reboots(device):
    device.service("gadnet", "stopped")
    device.set("probe_curl", "7")
    device.run(SERVICE_GUARD_MAX_RESTARTS_PER_HOUR="0")
    assert device.state["escalate"] == "gadnet"
    assert device.state["reboot"] == "rebooting"
    assert device.rebooted


def test_reboot_waits_for_the_admin_notice(device):
    device._exe("sleep", '#!/bin/sh\necho "sleep $1" >> "$STUB/calls"\n')
    device.service("gadnet", "stopped")
    device.set("probe_curl", "7")
    device.run(
        SERVICE_GUARD_MAX_RESTARTS_PER_HOUR="0",
        SERVICE_GUARD_REBOOT_NOTICE_SECONDS="45",
    )
    assert device.calls == ["sleep 45"]
    assert device.state["reboot"] == "rebooting"
    assert device.rebooted


def test_non_critical_service_never_escalates(device):
    device.service("unbound", "crashed")
    device.run(SERVICE_GUARD_MAX_RESTARTS_PER_HOUR="0")
    assert device.state["services"]["unbound"]["action"] == "gave_up"
    assert device.state["reboot"] == "none"


def test_redis_auth_refusal_counts_as_alive(device):
    device.service("redis", "started")
    stub = device.stub / "redis-cli"
    stub.write_bytes(b"#!/bin/sh\necho 'NOAUTH Authentication required.'\nexit 0\n")
    for _ in range(4):
        device.run()
    assert device.calls == []


def test_password_comes_from_zt_db_key(device):
    (device.root / "config.env").write_text(
        "ZT_DB_REDIS_PASSWORD=s3cret\n", encoding="utf-8"
    )
    stub = device.stub / "redis-cli"
    stub.write_bytes(
        b'#!/bin/sh\n[ "$REDISCLI_AUTH" = s3cret ] && echo PONG && exit 0\n'
        b"echo 'ERR invalid password'\nexit 0\n"
    )
    device.service("redis", "started")
    for _ in range(4):
        device.run()
    assert device.calls == []


def test_healthy_gadnet_is_not_restarted(device):
    device.service("gadnet", "started")
    for _ in range(3):
        device.run()
    assert device.calls == []
    assert device.state["services"]["gadnet"]["state"] == "started"


def test_stopped_service_without_marker_is_restarted(device):
    device.service("redis", "stopped")
    device.run()
    assert device.calls == ["restart redis"]


def test_restarted_daemon_does_not_inherit_the_lock(device):
    device.service("redis", "crashed")
    device.run()
    assert device.calls == ["restart redis"]
    device.service("redis", "crashed")
    device.run()
    assert device.calls == ["restart redis", "restart redis"]


@pytest.mark.parametrize(
    "service,pid_variable",
    [
        ("gadnet", "GADNET_PID_FILE"),
        ("gadnet-worker", "GADNET_WORKER_PID_FILE"),
        ("gadnet-enforcer", "GADNET_ENFORCER_PID_FILE"),
    ],
)
def test_native_status_keeps_probe_and_avoids_full_app_bootstrap(
    device, service, pid_variable
):
    device.service(service, "started")
    pidfile = device.root / "pid"
    pidfile.write_text(str(os.getpid()) + "\n")
    device._exe("service_crashed", "#!/bin/sh\nexit 1\n")
    env = {
        pid_variable: _posix(pidfile),
        "GUARD_OPENRC_BIN": _posix(device.stub),
        "SERVICE_GUARD_SERVICES": service,
    }
    assert device.run(**env).returncode == 0
    assert not (device.stub / "status_calls").exists()
    assert device.state["services"][service]["state"] == "started"
    if service == "gadnet":
        device.set("probe_curl", "1")
        runs = []
        for _ in range(3):
            result = device.run(**env)
            runs.append((result.returncode, result.stderr, device.state))
        assert "restart gadnet" in device.calls, runs


@pytest.mark.parametrize("native_exit", [0, 2, 127])
def test_native_crash_or_error_uses_full_status(device, native_exit):
    device.service("gadnet-worker", "crashed")
    pidfile = device.root / "pid"
    pidfile.write_text(str(os.getpid()) + "\n")
    device._exe("service_crashed", f"#!/bin/sh\nexit {native_exit}\n")
    result = device.run(
        GADNET_WORKER_PID_FILE=_posix(pidfile),
        GUARD_OPENRC_BIN=_posix(device.stub),
        SERVICE_GUARD_SERVICES="gadnet-worker",
    )
    assert result.returncode == 0
    assert "gadnet-worker" in (device.stub / "status_calls").read_text()
    assert device.calls == ["restart gadnet-worker"]


def test_invalid_pid_does_not_trust_native_status(device):
    device.service("gadnet", "crashed")
    pidfile = device.root / "pid"
    pidfile.write_text("0\n")
    device._exe("service_crashed", "#!/bin/sh\nexit 1\n")
    result = device.run(
        GADNET_PID_FILE=_posix(pidfile),
        GUARD_OPENRC_BIN=_posix(device.stub),
        SERVICE_GUARD_SERVICES="gadnet",
    )
    assert result.returncode == 0
    assert device.calls == ["restart gadnet"]
