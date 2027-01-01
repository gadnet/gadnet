import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SOURCE = (
    Path(__file__).resolve().parents[3] / "router/scripts/network/wireguard-helper.py"
)
pytestmark = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="root-owned state boundary on Linux",
)


def helper(tmp_path):
    spec = importlib.util.spec_from_file_location("wg_inactive_test", SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.STATE = tmp_path
    (tmp_path / ".lock").touch()
    return module


def test_disabled_probe_keeps_files_and_does_not_load_application(tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"config": {"enabled": False, "private_key": "private-test-value"}})
    )
    (tmp_path / ".lock").touch()
    before = policy.read_bytes(), policy.stat().st_mtime_ns
    code = f"""
import importlib.util,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('wg_test',{str(SOURCE)!r})
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.STATE=Path({str(tmp_path)!r})
assert m.inactive_reconcile('reconcile_state') is True
assert 'api.core.config' not in sys.modules
assert 'api.network.wireguard.kernel' not in sys.modules
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"inactive": True}
    assert "private-test-value" not in result.stdout
    assert (policy.read_bytes(), policy.stat().st_mtime_ns) == before


@pytest.mark.parametrize("enabled", [True, "false", 0, None])
def test_only_explicit_boolean_false_can_skip_full_path(tmp_path, enabled, capsys):
    obj = helper(tmp_path)
    (tmp_path / "policy.json").write_text(json.dumps({"config": {"enabled": enabled}}))
    assert obj.inactive_reconcile("reconcile_state") is False
    assert capsys.readouterr().out == ""


def test_direct_server_disabled_probe_avoids_application_imports(tmp_path, capsys):
    obj = helper(tmp_path)
    (tmp_path / "server.json").write_text('{"settings":{"enabled":false}}')
    assert obj.inactive_reconcile("server_reconcile_state") is True
    assert json.loads(capsys.readouterr().out) == {"inactive": True}
    (tmp_path / "server-pending.json").write_text("{}")
    assert obj.inactive_reconcile("server_reconcile_state") is False


def test_scheduled_server_check_records_unconfigured_fast_path(tmp_path, monkeypatch):
    obj = helper(tmp_path)
    record = tmp_path / "readable" / "status"
    monkeypatch.setattr(obj, "MAINTENANCE_STATUS", record)
    monkeypatch.setattr(obj.sys, "argv", [str(SOURCE), "--server-maintain"])

    def forbidden_import():
        pytest.fail("the unconfigured maintenance path loaded the application")

    monkeypatch.setattr(obj, "load_api", forbidden_import)
    original_umask = os.umask(0o077)
    try:
        obj.main()
    finally:
        os.umask(original_umask)
    version, timestamp, outcome = record.read_text(encoding="ascii").split()
    assert version == "1" and int(timestamp) > 0 and outcome == "unconfigured"
    assert record.stat().st_mode & 0o777 == 0o644
    assert record.parent.stat().st_mode & 0o777 == 0o755


def test_read_server_plan_remains_current_without_starting_application(tmp_path):
    baseline = tmp_path / "server.json"
    pending = tmp_path / "server-pending.json"
    pending.write_text('{"deadline":1,"previous":"rollback-sentinel"}')
    code = f"""
import importlib.util, io, json, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location('wg_test', {str(SOURCE)!r})
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
sys.path.insert(0, {str(SOURCE.parents[3])!r})
sys.argv = [str(module.__file__)]
module.STATE = Path({str(tmp_path)!r})
def read_plan():
    sys.stdin = io.TextIOWrapper(io.BytesIO(b'{{"operation":"server_read_plan"}}'))
    module.main()
read_plan()
Path({str(baseline)!r}).write_text('{{"settings":{{"enabled":true,"endpoint":"vpn.example","address":"10.8.0.1/24"}}}}')
read_plan()
for forbidden in (
    'api.core.config',
    'api.network.wireguard.kernel',
    'api.network.remote_access.kernel',
    'api.browser.remote_config',
):
    assert forbidden not in sys.modules
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr
    before, after = map(json.loads, result.stdout.splitlines())
    assert before["plan"]["settings"]["enabled"] is False
    assert after["plan"]["settings"]["enabled"] is True
    assert before["pending"] and after["pending"]
    assert "rollback-sentinel" not in result.stdout
    assert json.loads(pending.read_text())["deadline"] == 1


@pytest.mark.asyncio
async def test_root_nft_runner_retains_wrapper_without_doas(tmp_path, monkeypatch):
    from unittest.mock import AsyncMock

    obj = helper(tmp_path)
    process = type(
        "Process",
        (),
        {"returncode": 0, "communicate": AsyncMock(return_value=(b"ok", b""))},
    )()
    launch = AsyncMock(return_value=process)
    monkeypatch.setattr(obj.asyncio, "create_subprocess_exec", launch)
    assert (
        await obj.root_nft_runner(
            "nft_apply", [], b"flush chain inet gadnet G_WGS_INPUT\n"
        )
        == b"ok"
    )
    assert launch.call_args.args == (
        "/bin/sh",
        "/opt/gadnet/scripts/security/gadnet-priv.sh",
        "nft_apply",
    )


def test_changes_are_read_on_every_call(tmp_path, capsys):
    obj = helper(tmp_path)
    policy = tmp_path / "policy.json"
    policy.write_text('{"config":{"enabled":false}}')
    assert obj.inactive_reconcile("reconcile_state") is True
    capsys.readouterr()
    policy.write_text('{"config":{"enabled":true}}')
    assert obj.inactive_reconcile("reconcile_state") is False
    assert capsys.readouterr().out == ""


def test_absent_policy_is_the_disabled_default(tmp_path, capsys):
    obj = helper(tmp_path)
    assert obj.inactive_reconcile("reconcile_state") is True
    assert json.loads(capsys.readouterr().out) == {"inactive": True}
    assert not (tmp_path / "policy.json").exists()


def test_corrupt_policy_does_not_become_inactive(tmp_path):
    obj = helper(tmp_path)
    (tmp_path / "policy.json").write_text("broken")
    with pytest.raises(ValueError):
        obj.inactive_reconcile("reconcile_state")


def test_policy_symlink_is_rejected(tmp_path):
    obj = helper(tmp_path)
    target = tmp_path / "target"
    target.write_text('{"config":{"enabled":false}}')
    (tmp_path / "policy.json").symlink_to(target)
    with pytest.raises(RuntimeError, match="Unsafe"):
        obj.inactive_reconcile("reconcile_state")


@pytest.mark.parametrize("operation", ["get", "apply", "boot", "reconcile", "unknown"])
def test_other_operations_never_take_fast_path(tmp_path, operation):
    obj = helper(tmp_path)
    (tmp_path / "policy.json").write_text('{"config":{"enabled":false}}')
    assert obj.inactive_reconcile(operation) is False
