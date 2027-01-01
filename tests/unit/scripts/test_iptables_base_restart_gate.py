from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_COMMON = _ROOT / "scripts" / "lib" / "iptables-common.sh"
_RESTART = _ROOT / "router" / "scripts" / "service" / "gadnet-restart.sh"
_BASE = _ROOT / "router" / "system" / "init.d" / "iptables-base"
_ZONES = _ROOT / "router" / "system" / "init.d" / "iptables-zones"

pytestmark = pytest.mark.skipif(
    not (shutil.which("sh") and shutil.which("sha256sum")),
    reason="needs a POSIX sh and sha256sum",
)


def _posix(p: Path) -> str:
    s = p.as_posix()
    if re.match(r"^[A-Za-z]:/", s):
        s = "/" + s[0].lower() + s[2:]
    return s


def _run(script: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    f = tmp_path / "run.sh"
    f.write_bytes(script.encode("utf-8"))
    return subprocess.run(
        ["sh", _posix(f)], capture_output=True, text=True, timeout=60, check=False
    )


def _env(tmp_path: Path) -> tuple[str, Path]:
    state = tmp_path / "run" / "iptables-base.applied"
    inp = tmp_path / "system.conf"
    inp.write_text("A=1\n", encoding="utf-8")
    prelude = (
        f'IPTABLES_BASE_STATE_FILE="{_posix(state)}"\n'
        f'IPTABLES_BASE_FINGERPRINT_INPUTS="{_posix(inp)} {_posix(tmp_path)}/absent"\n'
        "einfo() { :; }\n"
        f'. "{_posix(_COMMON)}"\n'
    )
    return prelude, inp


def _needed(prelude: str, body: str, tmp_path: Path) -> str:
    res = _run(
        prelude
        + body
        + '\nif r=$(iptables_base_restart_needed); then echo "NEEDED:$r"; '
        "else echo CURRENT; fi\n",
        tmp_path,
    )
    assert res.returncode == 0, res.stderr
    return res.stdout.strip().splitlines()[-1]


@pytest.mark.parametrize(
    ("marker", "redis_reply", "redis_status", "setup_mode"),
    [
        (True, "", 124, "false"),
        (True, "(nil)", 0, "false"),
        (False, '{"configured":true}', 0, "false"),
        (False, "WRONGTYPE", 1, "true"),
        (False, "", 124, "true"),
        (False, "(nil)", 0, "true"),
        (False, "false", 0, "true"),
    ],
)
def test_base_and_zones_share_setup_state(
    tmp_path: Path, marker: bool, redis_reply: str, redis_status: int, setup_mode: str
) -> None:
    prelude, _ = _env(tmp_path)
    persisted = tmp_path / "setup-complete"
    queried = tmp_path / "queried"
    if marker:
        persisted.touch()

    base = _BASE.read_text(encoding="utf-8")
    start = base.index("    if is_setup_complete; then\n        _ib_applied_mode=")
    base_gate = base[start : base.index("    fi\n", start) + len("    fi\n")]
    zones = _ZONES.read_text(encoding="utf-8")
    start = zones.index("    SETUP_MODE=false\n")
    zones_gate = zones[start : zones.index("    fi\n", start) + len("    fi\n")]
    res = _run(
        prelude
        + f'SETUP_COMPLETE_MARKER="{_posix(persisted)}"\n'
        + f'QUERIED="{_posix(queried)}"\n'
        + f"REDIS_REPLY='{redis_reply}'\n"
        + f"REDIS_STATUS={redis_status}\n"
        + "einfo() { :; }\n"
        + 'command() { [ "$*" = "-v redis-cli" ]; }\n'
        + 'timeout() { printf x >> "$QUERIED"; printf "%s\\n" "$REDIS_REPLY"; return "$REDIS_STATUS"; }\n'
        + base_gate
        + zones_gate
        + 'printf "%s\\n" "$_ib_applied_mode" "$SETUP_MODE"\n',
        tmp_path,
    )
    assert res.returncode == 0, res.stderr
    expected_stage = "pre_admin" if setup_mode == "true" else "post_admin"
    assert res.stdout.splitlines() == [expected_stage, setup_mode]
    if marker:
        assert not queried.exists()
    else:
        assert queried.read_text(encoding="utf-8") == "xx"


def test_no_record_means_restart(tmp_path: Path) -> None:
    prelude, _ = _env(tmp_path)
    assert _needed(prelude, "", tmp_path).startswith("NEEDED:no applied-state")


def test_pre_admin_record_means_restart(tmp_path: Path) -> None:
    prelude, _ = _env(tmp_path)
    out = _needed(prelude, "iptables_base_record_applied pre_admin", tmp_path)
    assert out.startswith("NEEDED:") and "pre-admin" in out


def test_post_admin_record_with_same_inputs_skips(tmp_path: Path) -> None:
    prelude, _ = _env(tmp_path)
    assert _needed(prelude, "iptables_base_record_applied post_admin", tmp_path) == (
        "CURRENT"
    )


def test_changed_input_means_restart(tmp_path: Path) -> None:
    prelude, inp = _env(tmp_path)
    body = "iptables_base_record_applied post_admin\n" f'echo "A=2" > "{_posix(inp)}"\n'
    out = _needed(prelude, body, tmp_path)
    assert out.startswith("NEEDED:") and "changed" in out


def test_forget_drops_the_record(tmp_path: Path) -> None:
    prelude, _ = _env(tmp_path)
    body = "iptables_base_record_applied post_admin\niptables_base_forget_applied"
    assert _needed(prelude, body, tmp_path).startswith("NEEDED:no applied-state")


def _phase35_block() -> str:
    src = _RESTART.read_text(encoding="utf-8")
    m = re.search(
        r"^setup_done=0\n.*?^unset setup_signal[^\n]*\n", src, re.MULTILINE | re.DOTALL
    )
    assert m, "PHASE 3.5 block not found in gadnet-restart.sh (layout drifted?)"
    return m.group(0)


def _run_phase35(tmp_path: Path, record: str | None) -> tuple[str, str]:
    prelude, _ = _env(tmp_path)
    calls = tmp_path / "rc-calls"
    stub = tmp_path / "rc-service"
    stub.write_bytes(f'#!/bin/sh\necho "$*" >> "{_posix(calls)}"\n'.encode())
    stub.chmod(0o755)
    marker = tmp_path / ".setup-complete"
    marker.write_text("", encoding="utf-8")
    block = (
        _phase35_block()
        .replace("/sbin/rc-service", _posix(stub))
        .replace("/etc/gadnet/.setup-complete", _posix(marker))
        .replace("/opt/gadnet/scripts/lib/iptables-common.sh", _posix(_COMMON))
    )
    pre = prelude + f'LOG="{_posix(tmp_path)}/log"\nlog_msg() {{ echo "LOG: $*"; }}\n'
    if record:
        pre += f"iptables_base_record_applied {record}\n"
    res = _run(pre + block, tmp_path)
    assert res.returncode == 0, res.stderr
    rc_calls = calls.read_text(encoding="utf-8") if calls.exists() else ""
    return res.stdout, rc_calls


def test_restart_skips_iptables_base_when_post_admin_current(tmp_path: Path) -> None:
    out, rc_calls = _run_phase35(tmp_path, "post_admin")
    assert "iptables-base restart" not in rc_calls
    assert "not restarting it" in out


def test_restart_rebuilds_after_the_admin_transition(tmp_path: Path) -> None:
    out, rc_calls = _run_phase35(tmp_path, "pre_admin")
    assert "--nodeps iptables-base restart" in rc_calls
    assert "rebuild required" in out


def test_restart_rebuilds_when_no_record(tmp_path: Path) -> None:
    _, rc_calls = _run_phase35(tmp_path, None)
    assert "--nodeps iptables-base restart" in rc_calls


def test_iptables_base_writes_and_drops_the_record() -> None:
    text = _BASE.read_text(encoding="utf-8")
    start = text.index("_ib_start_nft() {")
    forget = text.index("iptables_base_forget_applied\n", start)
    nft_apply = text.index("FW_START_OK=1", start)
    record = text.index("iptables_base_record_applied", nft_apply)
    assert forget < nft_apply < record
