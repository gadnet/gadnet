from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "image" / "build-lib" / "sd-flash.sh"
HELPER = REPO / "image" / "build-lib" / "wsl-flash-elevated.sh"

_PRELUDE = """
log() { echo "LOG $*" >&2; }
info() { echo "INFO $*" >&2; }
warn() { echo "WARN $*" >&2; }
error() { echo "ERROR $*" >&2; }
source image/build-lib/sd-flash.sh
"""

_NOT_ADMIN = """
IS_WSL=true
lsblk() { :; }
_find_powershell() { echo fakeps; }
_wsl_check_windows_admin() { return 1; }
wait_for_sd_card() { echo WAITED >&2; return 1; }
"""


def _bash() -> str:
    found = shutil.which("bash")
    if not found:
        pytest.skip("bash unavailable")
    return found


@pytest.fixture(scope="module", autouse=True)
def _require_script() -> None:
    if not SCRIPT.exists():
        pytest.skip("sd-flash.sh missing")


def _run(
    body: str, stdin: str = "", env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    fd, script = tempfile.mkstemp(suffix=".sh")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write((_PRELUDE + body).encode("utf-8"))
        result = subprocess.run(
            [_bash(), Path(script).as_posix()],
            input=stdin.encode("utf-8"),
            cwd=REPO,
            capture_output=True,
            timeout=30,
            env={**os.environ, **(env or {})},
        )
    finally:
        os.unlink(script)
    return subprocess.CompletedProcess(
        result.args,
        result.returncode,
        result.stdout.decode("utf-8", errors="replace"),
        result.stderr.decode("utf-8", errors="replace"),
    )


def test_not_elevated_skips_the_wait_and_offers_elevation() -> None:
    out = _run(_NOT_ADMIN + """
_wsl_relaunch_flash_elevated() { echo RELAUNCH >&2; return 0; }
rc=0; _detect_or_wait_sd_card || rc=$?
echo "rc=$rc target=[$SD_TARGET_DEVICE]"
""")
    assert (
        "WAITED" not in out.stderr
    ), "waiting cannot help when Windows refuses to attach the disk"
    assert out.stderr.count("RELAUNCH") == 1
    assert "rc=2 target=[]" in out.stdout


def test_declined_elevation_is_a_plain_failure() -> None:
    out = _run(_NOT_ADMIN + """
_wsl_relaunch_flash_elevated() { return 1; }
rc=0; _detect_or_wait_sd_card || rc=$?
echo "rc=$rc"
""")
    assert "rc=1" in out.stdout
    assert "WAITED" not in out.stderr


def test_no_instruction_text_leaks_into_the_device_string() -> None:
    out = _run(_NOT_ADMIN + """
rc=0; dev=$(detect_sd_card) || rc=$?
echo "rc=$rc dev=[$dev]"
""")
    assert "rc=3 dev=[]" in out.stdout


def test_no_card_at_all_still_waits_once() -> None:
    out = _run("""
IS_WSL=false
lsblk() { :; }
wait_for_sd_card() { echo WAITED >&2; return 1; }
rc=0; _detect_or_wait_sd_card || rc=$?
echo "rc=$rc"
""")
    assert out.stderr.count("WAITED") == 1
    assert "rc=1" in out.stdout


def test_wsl_mounted_disk_reaches_the_caller_and_passes_validation() -> None:
    out = _run("""
lsblk() { :; }
detect_sd_card() {
    _sd_flash_state_set WSL_MOUNTED_DISK 4
    _sd_flash_state_set WSL_MOUNTED_DEVICE /dev/sdz
    echo /dev/sdz
}
_detect_or_wait_sd_card
echo "target=$SD_TARGET_DEVICE disk=$WSL_MOUNTED_DISK auto=${SD_AUTO_SELECTED:-unset}"
_is_removable_device sdz && echo "sdz=accepted" || echo "sdz=rejected"
_is_removable_device sdy && echo "sdy=accepted" || echo "sdy=rejected"
""")
    assert "target=/dev/sdz disk=4 auto=unset" in out.stdout, out.stderr
    assert "sdz=accepted" in out.stdout
    assert (
        "sdy=rejected" in out.stdout
    ), "the exemption must cover only the disk we attached"


def test_single_lsblk_card_propagates_auto_selection() -> None:
    out = _run("""
lsblk() {
    case "$*" in
        *NAME,SIZE,TRAN,RM,MODEL*) echo "sdb 30G usb 1 Reader" ;;
        *"-b -o SIZE"*) echo 32212254720 ;;
        *) : ;;
    esac
}
_detect_or_wait_sd_card
echo "target=$SD_TARGET_DEVICE auto=${SD_AUTO_SELECTED:-unset}"
""")
    assert "target=/dev/sdb auto=true" in out.stdout, out.stderr


@pytest.mark.parametrize(
    ("unc", "expected"),
    [
        ("\\\\wsl.localhost\\Ubuntu-24.04\\", "Ubuntu-24.04"),
        ("\\\\wsl$\\Debian\\", "Debian"),
        ("C:\\", ""),
    ],
)
def test_distro_name_from_wslpath(unc: str, expected: str) -> None:
    out = _run(
        """
wslpath() { printf '%s\\r\\n' "$WSLPATH_OUT"; }
echo "name=[$(_wsl_distro_name)]"
""",
        env={"WSLPATH_OUT": unc},
    )
    assert f"name=[{expected}]" in out.stdout


_RELAUNCH = """
_find_powershell() { echo fakeps; }
PSLOG=$(mktemp); trap 'cat "$PSLOG"; rm -f "$PSLOG"' EXIT
fakeps() { echo "PSCALL $*" >> "$PSLOG"; return 0; }
wslpath() { printf '%s\\n' '\\\\wsl.localhost\\Ubuntu\\'; }
"""


def test_relaunch_without_a_terminal_only_prints_instructions() -> None:
    out = _run(_RELAUNCH + "rc=0; _wsl_relaunch_flash_elevated || rc=$?; echo rc=$rc")
    assert "PSCALL" not in out.stdout
    assert "rc=1" in out.stdout
    assert "sudo bash ../scripts/deployment/deploy.sh flash" in out.stderr


def test_relaunch_accepted_starts_an_elevated_wsl() -> None:
    out = _run(
        _RELAUNCH
        + "_stdin_is_tty() { return 0; }\nrc=0; _wsl_relaunch_flash_elevated || rc=$?; echo rc=$rc",
        stdin="\n",
    )
    assert "rc=0" in out.stdout, out.stderr
    call = next(line for line in out.stdout.splitlines() if line.startswith("PSCALL"))
    assert "-Verb RunAs" in call
    assert '-d "Ubuntu"' in call
    assert "--exec bash ./build-lib/wsl-flash-elevated.sh" in call


def test_relaunch_declined_does_not_elevate() -> None:
    out = _run(
        _RELAUNCH
        + "_stdin_is_tty() { return 0; }\nrc=0; _wsl_relaunch_flash_elevated || rc=$?; echo rc=$rc",
        stdin="n\n",
    )
    assert "PSCALL" not in out.stdout
    assert "rc=1" in out.stdout


def test_elevated_helper_exists_with_lf_endings() -> None:
    assert HELPER.exists(), "_wsl_relaunch_flash_elevated launches this file"
    assert b"\r" not in HELPER.read_bytes()


def _fake_interop(tmp_path: Path, *, writable_register: bool) -> dict[str, str]:
    binfmt = tmp_path / "binfmt_misc"
    binfmt.mkdir()
    register = binfmt / "register"
    register.write_text("")
    if not writable_register:
        register.chmod(0o444)
    ps = tmp_path / "fakeps.sh"
    ps.write_text(
        f'#!/bin/bash\ngrep -q WSLInterop "{register.as_posix()}" && echo ok\n',
        newline="\n",
    )
    ps.chmod(0o755)
    return {"BINFMT_MISC_DIR": binfmt.as_posix(), "FAKE_PS": ps.as_posix()}


_INTEROP_BODY = """
_find_powershell() { echo "bash $FAKE_PS"; }
_wsl_interop_works() {
    local out; out=$(bash "$FAKE_PS" | tr -d '\r'); [[ "$out" == "ok" ]]
}
rc=0; _wsl_ensure_interop || rc=$?
echo "rc=$rc"
"""


def test_missing_interop_is_registered_for_the_session(tmp_path: Path) -> None:
    env = _fake_interop(tmp_path, writable_register=True)
    out = _run(_INTEROP_BODY, env=env)
    assert "rc=0" in out.stdout, out.stderr
    assert (
        ":WSLInterop:M::MZ::/init:PF"
        in (tmp_path / "binfmt_misc" / "register").read_text()
    )


def test_unrepairable_interop_names_binfmt_not_elevation(tmp_path: Path) -> None:
    if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
        pytest.skip("read-only file mode is not enforced here")
    env = _fake_interop(tmp_path, writable_register=False)
    out = _run(_INTEROP_BODY, env=env)
    assert "rc=1" in out.stdout
    assert "WSLInterop" in out.stderr
    assert "/etc/binfmt.d/WSLInterop.conf" in out.stderr
    assert "not elevated" not in out.stderr
