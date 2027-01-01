from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_sbom_cve_report_in_build import BASH, _path_without_grype, _write_exec

REPO_ROOT = Path(__file__).resolve().parents[2]
LIB = REPO_ROOT / "scripts" / "lib" / "find-grype.sh"
SCANNER = REPO_ROOT / "scripts" / "sbom_scan.sh"
GENERATOR = REPO_ROOT / "image" / "build-lib" / "sbom-generator.sh"

pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def _points_at(shell_output: str, expected: Path, tail: int = 3) -> bool:
    got = shell_output.strip().replace("\\", "/").rstrip("/").split("/")
    want = expected.as_posix().rstrip("/").split("/")
    return got[-tail:] == want[-tail:]


def _fake_grype(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / "grype"
    _write_exec(binary, "#!/bin/bash\nexit 0\n")
    return binary


def _clean_path(*prepend: str) -> str:
    kept = _path_without_grype(os.environ.get("PATH", ""))
    return os.pathsep.join([*prepend, kept]) if prepend else kept


def _ask(tmp_path: Path, **env_overrides: str) -> tuple[int, str]:
    empty = tmp_path / "empty-bin"
    empty.mkdir(exist_ok=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"SUDO_USER", "HOME", "USERPROFILE"}
    }
    env["PATH"] = _clean_path(empty.as_posix())
    env["HOME"] = (tmp_path / "nobody").as_posix()
    (tmp_path / "nobody").mkdir(exist_ok=True)
    env.update(env_overrides)

    assert BASH is not None
    proc = subprocess.run(  # noqa: S603
        [BASH, "-c", f"source '{LIB.as_posix()}'; gadnet_find_grype_dir"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip()


def test_nothing_anywhere_is_reported_as_missing(tmp_path: Path) -> None:
    if any(
        Path(d, "grype").exists()
        for d in ("/usr/local/bin", "/usr/bin", "/opt/grype/bin")
    ):
        pytest.skip("this host has grype in a system location the last rung finds")
    rc, out = _ask(tmp_path)
    assert rc == 1
    assert out == ""


def test_path_wins_when_grype_is_on_it(tmp_path: Path) -> None:
    on_path = tmp_path / "on-path"
    _fake_grype(on_path)
    rc, out = _ask(tmp_path, PATH=_clean_path(on_path.as_posix()))
    assert rc == 0
    assert _points_at(out, on_path, tail=1)


def test_the_install_sh_default_under_home_is_found(tmp_path: Path) -> None:
    home = tmp_path / "operator"
    _fake_grype(home / ".local" / "bin")
    rc, out = _ask(tmp_path, HOME=home.as_posix())
    assert rc == 0
    assert _points_at(out, home / ".local" / "bin")


@pytest.mark.skipif(
    sys.platform == "win32",
    reason=(
        "the fixture cannot express a drive-letter-free home, and getent's "
        "colon-separated output would split on 'C:'; the rung is sudo-only anyway"
    ),
)
def test_the_invoking_users_home_is_found_under_sudo(tmp_path: Path) -> None:
    operator_home = tmp_path / "home" / "operator"
    _fake_grype(operator_home / ".local" / "bin")
    fake_root = tmp_path / "root"
    fake_root.mkdir()

    getent_dir = tmp_path / "getent-bin"
    getent_dir.mkdir()
    _write_exec(
        getent_dir / "getent",
        "#!/bin/bash\n"
        'if [[ "$1" == "passwd" && "$2" == "operator" ]]; then\n'
        f'  echo "operator:x:1000:1000::{operator_home.as_posix()}:/bin/sh"\n'
        "  exit 0\n"
        "fi\n"
        "exit 2\n",
    )

    rc, out = _ask(
        tmp_path,
        HOME=fake_root.as_posix(),
        SUDO_USER="operator",
        PATH=_clean_path(getent_dir.as_posix()),
    )
    assert rc == 0, "a grype in the invoking user's home must be found under sudo"
    assert _points_at(out, operator_home / ".local" / "bin")


def test_put_grype_on_path_makes_a_bare_call_work(tmp_path: Path) -> None:
    home = tmp_path / "operator"
    _fake_grype(home / ".local" / "bin")
    empty = tmp_path / "empty-bin"
    empty.mkdir(exist_ok=True)

    env = {k: v for k, v in os.environ.items() if k not in {"SUDO_USER"}}
    env["HOME"] = home.as_posix()
    env["PATH"] = _clean_path(empty.as_posix())
    assert BASH is not None
    proc = subprocess.run(  # noqa: S603
        [
            BASH,
            "-c",
            f"source '{LIB.as_posix()}'; gadnet_put_grype_on_path && command -v grype",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "grype" in proc.stdout


def test_both_consumers_go_through_the_library() -> None:
    scanner = SCANNER.read_text(encoding="utf-8")
    assert "find-grype.sh" in scanner, "sbom_scan.sh must use the shared detection"
    generator = GENERATOR.read_text(encoding="utf-8")
    assert "find-grype.sh" in generator


def test_the_generator_delegates_and_agrees_with_the_library(tmp_path: Path) -> None:
    home = tmp_path / "operator"
    _fake_grype(home / ".local" / "bin")
    empty = tmp_path / "empty-bin"
    empty.mkdir(exist_ok=True)

    env = {k: v for k, v in os.environ.items() if k not in {"SUDO_USER"}}
    env["HOME"] = home.as_posix()
    env["PATH"] = _clean_path(empty.as_posix())
    env["PROJECT_ROOT"] = REPO_ROOT.as_posix()
    assert BASH is not None
    proc = subprocess.run(  # noqa: S603
        [
            BASH,
            "-c",
            "log(){ :; }; info(){ :; }; warn(){ :; }; "
            f"source '{GENERATOR.as_posix()}'; _sbom_detect_grype_dir",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert _points_at(proc.stdout, home / ".local" / "bin")
