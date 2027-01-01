from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DOAS_CONF = REPO / "scripts" / "deployment" / "doas.conf"
PRIV_LIB = REPO / "scripts" / "lib" / "privileged-tree.sh"
STAGE1_FINALIZE = (
    REPO / "router" / "system" / "first-boot" / "lib" / "stages" / "stage1-finalize.sh"
)
INITD_SYNC = REPO / "router" / "system" / "init.d" / "gadnet-initd-sync"

ROOT_OWNED_PREFIX = "/opt/gadnet/scripts/"


def _permit_paths() -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for number, line in enumerate(
        DOAS_CONF.read_text(encoding="utf-8").splitlines(), 1
    ):
        stripped = line.strip()
        if not stripped.startswith("permit"):
            continue
        for path in re.findall(r"/opt/gadnet\S*", stripped):
            found.append((number, path))
    return found


def test_every_opt_gadnet_permit_path_is_inside_the_root_owned_subtree() -> None:
    paths = _permit_paths()
    assert paths, "expected at least one permit referencing /opt/gadnet"
    offenders = [(n, p) for n, p in paths if not p.startswith(ROOT_OWNED_PREFIX)]
    assert not offenders, (
        "doas permits reference /opt/gadnet paths outside the root-owned "
        f"scripts/ subtree: {offenders}"
    )


def test_stage1_and_initd_sync_reassert_the_ownership() -> None:
    finalize = STAGE1_FINALIZE.read_text(encoding="utf-8")
    assert "harden_privileged_script_tree /opt/gadnet" in finalize
    reown = "find /opt/gadnet -not -user gadnet -exec chown -h gadnet:gadnet"
    assert reown in finalize
    assert finalize.index(reown) < finalize.index(
        "harden_privileged_script_tree /opt/gadnet"
    )
    sync = INITD_SYNC.read_text(encoding="utf-8")
    assert "chown -R 0:0 /opt/gadnet/scripts" in sync
    assert "chmod -R go-w /opt/gadnet/scripts" in sync


pytestmark_sh = pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None,
    reason="POSIX sh unavailable on this host",
)


@pytestmark_sh
def test_harden_privileged_script_tree_issues_the_right_commands(
    tmp_path: Path,
) -> None:
    home = tmp_path / "opt-gadnet"
    (home / "scripts").mkdir(parents=True)
    root_staging = tmp_path / "root-staging"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "argv.txt"
    for tool in ("chown", "chmod"):
        stub = bindir / tool
        stub.write_text(
            f'#!/bin/sh\nprintf "%s %s\\n" "{tool}" "$*" >> "{log.as_posix()}"\nexit 0\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)

    env = dict(os.environ)
    env["PATH"] = f"{bindir.as_posix()}{os.pathsep}{env.get('PATH', '')}"
    result = subprocess.run(
        [
            "sh",
            "-c",
            f". '{PRIV_LIB.as_posix()}'\n"
            f'harden_privileged_script_tree "{home.as_posix()}" "{root_staging.as_posix()}"; '
            "echo rc=$?",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        env=env,
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    argv = log.read_text(encoding="utf-8").splitlines()
    scripts = (home / "scripts").as_posix()
    assert f"chown -R 0:0 {scripts}" in argv
    assert f"chmod -R go-w {scripts}" in argv
    assert f"chown 0:0 {root_staging.as_posix()}" in argv
    assert f"chmod 0700 {root_staging.as_posix()}" in argv
    assert root_staging.is_dir()


@pytestmark_sh
def test_harden_privileged_script_tree_fails_without_a_scripts_tree(
    tmp_path: Path,
) -> None:
    result = subprocess.run(
        [
            "sh",
            "-c",
            f". '{PRIV_LIB.as_posix()}'\n"
            f'harden_privileged_script_tree "{(tmp_path / "nowhere").as_posix()}" '
            f'"{(tmp_path / "rs").as_posix()}"; echo rc=$?',
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert "rc=1" in result.stdout


@pytestmark_sh
def test_wireguard_launcher_checks_permissions_before_starting_python(tmp_path: Path):
    repo = PRIV_LIB.parents[2]
    home = tmp_path / "gadnet"
    scripts = home / "scripts"
    lib = scripts / "lib"
    network = scripts / "network"
    api = home / "api"
    venv = home / "venv"
    for path in (lib, network, api, venv / "bin", venv / "lib"):
        path.mkdir(parents=True)
    shutil.copyfile(repo / "scripts/lib/update-state.sh", lib / "update-state.sh")
    (api / "__init__.py").touch()
    (venv / "pyvenv.cfg").touch()
    (network / "wireguard-helper.py").touch()
    interpreter = venv / "bin/python3"
    interpreter.write_text("#!/bin/sh\nprintf '%s\\n' started\n", encoding="utf-8")
    interpreter.chmod(0o755)
    launcher = (repo / "router/scripts/network/wireguard-launch.sh").read_text(
        encoding="utf-8"
    )
    launcher = launcher.replace("/opt/gadnet", home.as_posix())
    cache = home / "python-cache"
    launcher = launcher.replace("/run/gadnet-wireguard-pycache", cache.as_posix())

    def run():
        return subprocess.run(
            ["sh", "-c", launcher],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    safe = run()
    assert safe.returncode == 0 and safe.stdout.strip() == "started", safe.stderr
    assert cache.stat().st_mode & 0o777 == 0o700
    for path in (api, venv, venv / "lib", interpreter, cache):
        mode = path.stat().st_mode
        path.chmod(mode | 0o020)
        refused = run()
        assert refused.returncode != 0 and not refused.stdout
        assert "WireGuard refused an untrusted" in refused.stderr
        path.chmod(mode)
