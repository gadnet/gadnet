from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _ROOT / "tools/router-recovery/sd-reflash-keep-data.sh"
_TOOL = _ROOT / "scripts" / "lib" / "apkovl_migrate.py"

_spec = importlib.util.spec_from_file_location("apkovl_migrate_for_sh", _TOOL)
assert _spec and _spec.loader
mig = importlib.util.module_from_spec(_spec)
sys.modules["apkovl_migrate_for_sh"] = mig
_spec.loader.exec_module(mig)

_bash = shutil.which("bash") or ""
_py3 = shutil.which("python3")
_POSIX = bool(_bash and _py3 and Path("/proc/self/fd").is_dir())


_LIB = _ROOT / "image" / "build-lib" / "sd-reflash-lib.sh"
_RESTORE_LIB = _ROOT / "scripts" / "lib" / "card-restore.sh"
_DEPLOY = _ROOT / "scripts" / "deployment" / "deploy.sh"
_BUILD = _ROOT / "image" / "build-alpine-image.sh"


def test_script_is_lf_and_strict():
    src = _SCRIPT.read_text(encoding="utf-8")
    lib = _LIB.read_text(encoding="utf-8")
    assert "\r" not in src and "\r" not in lib
    assert src.startswith("#!/bin/bash")
    assert "set -euo pipefail" in src
    for cmd in ("harvest)", "restore)", "expand)", "all)"):
        assert cmd in src
    assert 'source "$PROJECT_ROOT/image/build-lib/environment.sh"' in src
    assert "detect_environment" in src
    assert "WINDISK:*) die" in src
    assert 'WINDISK:*) error "keep mode needs the card as a Linux block device' in lib
    assert lib.count("the harvest in $work is intact") >= 2
    assert "set -e" not in lib


def test_overlay_is_never_signed_with_a_key_the_old_card_did_not_have():
    lib = _RESTORE_LIB.read_text(encoding="utf-8")
    assert 'key="$work/root-extras/data/encrypted/backup-slhdsa-priv.pem"' in lib
    assert "OVERLAY_SIG_ENFORCE=warn" in lib


def test_flash_entry_points_offer_the_update_choice():
    for path in (_DEPLOY, _BUILD):
        src = path.read_text(encoding="utf-8")
        assert "sd-reflash-lib.sh" in src, path.name
        assert "reflash_choose_mode" in src, path.name
        assert "reflash_flash_keep" in src, path.name
    deploy = _DEPLOY.read_text(encoding="utf-8")
    assert "--keep)  export GADNET_FLASH_MODE=keep" in deploy
    assert "--clean) export GADNET_FLASH_MODE=clean" in deploy
    lib = _LIB.read_text(encoding="utf-8")
    assert "no terminal to ask on - flashing CLEAN" in lib
    assert "[1] Clean system" in lib and "[2] Update" in lib


def _old_card(tmp_path: Path):
    boot = tmp_path / "old-boot"
    boot.mkdir()
    (boot / ".gadnet-provisioned").write_text("")
    (boot / "gadnet").mkdir()
    (boot / "gadnet/apkovl-pubkey.slhdsa.pem").write_text("PUB")
    root = tmp_path / "old-root"
    files = {
        "etc/hostname": "gadnet.lan\n",
        "etc/machine-id": "0123456789abcdef0123456789abcdef\n",
        "etc/passwd": "gadnet:x:100:101::/opt/gadnet:/bin/sh\n",
        "etc/apk/protected_paths.d/lbu.list": "+etc/gadnet\n+var/lib/redis\n+opt/gadnet\n-etc/gadnet/ca/.keypass\n",
        "etc/gadnet/system.conf": 'export GADNET_VERSION="0.1.23"\nexport GADNET_FRONTEND_VERSION="0.1.23"\nexport ROUTER_IP="10.0.0.1"\n',
        "etc/gadnet/.first-boot-completed": "",
        "etc/gadnet/ca/.keypass": "pass",
        "var/lib/redis/gadnet.rdb": "RDB",
        "opt/gadnet/api/main.py": "old",
    }
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data)
    with tarfile.open(boot / "gadnet.lan.apkovl.tar.gz", "w:gz") as tf:
        for rel in (
            "etc/hostname",
            "etc/machine-id",
            "etc/passwd",
            "etc/apk/protected_paths.d/lbu.list",
            "etc/gadnet/system.conf",
            "etc/gadnet/.first-boot-completed",
        ):
            tf.add(root / rel, arcname=rel)
    return boot, root


def _new_card(tmp_path: Path):
    boot = tmp_path / "new-boot"
    boot.mkdir()
    root = tmp_path / "new-root"
    (root / "opt/gadnet/config").mkdir(parents=True)
    (root / "opt/gadnet/config/system.conf").write_text(
        'export GADNET_VERSION="0.1.24"\nexport GADNET_FRONTEND_VERSION="0.1.24"\nexport ROUTER_IP="192.168.1.1"\nexport NEW_KEY="1"\n'
    )
    (root / "opt/gadnet/api").mkdir(parents=True)
    (root / "opt/gadnet/api/main.py").write_text("new")
    scripts = root / "opt/gadnet/scripts/lib"
    scripts.mkdir(parents=True)
    (scripts / "update-state.sh").write_text("# image update helper\n")
    source = root / "opt/gadnet/scripts/deployment/init.d"
    shutil.copytree(_ROOT / "router/system/init.d", source)
    first_boot = source.parent / "first-boot"
    first_boot.mkdir()
    for name in ("first-boot-stage1.sh", "first-boot-stage2.sh"):
        (first_boot / name).write_text("#!/bin/bash\n# new image stage\n")
    initd = root / "etc/init.d"
    initd.mkdir(parents=True)
    for names in mig.RESTORE_RUNLEVELS.values():
        for name in names:
            if not (source / name).is_file():
                (initd / name).write_text("#!/sbin/openrc-run\n# package service\n")
    return boot, root


@pytest.mark.skipif(not _POSIX, reason="needs bash, python3 and /proc")
def test_directory_mode_restores_the_configuration_onto_the_new_image(tmp_path: Path):
    old_boot, old_root = _old_card(tmp_path)
    new_boot, new_root = _new_card(tmp_path)
    work = tmp_path / "work"
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "PYTHON": _py3 or "python3"}

    r = subprocess.run(
        [
            _bash,
            str(_SCRIPT),
            "harvest",
            "--boot-dir",
            str(old_boot),
            "--root-dir",
            str(old_root),
            "--work",
            str(work),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert (work / "state.tar").exists()
    assert (
        work / "boot/gadnet.lan.apkovl.tar.gz"
    ).exists(), "the old overlay is kept as a fallback"

    r = subprocess.run(
        [
            _bash,
            str(_SCRIPT),
            "restore",
            "--boot-dir",
            str(new_boot),
            "--root-dir",
            str(new_root),
            "--work",
            str(work),
            "--no-chown",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    overlay = new_boot / "gadnet.lan.apkovl.tar.gz"
    assert overlay.exists()
    assert (new_boot / ".gadnet-provisioned").exists()
    assert (new_boot / "gadnet/apkovl-pubkey.slhdsa.pem").read_text() == "PUB"
    assert (new_root / "etc/gadnet/ca/.keypass").read_text() == "pass"
    assert not overlay.with_name(overlay.name + ".slhdsa.sig").exists()
    assert "NOT signed" in r.stderr
    with tarfile.open(overlay, "r:gz") as tf:
        names = {m.name for m in tf.getmembers()}
        conf = tf.extractfile("etc/gadnet/system.conf").read().decode()
    assert 'export GADNET_VERSION="0.1.24"' in conf
    assert 'export ROUTER_IP="10.0.0.1"' in conf
    assert 'export NEW_KEY="1"' in conf
    assert "var/lib/redis/gadnet.rdb" in names
    assert not any(n.startswith("opt/gadnet") for n in names)
    assert (new_root / "opt/gadnet/api/main.py").read_text() == "new"
    assert (new_root / "etc/gadnet/.first-boot-completed").exists()
    assert (
        'export GADNET_VERSION="0.1.24"'
        in (new_root / "etc/gadnet/system.conf").read_text()
    )
    assert (new_root / "var/lib/redis/gadnet.rdb").read_text() == "RDB"
    report = json.loads((work / "migrate.json").read_text())
    assert report["system_conf_keys_appended"] == ["NEW_KEY"]


def test_usage_lists_every_command():
    src = _SCRIPT.read_text(encoding="utf-8")
    header = src.split("set -euo pipefail", 1)[0]
    for cmd in (
        "all <image.img.gz>",
        "harvest --device",
        "restore --device",
        "expand  --device",
        "--boot-dir B --root-dir R",
    ):
        assert cmd in header, cmd
    assert "delete it when the router is" in header


def test_detection_never_writes_to_the_card():
    src = (_ROOT / "image" / "build-lib" / "sd-flash.sh").read_text(encoding="utf-8")
    detection = src[: src.index("_windisk_flash_image() {")]
    assert "_wsl_mount_physical_disk() {" in detection
    assert "Clear-Disk -Number" not in detection
    assert "Initialize-Disk -Number" not in detection
    assert "Format-Volume" not in detection
    writer = src[src.index("_windisk_flash_image() {") :]
    assert "Clear-Disk -Number" in writer
    src = detection
    assert "Initialize-Disk" not in src
    assert "Format-Volume" not in src
    assert (_ROOT / "tools/router-recovery/windows/restore-gadnet-mbr.ps1").exists()


def test_stage1_paths_are_recreated_for_dnsmasq(tmp_path: Path) -> None:
    if os.name == "nt" or shutil.which("bash") is None:
        pytest.skip("needs bash")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "group").write_text("dnsmasq:x:102:dnsmasq\n", encoding="utf-8")
    lib = Path(__file__).resolve().parents[3] / "image/build-lib/sd-reflash-lib.sh"
    script = (
        "info() { :; }; warn() { :; }; log() { :; }; error() { :; }\n"
        f'source "{lib}"\n'
        f'_reflash_stage1_paths "{root}" 1\n'
    )
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    leases = root / "var/lib/dhcp/dhcpd.leases"
    assert leases.is_file() and oct(leases.stat().st_mode & 0o777) == "0o660"
    assert (root / "var/lib/dhcp/dhcpd-gadnet-setup.leases").is_file()
    assert (root / "etc/dnsmasq.d").is_dir() and (root / "etc/dhcp-hosts").is_file()


@pytest.mark.skipif(not _POSIX, reason="needs bash")
@pytest.mark.parametrize("expand_rc", [0, 1])
def test_workstation_keep_path_expands_before_restore(tmp_path: Path, expand_rc: int):
    command = f"""
source "{_LIB}"
reflash_mount_card() {{ echo "mount:$2"; REFLASH_BOOT_DIR=/unused/boot; REFLASH_ROOT_DIR=/unused/root; }}
reflash_harvest() {{ echo harvest; }}
reflash_umount_card() {{ echo unmount; }}
flash_image() {{ echo flash; }}
verify_flash() {{ echo verify; }}
reflash_expand() {{ echo expand; return {expand_rc}; }}
reflash_restore() {{ echo restore; }}
reflash_flash_keep unused.img /dev/test-card "{tmp_path}/work"
"""
    result = subprocess.run([_bash, "-c", command], capture_output=True, text=True)
    lines = result.stdout.splitlines()
    assert result.returncode == expand_rc, result.stdout + result.stderr
    assert lines.index("verify") < lines.index("expand")
    if expand_rc == 0:
        assert lines.index("expand") < lines.index("mount:rw") < lines.index("restore")
    else:
        assert "restore" not in lines and "mount:rw" not in lines
