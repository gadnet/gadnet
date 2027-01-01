from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
LIB = ROOT / "scripts/lib/runtime-permissions.sh"
pytestmark = pytest.mark.skipif(
    os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="requires Linux root to verify target numeric ownership",
)


def prepare(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/passwd").write_text("gadnet:x:23451:23452::/opt/gadnet:/bin/sh\n")
    return root


def repair(root: Path, no_chown: str = "0") -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; gadnet_repair_runtime_permissions "$2" "$3"',
            "test",
            str(LIB),
            str(root),
            no_chown,
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_repairs_both_log_paths_and_preserves_private_material(tmp_path: Path):
    root = prepare(tmp_path)
    for rel in ("var/log/gadnet", "var/lib/gadnet/logs"):
        directory = root / rel
        directory.mkdir(parents=True)
        log = directory / "startup.log"
        log.write_text("previous diagnostics\n")
        log.chmod(0o600)
    secret = root / "etc/zt-keys/master.key"
    secret.parent.mkdir(parents=True)
    secret.write_bytes(b"existing-key")
    secret.chmod(0o644)
    history = root / "var/lib/gadnet/history/ai-usage/dns-2026-12-24.enc"
    history.parent.mkdir(parents=True)
    history.write_bytes(b"existing-history")
    history.chmod(0o600)
    config = root / "etc/gadnet/config.env"
    config.parent.mkdir(parents=True)
    config.write_text("unchanged configuration\n")
    wifi = root / "etc/hostapd/hostapd.conf"
    wifi.parent.mkdir(parents=True)
    wifi.write_text("existing wifi config\n")
    wifi.chmod(0o666)
    cache = root / "var/cache/gadnet/pycache/opt/gadnet/main.pyc"
    cache.parent.mkdir(parents=True)
    cache.write_bytes(b"compiled cache")

    for _ in range(2):
        result = repair(root)
        assert result.returncode == 0, result.stderr
        for rel in ("var/log/gadnet", "var/lib/gadnet/logs"):
            directory = root / rel
            assert (directory.stat().st_uid, directory.stat().st_gid) == (23451, 23452)
            assert mode(directory) == 0o750
            log = directory / "startup.log"
            assert log.stat().st_uid == 23451
            assert mode(log) == 0o600
            assert log.read_text() == "previous diagnostics\n"
        assert (config.stat().st_uid, config.stat().st_gid, mode(config)) == (
            0,
            23452,
            0o640,
        )
        assert secret.read_bytes() == b"existing-key"
        assert mode(secret) == 0o640
        assert secret.stat().st_uid == 23451
        assert mode(secret.parent) == 0o750
        assert history.read_bytes() == b"existing-history"
        assert mode(history) == 0o660
        assert mode(history.parent) == 0o2770
        assert mode(wifi) == 0o600
        assert wifi.stat().st_uid == 0
        assert wifi.read_text() == "existing wifi config\n"
        assert cache.stat().st_uid == 23451
        assert cache.parent.stat().st_uid == 23451
        assert mode(root / "etc/gadnet") == 0o750
        assert (root / "etc/gadnet").stat().st_uid == 0
        assert mode(root / "var/lib/gadnet/encrypted") == 0o2770
        assert mode(root / "etc/dhcp/zones") == 0o755

    def as_app():
        os.chroot(root)
        os.chdir("/")
        os.setgid(23452)
        os.setuid(23451)

    pid = os.fork()
    if pid == 0:
        try:
            as_app()
            with open("/var/log/gadnet/startup.log", "a") as stream:
                stream.write("new startup\n")
            with open("/var/log/gadnet/http_access.log", "w") as stream:
                stream.write("access\n")
        except BaseException:
            os._exit(1)
        os._exit(0)
    assert os.waitpid(pid, 0)[1] == 0

    pid = os.fork()
    if pid == 0:
        try:
            os.chroot(root)
            os.chdir("/")
            os.setgroups([])
            os.setgid(23452)
            os.setuid(23453)
            assert Path("/etc/zt-keys/master.key").read_bytes() == b"existing-key"
            try:
                Path("/etc/zt-keys/should-fail").write_bytes(b"x")
            except PermissionError:
                pass
            else:
                os._exit(2)
            Path("/var/lib/gadnet/history/ai-usage/enforcer.enc").write_bytes(b"ok")
        except BaseException:
            os._exit(1)
        os._exit(0)
    assert os.waitpid(pid, 0)[1] == 0


@pytest.mark.parametrize(
    "relative", ["var/log", "var/log/gadnet", "etc/gadnet/config.env"]
)
def test_refuses_symlinks_without_touching_external_target(
    tmp_path: Path, relative: str
):
    root = prepare(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "private"
    target.write_bytes(b"secret")
    target.chmod(0o600)
    link = root / relative
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(target if relative.endswith(".env") else outside)
    assert repair(root).returncode != 0
    assert mode(target) == 0o600
    assert target.stat().st_uid == 0
    assert target.read_bytes() == b"secret"


def test_refuses_hardlinked_log(tmp_path: Path):
    root = prepare(tmp_path)
    outside = tmp_path / "private"
    outside.write_bytes(b"secret")
    outside.chmod(0o600)
    log = root / "var/log/gadnet/startup.log"
    log.parent.mkdir(parents=True)
    os.link(outside, log)
    assert repair(root).returncode != 0
    assert outside.stat().st_uid == 0
    assert mode(outside) == 0o600


def test_restored_ca_and_backup_keys_follow_provisioning_policy(tmp_path: Path):
    root = prepare(tmp_path)
    policies = {
        "etc/gadnet/ca/.keypass": (0o777, 0o640),
        "data/encrypted/backup-slhdsa-priv.pem": (0o555, 0o400),
        "data/encrypted/backup-slhdsa-pub.pem": (0o555, 0o444),
    }
    for relative, (old_mode, _) in policies.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"preserve-existing-material")
        path.chmod(old_mode)
        os.chown(path, 1000, 1000)

    for _ in range(2):
        result = repair(root)
        assert result.returncode == 0, result.stderr
        for relative, (_, expected_mode) in policies.items():
            path = root / relative
            assert (path.stat().st_uid, path.stat().st_gid, mode(path)) == (
                0,
                23452,
                expected_mode,
            )
            assert path.read_bytes() == b"preserve-existing-material"


@pytest.mark.parametrize(
    "relative",
    ["etc/gadnet/ca/.keypass", "data/encrypted/backup-slhdsa-priv.pem"],
)
def test_secret_metadata_repair_refuses_symlinks(tmp_path: Path, relative: str):
    root = prepare(tmp_path)
    outside = tmp_path / "private"
    outside.write_bytes(b"unchanged")
    outside.chmod(0o600)
    link = root / relative
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside)
    assert repair(root).returncode != 0
    assert mode(outside) == 0o600
    assert outside.read_bytes() == b"unchanged"


def test_no_chown_for_workstation_dry_ownership_mode(tmp_path: Path):
    root = prepare(tmp_path)
    assert repair(root, "1").returncode == 0
    assert (root / "var/log/gadnet").stat().st_uid == 0
    assert mode(root / "var/log/gadnet") == 0o750


def test_missing_account_is_not_silently_reported_as_repaired(tmp_path: Path):
    root = prepare(tmp_path)
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    assert repair(root).returncode != 0
    assert not (root / "var/log/gadnet").exists()


@pytest.mark.parametrize("custom", [False, True])
def test_restored_browser_installers_are_readable_and_refreshable(
    tmp_path: Path, custom
):
    root = prepare(tmp_path)
    apps_rel = "var/lib/gadnet/updates/client-apps"
    if custom:
        apps_rel = "var/lib/gadnet/updates/browser downloads"
        conf = root / "etc/gadnet/system.conf"
        conf.parent.mkdir(parents=True)
        conf.write_text(f'export CLIENT_APPS_DIR="/{apps_rel}"\n')
    apps = root / apps_rel
    installer = apps / "android/hash/browser.apk"
    installer.parent.mkdir(parents=True)
    installer.write_bytes(b"verified installer")
    index = apps / "index.json"
    index.write_text('{"android": []}')
    signature = installer.with_suffix(".apk.sig.json")
    signature.write_bytes(b"existing signature")
    for path in (index, installer, signature):
        path.chmod(0o600)
    protected = root / "var/lib/gadnet-update"
    protected.mkdir(mode=0o700)

    for _ in range(2):
        result = repair(root)
        assert result.returncode == 0, result.stderr
        for path in (index, installer, signature):
            assert (path.stat().st_uid, path.stat().st_gid, mode(path)) == (
                23451,
                23452,
                0o640,
            )
        assert mode(installer.parent) == 0o750
        assert installer.read_bytes() == b"verified installer"
        assert signature.read_bytes() == b"existing signature"
        assert protected.stat().st_uid == 0
        assert mode(protected) == 0o700

    pid = os.fork()
    if pid == 0:
        try:
            os.chroot(root)
            os.chdir("/")
            os.setgroups([])
            os.setgid(23452)
            os.setuid(23451)
            assert (
                Path("/" + apps_rel, "android/hash/browser.apk").read_bytes()
                == b"verified installer"
            )
            cache = Path("/" + apps_rel)
            (cache / "index.json.tmp").write_text("new index")
            (cache / "index.json.tmp").replace(cache / "index.json")
            (cache / "android/hash/browser.apk").unlink()
        except BaseException:
            os._exit(1)
        os._exit(0)
    assert os.waitpid(pid, 0)[1] == 0


@pytest.mark.parametrize("kind", ["directory_symlink", "file_symlink", "hardlink"])
def test_installer_repair_refuses_links(tmp_path: Path, kind):
    root = prepare(tmp_path)
    outside = tmp_path / "private"
    outside.write_bytes(b"secret")
    outside.chmod(0o600)
    apps = root / "var/lib/gadnet/updates/client-apps"
    apps.parent.mkdir(parents=True)
    if kind == "directory_symlink":
        apps.symlink_to(tmp_path, target_is_directory=True)
    else:
        apps.mkdir()
        if kind == "file_symlink":
            (apps / "index.json").symlink_to(outside)
        else:
            os.link(outside, apps / "index.json")
    assert repair(root).returncode != 0
    assert outside.stat().st_uid == 0
    assert mode(outside) == 0o600
    assert outside.read_bytes() == b"secret"


def test_installer_cache_cannot_overlap_root_update_store(tmp_path: Path):
    root = prepare(tmp_path)
    conf = root / "etc/gadnet/system.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text('export CLIENT_APPS_DIR="/var/lib/gadnet-update/installers"\n')
    protected = root / "var/lib/gadnet-update"
    protected.mkdir(parents=True, mode=0o700)
    assert repair(root).returncode != 0
    assert protected.stat().st_uid == 0
    assert mode(protected) == 0o700


@pytest.mark.parametrize(
    "relative", ["etc/gadnet/config.env", "etc/gadnet/system.conf"]
)
def test_correct_config_metadata_is_stable_but_drift_is_repaired(tmp_path, relative):
    root = prepare(tmp_path)
    config = root / relative
    config.parent.mkdir(parents=True)
    config.write_bytes(b"existing configuration\n")
    assert repair(root).returncode == 0
    expected = config.stat()
    assert repair(root).returncode == 0
    current = config.stat()
    assert current.st_ctime_ns == expected.st_ctime_ns
    assert current.st_mtime_ns == expected.st_mtime_ns
    assert current.st_ino == expected.st_ino
    assert config.read_bytes() == b"existing configuration\n"
    config.chmod(0o666)
    os.chown(config, 1000, 1000)
    assert repair(root).returncode == 0
    assert (config.stat().st_uid, config.stat().st_gid, mode(config)) == (
        0,
        23452,
        stat.S_IMODE(expected.st_mode),
    )
