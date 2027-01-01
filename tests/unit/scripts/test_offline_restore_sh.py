from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _ROOT / "scripts" / "lib" / "offline-restore.sh"
_OVERLAY_CHECK = _ROOT / "router" / "system" / "init.d" / "overlay-check"
_FIRST_BOOT = _ROOT / "router" / "system" / "init.d" / "first-boot"

_spec = importlib.util.spec_from_file_location(
    "reflash_fixtures", Path(__file__).with_name("test_sd_reflash_keep_data.py")
)
_fx = importlib.util.module_from_spec(_spec)
sys.modules["reflash_fixtures"] = _fx
_spec.loader.exec_module(_fx)

_bash = shutil.which("bash")
_py3 = shutil.which("python3")
_POSIX = bool(
    _bash
    and _py3
    and Path("/proc").is_dir()
    and sys.platform != "win32"
    and os.geteuid() == 0
)
posix_only = pytest.mark.skipif(
    not _POSIX, reason="needs bash, python3, /proc and root for restored ownership"
)

_ENV = {"PATH": "/usr/bin:/bin:/usr/local/bin:/usr/sbin:/sbin"}
_RESTORED = 3
_GENERAL = "var/lib/gadnet/encrypted/general"
_EVENT = "security_event_96178463-423f-472a-84d2-8d7648b48494.enc"
_LOG = "var/lib/gadnet/logs/audit.log"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _add(tf: tarfile.TarFile, name: str, data: bytes | None, mode: int) -> None:
    ti = tarfile.TarInfo(name)
    ti.mode = mode
    if data is None:
        ti.type = tarfile.DIRTYPE
        tf.addfile(ti)
    else:
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))


def _prepared_card(
    tmp_path: Path,
    *,
    corrupt: bool = False,
    firewall: str = "iptables",
    factory: str | None = "iptables",
):
    old_boot, old_root = _fx._old_card(tmp_path)
    new_boot, new_root = _fx._new_card(tmp_path)
    overlay = new_boot / "gadnet-offline-overlay.tgz"
    with tarfile.open(
        old_boot / "gadnet.lan.apkovl.tar.gz", "r:gz"
    ) as src, tarfile.open(overlay, "w:gz") as dst:
        _add(dst, "etc/gadnet", None, 0o750)
        for ti in src:
            data = src.extractfile(ti).read() if ti.isfile() else None
            if ti.name == "etc/gadnet/system.conf":
                data += (
                    f'export FIREWALL_BACKEND="{firewall}"\n'
                    'export IFACE_HOTPLUG_MODE="off"\n'
                ).encode()
                ti.size = len(data)
            dst.addfile(ti, io.BytesIO(data) if data is not None else None)
        if factory is not None:
            _add(
                dst,
                "opt/gadnet/config/system.conf.factory",
                f'export FIREWALL_BACKEND="{factory}"\n'.encode(),
                0o644,
            )
        _add(dst, "etc/machine-id", b"0123456789abcdef\n", 0o444)
        _add(dst, _GENERAL, None, 0o700)
        _add(dst, f"{_GENERAL}/{_EVENT}", b"prior audit event", 0o600)
        _add(dst, f"{_GENERAL}/router_history_1728950400.enc", b"prior sample", 0o600)
        _add(dst, f"{_GENERAL}/audit_chain_head.enc", b"chain head", 0o600)
        _add(dst, f"{_GENERAL}/security_event_settings.enc", b"settings", 0o600)
        _add(dst, _LOG, b"prior log", 0o600)
    extras = new_boot / "gadnet-offline-extras.tar"
    with tarfile.open(extras, "w") as tf:
        for rel in (".gadnet-provisioned", "gadnet/apkovl-pubkey.slhdsa.pem"):
            tf.add(old_boot / rel, arcname=f"boot/{rel}")
        for d in ("root", "root/etc", "root/etc/gadnet", "root/etc/gadnet/ca"):
            _add(tf, d, None, 0o755)
        _add(tf, "root/etc/gadnet/ca/.keypass", b"pass", 0o600)
        _add(tf, "root/data", None, 0o755)
        _add(tf, "root/data/encrypted", None, 0o700)
        _add(tf, "root/data/encrypted/mlkem", None, 0o700)
        _add(tf, "root/data/encrypted/mlkem/x3dh-identity.key", b"KEM", 0o640)
        for d in ("root/var", "root/var/lib", "root/var/lib/gadnet"):
            _add(tf, d, None, 0o755)
        _add(tf, "root/var/lib/gadnet/history", None, 0o750)
        _add(tf, "root/var/lib/gadnet/history/ai-usage", None, 0o750)
        _add(tf, "root/var/lib/gadnet/history/ai-usage/d.jsonl", b"{}\n", 0o640)
        _add(tf, "root/var/lib/dhcp", None, 0o755)
        _add(tf, "root/var/lib/dhcp/dhcpd.leases", b"1 aa:bb 10.0.0.9 x *\n", 0o660)
    files = {
        "gadnet-offline-overlay.tgz": _sha(overlay),
        "gadnet-offline-extras.tar": "0" * 64 if corrupt else _sha(extras),
    }
    (new_boot / "gadnet-offline.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "router": {
                    "hostname": "gadnet.lan",
                    "version": "0.1.23",
                    "overlay": "gadnet.lan.apkovl.tar.gz",
                },
                "image": {"version": "0.1.24"},
                "files": files,
            }
        )
    )
    (new_boot / "gadnet-offline-ready.json").write_text(
        json.dumps(
            {"schema": 1, "handoff_sha256": _sha(new_boot / "gadnet-offline.json")}
        )
    )
    return new_boot, new_root


_HANDOFF = (
    "gadnet-offline.json",
    "gadnet-offline-overlay.tgz",
    "gadnet-offline-extras.tar",
    "gadnet-offline-ready.json",
)


def _run(
    boot: Path,
    root: Path,
    tmp_path: Path,
    nft: str = "1",
    *,
    expand_result: int | None = None,
) -> subprocess.CompletedProcess:
    assert _bash is not None
    staging = tmp_path / "run"
    staging.mkdir(exist_ok=True)
    env = dict(
        _ENV,
        GADNET_OFFLINE_BOOT_DIR=str(boot),
        GADNET_OFFLINE_ROOT_DIR=str(root),
        GADNET_OFFLINE_NO_EXPAND="1",
        GADNET_OFFLINE_NO_REBOOT="1",
        GADNET_OFFLINE_STAGING=str(staging),
        GADNET_OFFLINE_NFT_CAPABLE=nft,
    )
    command = [_bash, str(_SCRIPT), "run"]
    if expand_result is not None:
        env.pop("GADNET_OFFLINE_NO_EXPAND")
        env["GADNET_TEST_EXPAND_RC"] = str(expand_result)
        env["GADNET_TEST_EXPAND_CALLED"] = str(tmp_path / "expand-called")
        command = [
            _bash,
            "-c",
            '. "$1"; offline_expand() { '
            '[ ! -e "$GADNET_OFFLINE_ROOT_DIR/etc/gadnet/.first-boot-completed" ] || return 88; '
            ': > "$GADNET_TEST_EXPAND_CALLED"; return "$GADNET_TEST_EXPAND_RC"; '
            "}; offline_restore_main",
            "test",
            str(_SCRIPT),
        ]
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )


def _log(boot: Path) -> str:
    logs = sorted((boot / ".gadnet-logs").glob("offline-restore-*.txt"))
    assert logs, "no restore log on the boot partition"
    return logs[-1].read_text()


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def _conf(root: Path) -> str:
    return (root / "etc/gadnet/system.conf").read_text()


@posix_only
def test_expands_before_merging_saved_configuration(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    result = _run(boot, root, tmp_path, expand_result=0)
    log = _log(boot)
    assert result.returncode == _RESTORED, result.stdout + result.stderr + log
    assert (tmp_path / "expand-called").exists()
    assert log.index("expanded before configuration restore") < log.index(
        "Restoring the configuration"
    )
    assert (root / "etc/gadnet/.first-boot-completed").exists()
    assert not any((boot / name).exists() for name in _HANDOFF)


@posix_only
def test_expansion_failure_keeps_handoff_without_merging(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    result = _run(boot, root, tmp_path, expand_result=1)
    assert result.returncode == 1
    assert (tmp_path / "expand-called").exists()
    assert "root partition expansion failed" in _log(boot)
    assert "RESTORE FAILED" in _log(boot)
    assert not (root / "etc/gadnet/.first-boot-completed").exists()
    assert not list((tmp_path / "run").iterdir())
    assert all((boot / name).exists() for name in _HANDOFF)


@posix_only
def test_corrupt_handoff_is_rejected_before_expanding(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path, corrupt=True)
    result = _run(boot, root, tmp_path, expand_result=0)
    assert result.returncode == 1
    assert "checksum mismatch" in _log(boot)
    assert not (tmp_path / "expand-called").exists()
    assert all((boot / name).exists() for name in _HANDOFF)


@posix_only
def test_manifest_tampering_is_rejected_before_expanding(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    with (boot / "gadnet-offline.json").open("a") as manifest:
        manifest.write("\n")
    result = _run(boot, root, tmp_path, expand_result=0)
    assert result.returncode == 1
    assert "manifest is incomplete or its checksum" in _log(boot)
    assert not (tmp_path / "expand-called").exists()
    assert all((boot / name).exists() for name in _HANDOFF)


@posix_only
def test_missing_service_does_not_discard_saved_configuration(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    (root / "etc/init.d/dnsmasq").unlink()
    result = _run(boot, root, tmp_path)
    assert result.returncode == 1
    assert "could not restore Stage 1/2 services" in _log(boot)
    assert all((boot / name).exists() for name in _HANDOFF)


@posix_only
def test_restores_the_configuration_and_removes_the_handoff(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    apps = root / "var/lib/gadnet/updates/client-apps"
    apk = apps / "android/hash/browser.apk"
    apk.parent.mkdir(parents=True)
    apk.write_bytes(b"image installer")
    (apps / "index.json").write_text('{"android": []}')
    apk.chmod(0o640)
    (root / "opt/gadnet/api/main.py").chmod(0o777)
    r = _run(boot, root, tmp_path)
    log = _log(boot)
    assert r.returncode == _RESTORED, r.stdout + r.stderr + log
    assert "restore complete" in log
    assert (boot / "gadnet.lan.apkovl.tar.gz").exists()
    assert (boot / ".gadnet-provisioned").exists()
    assert (root / "etc/gadnet/.first-boot-completed").exists()
    assert (root / "etc/gadnet/ca/.keypass").read_text() == "pass"
    assert (root / "etc/machine-id").read_text() == "0123456789abcdef\n"
    assert not (root / "var/lib/redis/gadnet.rdb").exists()
    conf = _conf(root)
    assert (
        'export GADNET_VERSION="0.1.24"' in conf
        and 'export ROUTER_IP="10.0.0.1"' in conf
    )
    assert (root / "opt/gadnet/api/main.py").read_text() == "new"
    assert (root / "opt/gadnet/api/main.py").stat().st_uid == 0
    assert _mode(root / "opt/gadnet/api/main.py") & 0o022 == 0
    assert (root / "opt/gadnet").stat().st_uid == 0
    script = root / "opt/gadnet/scripts/lib/update-state.sh"
    assert script.stat().st_uid == 0
    assert _mode(script) & 0o022 == 0
    assert (root / "var/lib/gadnet-update").stat().st_uid == 0
    assert _mode(root / "var/lib/gadnet-update") == 0o700
    for rel in ("var/log/gadnet", "var/lib/gadnet/logs", "var/lib/gadnet/backups"):
        directory = root / rel
        assert (directory.stat().st_uid, directory.stat().st_gid) == (100, 101)
        assert _mode(directory) == 0o750
    assert (root / "etc/gadnet").stat().st_uid == 0
    assert _mode(root / "etc/gadnet") == 0o750
    assert _mode(root / "var/lib/gadnet/encrypted") == 0o700
    assert (apps.stat().st_uid, apps.stat().st_gid, _mode(apps)) == (100, 101, 0o750)
    for path in (apk, apps / "index.json"):
        assert (path.stat().st_uid, path.stat().st_gid, _mode(path)) == (
            100,
            101,
            0o640,
        )
    assert apk.read_bytes() == b"image installer"
    for name in _HANDOFF:
        assert not (boot / name).exists(), name
    (pending,) = (tmp_path / "run").iterdir()
    assert pending.match("pending-*.tgz") and _mode(pending) == 0o600


@posix_only
def test_history_recovery_resumes_and_preserves_live_files(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    assert _run(boot, root, tmp_path).returncode == _RESTORED
    staging = tmp_path / "run"
    (pending,) = staging.glob("pending-*.tgz")
    general = root / _GENERAL
    history = general / "router_history_1728950400.enc"
    assert (general / "audit_chain_head.enc").read_bytes() == b"chain head"
    assert (general / "security_event_settings.enc").read_bytes() == b"settings"
    assert not history.exists() and not (general / _EVENT).exists()
    assert not (root / _LOG).exists()
    with tarfile.open(boot / "gadnet.lan.apkovl.tar.gz") as overlay:
        assert f"{_GENERAL}/{_EVENT}" not in overlay.getnames()

    def recover():
        return subprocess.run(
            [_bash, str(_SCRIPT), "recover"],
            env=dict(
                _ENV,
                GADNET_OFFLINE_ROOT_DIR=str(root),
                GADNET_OFFLINE_STAGING=str(staging),
            ),
            capture_output=True,
            text=True,
            timeout=30,
        )

    saved_overlay = pending.read_bytes()
    pending.write_bytes(saved_overlay + b"corruption")
    assert recover().returncode != 0
    assert "checksum mismatch" in (staging / "recovery.log").read_text()
    pending.write_bytes(saved_overlay)

    saved_general = general.with_name("general-saved")
    general.rename(saved_general)
    general.symlink_to(tmp_path, target_is_directory=True)
    assert recover().returncode != 0
    assert pending.is_file()
    assert not (tmp_path / _EVENT).exists()
    general.unlink()
    saved_general.rename(general)

    history.write_bytes(b"fresh sample")
    (root / _LOG).write_bytes(b"fresh log")
    resumed = recover()
    assert resumed.returncode == 0, (staging / "recovery.log").read_text()
    assert not pending.exists()
    assert history.read_bytes() == b"fresh sample"
    assert (root / _LOG).read_bytes() == b"fresh log"
    assert (general / _EVENT).read_bytes() == b"prior audit event"
    restored = (general / _EVENT).stat()
    owner = general.stat()
    assert (restored.st_uid, restored.st_gid) == (owner.st_uid, owner.st_gid)
    assert stat.S_IMODE(restored.st_mode) == 0o600
    (archived,) = staging.glob("recovered-*.tar")
    with tarfile.open(archived) as archive:
        assert archive.extractfile(_LOG).read() == b"prior log"


@posix_only
def test_keys_and_data_outside_the_overlay_keep_their_modes(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    r = _run(boot, root, tmp_path)
    assert r.returncode == _RESTORED, r.stdout + r.stderr + _log(boot)
    expected = {
        "data/encrypted": 0o700,
        "data/encrypted/mlkem": 0o700,
        "data/encrypted/mlkem/x3dh-identity.key": 0o640,
        "var/lib/gadnet/history": 0o750,
        "var/lib/gadnet/history/ai-usage": 0o750,
        "var/lib/gadnet/history/ai-usage/d.jsonl": 0o640,
        "var/lib/dhcp/dhcpd.leases": 0o660,
        "etc/gadnet/ca/.keypass": 0o640,
    }
    for rel, mode in expected.items():
        assert _mode(root / rel) == mode, (rel, oct(_mode(root / rel)))
    passphrase = root / "etc/gadnet/ca/.keypass"
    assert (passphrase.stat().st_uid, passphrase.stat().st_gid) == (0, 101)
    assert (root / "data/encrypted/mlkem/x3dh-identity.key").read_bytes() == b"KEM"
    assert (root / "var/lib/dhcp/dhcpd.leases").read_text().startswith("1 aa:bb")
    assert _mode(root / "etc/gadnet") == 0o750


@posix_only
def test_the_image_default_firewall_moves_to_nftables(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path, firewall="iptables", factory="iptables")
    assert _run(boot, root, tmp_path).returncode == _RESTORED
    conf = _conf(root)
    assert 'FIREWALL_BACKEND="nftables"' in conf
    assert 'FIREWALL_BACKEND="iptables"' not in conf
    assert 'IFACE_HOTPLUG_MODE="rescan"' in conf


@posix_only
def test_an_operator_choice_of_iptables_is_kept(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path, firewall="iptables", factory="nftables")
    assert _run(boot, root, tmp_path).returncode == _RESTORED
    assert 'FIREWALL_BACKEND="iptables"' in _conf(root)


@posix_only
def test_no_nftables_switch_on_an_image_that_cannot_run_it(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path, firewall="iptables", factory="iptables")
    r = _run(boot, root, tmp_path, nft="0")
    assert r.returncode == _RESTORED
    assert 'FIREWALL_BACKEND="iptables"' in _conf(root)
    assert "cannot run nftables" in _log(boot)


@posix_only
def test_a_damaged_harvest_is_not_restored_and_never_resets(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path, corrupt=True)
    r = _run(boot, root, tmp_path)
    assert r.returncode == 1
    log = _log(boot)
    assert "checksum mismatch" in log and "RESTORE FAILED" in log
    for name in _HANDOFF:
        assert (boot / name).exists(), name
    assert (boot / ".gadnet-provisioned").exists()
    assert not (root / "etc/gadnet/.first-boot-completed").exists()


@posix_only
def test_boot_key_copy_failure_keeps_the_handoff(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    (boot / "gadnet").write_text("blocks the verifier directory")
    result = _run(boot, root, tmp_path)
    assert result.returncode == 1
    log = _log(boot)
    assert "could not restore boot extras" in log
    assert "RESTORE FAILED" in log
    for name in _HANDOFF:
        assert (boot / name).exists(), name


@posix_only
def test_failed_runtime_permissions_keeps_the_handoff(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    (root / "var/log").mkdir(parents=True)
    (root / "var/log/gadnet").write_text("blocks runtime directory")
    result = _run(boot, root, tmp_path)
    assert result.returncode == 1
    assert "could not restore Stage 1/2 runtime permissions" in _log(boot)
    assert "RESTORE FAILED" in _log(boot)
    for name in _HANDOFF:
        assert (boot / name).exists(), name


@posix_only
def test_failed_script_hardening_does_not_claim_success(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    (root / "var/lib").mkdir(parents=True)
    (root / "var/lib/gadnet-update").write_text("blocks the root staging directory")
    result = _run(boot, root, tmp_path)
    assert result.returncode == 1
    log = _log(boot)
    assert "could not restore root ownership of privileged scripts" in log
    assert "RESTORE FAILED" in log
    for name in _HANDOFF:
        assert (boot / name).exists(), name


@posix_only
def test_an_unarmed_card_is_left_alone(tmp_path: Path) -> None:
    boot, root = _prepared_card(tmp_path)
    (boot / "gadnet-offline-ready.json").unlink()
    r = _run(boot, root, tmp_path)
    assert r.returncode == 0
    assert (boot / "gadnet-offline-extras.tar").exists()
    assert not (boot / ".gadnet-logs").exists()
    assert not (root / "etc/gadnet").exists()


def _start_body(path: Path) -> str:
    src = path.read_text(encoding="utf-8")
    start = src.index("\nstart() {")
    return src[start:]


def test_first_boot_runs_it_before_anything_else() -> None:
    body = _start_body(_FIRST_BOOT)
    at = body.index("offline-restore.sh run")
    assert at < body.index("ensure_machine_id")
    assert at < body.index(".gadnet-provisioned")
    case = body[at : at + 1800]
    assert "3)" in case and "eend 1" in case and "return 1" in case
    src = _FIRST_BOOT.read_text(encoding="utf-8")
    assert "rc_start_timeout=0" in src
    assert (
        "after hostname swclock overlay-check gadnet-initd-sync mount-boot-media" in src
    )
    assert "offline-restore.sh" not in _OVERLAY_CHECK.read_text(encoding="utf-8")


def test_the_tombstone_gate_also_reads_the_fstab_mount() -> None:
    body = _start_body(_FIRST_BOOT)
    loop = body[body.index("for _pm in") :].split("\n", 1)[0]
    assert "/media/mmcblk0p1" in loop and "/boot" in loop


def test_it_finds_the_fat_by_mounting_it_after_mount_boot_media() -> None:
    src = _SCRIPT.read_text(encoding="utf-8")
    body = src[src.index("offline_boot_dir() {") :]
    body = body[: body.index("\n}\n")]
    assert body.index("_offline_mbm_starting") < body.index("mount -t vfat")
    assert "[ -e /run/openrc/starting/mount-boot-media ]" in src
    assert "-o ro," in body
    assert "/boot" in body
    main = src[src.index("offline_restore_main() {") :]
    assert main.index("_offline_root_rw") < main.index('offline_restore "$boot"')
