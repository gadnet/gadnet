from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_TOOL = _ROOT / "scripts" / "lib" / "apkovl_migrate.py"
_spec = importlib.util.spec_from_file_location("apkovl_migrate", _TOOL)
assert _spec and _spec.loader
mig = importlib.util.module_from_spec(_spec)
sys.modules["apkovl_migrate"] = mig
_spec.loader.exec_module(mig)

OLD_CONF = """# system.conf (old card)
export GADNET_VERSION="0.1.23"            # backend
export GADNET_FRONTEND_VERSION="0.1.23"   # frontend
export ROUTER_IP="192.168.1.1"
export LAN_SUBNET="192.168.1.0/24"
export OPERATOR_TUNED="yes"
"""

SHIPPED_CONF = """# system.conf (0.1.24 image)
export GADNET_VERSION="0.1.24"
export GADNET_FRONTEND_VERSION="0.1.24"
export ROUTER_IP="192.168.100.1"
export LAN_SUBNET="192.168.100.0/24"
export NEW_FLAG="false"
export NEW_PATH='/var/lib/gadnet/new'
export NEW_BARE=30
export NEW_UNSAFE="$(rm -rf /)"
"""

LBU_LIST = """+etc/runlevels
+etc/init.d
+etc/gadnet
+var/lib/gadnet
+var/lib/redis
+opt/gadnet
-var/lib/gadnet/encrypted/*.tmp
-var/lib/gadnet/updates
-opt/gadnet/venv
-etc/gadnet/ca/.keypass
"""


def _tar_add(
    tf: tarfile.TarFile,
    name: str,
    data: bytes | None,
    *,
    mode=0o644,
    uid=0,
    gid=0,
    link=None,
):
    ti = tarfile.TarInfo(name)
    ti.uid, ti.gid, ti.mode = uid, gid, mode
    if link is not None:
        ti.type = tarfile.SYMTYPE
        ti.linkname = link
        tf.addfile(ti)
    elif data is None:
        ti.type = tarfile.DIRTYPE
        ti.mode = 0o755
        tf.addfile(ti)
    else:
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))


def _old_card(tmp_path: Path, *, with_root: bool = True) -> tuple[Path, Path | None]:
    boot = tmp_path / "old-boot"
    boot.mkdir()
    (boot / "gadnet").mkdir()
    (boot / "gadnet" / "apkovl-pubkey.slhdsa.pem").write_text("PUB", encoding="utf-8")
    (boot / ".gadnet-provisioned").write_text("", encoding="utf-8")
    ov = boot / "gadnet.lan.apkovl.tar.gz"
    with tarfile.open(ov, "w:gz") as tf:
        _tar_add(tf, "etc/hostname", b"gadnet.lan\n")
        _tar_add(
            tf,
            "etc/passwd",
            b"root:x:0:0::/root:/bin/sh\ngadnet:x:100:101::/opt/gadnet:/bin/sh\n",
        )
        _tar_add(tf, "etc/apk/world", b"openssl\nunbound\n")
        _tar_add(tf, "etc/apk/repositories", b"https://old\n")
        _tar_add(tf, "etc/apk/protected_paths.d/lbu.list", LBU_LIST.encode())
        _tar_add(
            tf, "etc/gadnet/system.conf", OLD_CONF.encode(), mode=0o640, uid=0, gid=101
        )
        _tar_add(tf, "etc/gadnet/.first-boot-completed", b"")
        _tar_add(tf, "etc/gadnet/ca/root_ca.key", b"KEY", mode=0o600)
        _tar_add(tf, "etc/runlevels/default/gadnet", None, link="/etc/init.d/gadnet")
        _tar_add(tf, "etc/init.d/gadnet", b"#!/sbin/openrc-run\n# old\n", mode=0o755)
        _tar_add(
            tf,
            "etc/init.d/bridge-interfaces",
            b"#!/sbin/openrc-run\n# stage2\n",
            mode=0o755,
        )
        _tar_add(tf, "var/lib/redis/gadnet.rdb", b"REDIS-OLD", uid=100, gid=101)
        _tar_add(tf, "var/lib/gadnet/encrypted/a.enc", b"A", uid=100, gid=101)
        _tar_add(tf, "opt/gadnet/api/main.py", b"print('old')", uid=100, gid=101)
        _tar_add(tf, "opt/gadnet/api/.gadnet-tree-id", b"old-tree")
    (boot / "gadnet.lan.apkovl.tar.gz.slhdsa.sig").write_bytes(b"SIG")
    if not with_root:
        return boot, None
    root = tmp_path / "old-root"
    for rel, data in {
        "etc/hostname": b"gadnet.lan\n",
        "etc/passwd": b"root:x:0:0::/root:/bin/sh\ngadnet:x:100:101::/opt/gadnet:/bin/sh\n",
        "etc/apk/world": b"openssl\nunbound\n",
        "etc/apk/repositories": b"https://old\n",
        "etc/apk/protected_paths.d/lbu.list": LBU_LIST.encode(),
        "etc/gadnet/system.conf": OLD_CONF.encode(),
        "etc/gadnet/.first-boot-completed": b"",
        "etc/gadnet/ca/root_ca.key": b"KEY",
        "etc/gadnet/ca/.keypass": b"passphrase",
        "etc/init.d/gadnet": b"#!/sbin/openrc-run\n# old\n",
        "etc/init.d/bridge-interfaces": b"#!/sbin/openrc-run\n# stage2\n",
        "etc/init.d/first-boot": b"#!/sbin/openrc-run\n# image\n",
        "etc/ssl/openssl.cnf": b"pristine-package-file",
        "var/lib/redis/gadnet.rdb": b"REDIS-NEWER",
        "var/lib/gadnet/encrypted/a.enc": b"A",
        "var/lib/gadnet/encrypted/b.enc": b"B-not-yet-committed",
        "var/lib/gadnet/encrypted/c.tmp": b"transient",
        "var/lib/gadnet/updates/state.json": b'{"phase": "committed"}',
        "data/encrypted/backup-slhdsa-priv.pem": b"PRIV",
        "data/encrypted/backup-slhdsa-pub.pem": b"PUB",
        "opt/gadnet/api/main.py": b"print('old')",
        "opt/gadnet/venv/bin/python": b"",
    }.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    (root / "etc/runlevels/default").mkdir(parents=True)
    if os.name == "posix":
        os.chmod(root / "etc/gadnet/system.conf", 0o640)
    return boot, root


def _new_root(tmp_path: Path) -> Path:
    root = tmp_path / "new-root"
    for rel, data in {
        "opt/gadnet/config/system.conf": SHIPPED_CONF.encode(),
        "etc/init.d/gadnet": b"#!/sbin/openrc-run\n# new\n",
        "etc/init.d/first-boot": b"#!/sbin/openrc-run\n# new image\n",
        "opt/gadnet/api/main.py": b"print('new')",
        "opt/gadnet/api/.gadnet-tree-id": b"new-tree",
    }.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def _members(overlay: Path) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(overlay, "r:gz") as tf:
        return {m.name: m for m in tf.getmembers()}


def _read(overlay: Path, name: str) -> bytes:
    with tarfile.open(overlay, "r:gz") as tf:
        fh = tf.extractfile(name)
        assert fh is not None
        return fh.read()


def test_harvest_prefers_the_live_root_over_the_overlay(tmp_path: Path):
    boot, root = _old_card(tmp_path)
    work = tmp_path / "work"
    report = mig.harvest(work, boot, root)
    assert report["overlay_name"] == "gadnet.lan.apkovl.tar.gz"
    assert report["hostname"] == "gadnet.lan"
    assert report["old_version"] == "0.1.23"
    assert (report["gadnet_uid"], report["gadnet_gid"]) == (100, 101)
    with tarfile.open(work / "state.tar") as tf:
        names = {m.name for m in tf.getmembers()}
        assert tf.extractfile("var/lib/redis/gadnet.rdb").read() == b"REDIS-NEWER"
        assert "var/lib/gadnet/encrypted/b.enc" in names
    assert "var/lib/gadnet/encrypted/c.tmp" not in names
    assert "var/lib/gadnet/updates/state.json" not in names
    assert "etc/gadnet/ca/.keypass" not in names
    assert "etc/ssl/openssl.cnf" not in names
    assert "opt/gadnet/venv/bin/python" not in names
    assert (work / "root-extras/etc/gadnet/ca/.keypass").read_text() == "passphrase"
    assert (
        work / "root-extras/data/encrypted/backup-slhdsa-priv.pem"
    ).read_text() == "PRIV"
    assert (work / "boot/gadnet/apkovl-pubkey.slhdsa.pem").read_text() == "PUB"
    assert (work / "boot/.gadnet-provisioned").exists()


def test_harvest_from_the_overlay_alone_still_works(tmp_path: Path):
    boot, _ = _old_card(tmp_path, with_root=False)
    work = tmp_path / "work"
    report = mig.harvest(work, boot, None)
    assert report["members_from_root"] == 0
    with tarfile.open(work / "state.tar") as tf:
        assert tf.extractfile("var/lib/redis/gadnet.rdb").read() == b"REDIS-OLD"
    assert report["root_extras"] == []


def test_overlay_payloads_are_file_backed(tmp_path: Path):
    boot, _ = _old_card(tmp_path, with_root=False)
    spool = tmp_path / "payloads"
    spool.mkdir()
    members = mig.collect_members(
        None, boot / "gadnet.lan.apkovl.tar.gz", mig.LbuRules(), spool
    )
    payload = members["var/lib/redis/gadnet.rdb"].data
    assert isinstance(payload, Path)
    assert payload.read_bytes() == b"REDIS-OLD"


@pytest.mark.parametrize("free_bytes,free_inodes", [(1, 1000), (2**30, 1)])
def test_capacity_check_rejects_shortage_before_merge(
    tmp_path: Path, monkeypatch, free_bytes: int, free_inodes: int
):
    overlay = tmp_path / "state.tgz"
    with tarfile.open(overlay, "w:gz") as tf:
        for n in range(3):
            _tar_add(tf, f"var/lib/gadnet/encrypted/{n}", b"x")
    monkeypatch.setattr(
        mig.os,
        "statvfs",
        lambda _: SimpleNamespace(
            f_frsize=4096,
            f_bsize=4096,
            f_bavail=free_bytes // 4096,
            f_files=10000,
            f_favail=free_inodes,
        ),
    )
    with pytest.raises(mig.MigrateError, match="insufficient root capacity"):
        mig.check_root_space(overlay, tmp_path)


def _service_root(tmp_path: Path) -> Path:
    root = tmp_path / "service-root"
    files = {
        "etc/machine-id": "0123456789abcdef\n",
        "etc/gadnet/.first-boot-completed": "done",
    }
    for stage in (1, 2):
        files[
            f"opt/gadnet/scripts/deployment/first-boot/first-boot-stage{stage}.sh"
        ] = "#!/bin/bash\n"
    for names in mig.RESTORE_RUNLEVELS.values():
        for name in names:
            files[f"etc/init.d/{name}"] = "#!/sbin/openrc-run\n# package\n"
    for name in ("first-boot", "first-boot-stage2", "gadnet"):
        files[f"opt/gadnet/scripts/deployment/init.d/{name}"] = (
            "#!/sbin/openrc-run\n# new image\n"
        )
    for rel, data in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
    return root


@pytest.mark.skipif(os.name != "posix", reason="POSIX service links and modes")
def test_restores_both_stage_scripts_and_service_registration(tmp_path: Path):
    root = _service_root(tmp_path)
    result = mig.restore_services(root, chown=False)
    assert result["provisioning_complete"]
    assert not result["stage2_pending"]
    for level, names in mig.RESTORE_RUNLEVELS.items():
        for name in names:
            assert (
                os.readlink(root / f"etc/runlevels/{level}/{name}")
                == f"/etc/init.d/{name}"
            )
            assert (root / f"etc/init.d/{name}").stat().st_mode & 0o777 == 0o755
    assert "new image" in (root / "etc/init.d/gadnet").read_text()
    assert not os.path.lexists(root / "etc/runlevels/default/sshd")
    for stage in (1, 2):
        assert (
            root
            / f"opt/gadnet/scripts/deployment/first-boot/first-boot-stage{stage}.sh"
        ).stat().st_mode & 0o777 == 0o755


@pytest.mark.skipif(os.name != "posix", reason="POSIX service links")
def test_partial_stage1_restore_schedules_stage2_without_faking_completion(
    tmp_path: Path,
):
    root = _service_root(tmp_path)
    (root / "etc/gadnet/.first-boot-completed").unlink()
    (root / "etc/gadnet/.stage1-completed").touch()
    result = mig.restore_services(root, chown=False)
    assert result["stage2_pending"]
    assert (root / "etc/runlevels/default/first-boot-stage2").is_symlink()
    assert not (root / "etc/gadnet/.first-boot-completed").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX service links")
@pytest.mark.parametrize("defect", ["identity", "stage2", "missing-service", "symlink"])
def test_service_restore_refuses_incomplete_or_unsafe_root(tmp_path: Path, defect: str):
    root = _service_root(tmp_path)
    if defect == "identity":
        (root / "etc/machine-id").unlink()
    elif defect == "stage2":
        (
            root / "opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh"
        ).unlink()
    elif defect == "missing-service":
        (root / "etc/init.d/dnsmasq").unlink()
    else:
        outside = tmp_path / "outside"
        outside.mkdir()
        (root / "etc/runlevels").symlink_to(outside, target_is_directory=True)
    with pytest.raises(mig.MigrateError):
        mig.restore_services(root, chown=False)
    if defect == "symlink":
        assert not list(outside.iterdir())


def test_overlay_only_harvest_keeps_the_recorded_ownership(tmp_path: Path):
    boot, _ = _old_card(tmp_path, with_root=False)
    work = tmp_path / "work"
    mig.harvest(work, boot, None)
    out = work / "o.tar.gz"
    mig.migrate(work, out, "0.1.24", _new_root(tmp_path))
    members = _members(out)
    assert members["var/lib/redis/gadnet.rdb"].uid == 100
    assert members["var/lib/redis/gadnet.rdb"].gid == 101
    assert members["etc/gadnet/system.conf"].mode == 0o640
    assert members["etc/gadnet/system.conf"].gid == 101


def test_harvest_refuses_a_card_that_was_never_provisioned(tmp_path: Path):
    boot = tmp_path / "boot"
    boot.mkdir()
    with tarfile.open(boot / "x.apkovl.tar.gz", "w:gz") as tf:
        _tar_add(tf, "etc/hostname", b"x\n")
    with pytest.raises(mig.MigrateError, match=r"system.conf"):
        mig.harvest(tmp_path / "work", boot, None)


def test_overlay_member_traversal_is_refused(tmp_path: Path):
    boot = tmp_path / "boot"
    boot.mkdir()
    with tarfile.open(boot / "x.apkovl.tar.gz", "w:gz") as tf:
        _tar_add(tf, "etc/gadnet/system.conf", OLD_CONF.encode())
        _tar_add(tf, "../../etc/shadow", b"x")
    with pytest.raises(mig.MigrateError, match="traversal"):
        mig.harvest(tmp_path / "work", boot, None)


@pytest.fixture
def migrated(tmp_path: Path):
    boot, root = _old_card(tmp_path)
    work = tmp_path / "work"
    mig.harvest(work, boot, root)
    new_root = _new_root(tmp_path)
    out = work / "gadnet.lan.apkovl.tar.gz"
    report = mig.migrate(work, out, "0.1.24", new_root)
    return out, report


def test_old_code_tree_and_update_state_never_reach_the_new_image(migrated):
    out, report = migrated
    names = set(_members(out))
    assert not any(n.startswith("opt/gadnet") for n in names)
    assert not any(n.startswith("var/lib/gadnet/updates") for n in names)
    assert "etc/apk/world" not in names and "etc/apk/repositories" not in names
    assert report["dropped"]["opt/gadnet"] >= 1


def test_configuration_and_state_survive(migrated):
    out, _ = migrated
    members = _members(out)
    assert _read(out, "var/lib/redis/gadnet.rdb") == b"REDIS-NEWER"
    assert _read(out, "etc/gadnet/ca/root_ca.key") == b"KEY"
    assert "etc/gadnet/.first-boot-completed" in members
    assert members["etc/runlevels/default/gadnet"].issym()
    assert "etc/passwd" in members


def test_init_scripts_come_from_the_new_image_when_it_ships_them(migrated):
    out, report = migrated
    names = set(_members(out))
    assert "etc/init.d/gadnet" not in names
    assert "etc/init.d/bridge-interfaces" in names
    assert "gadnet" in report["init_scripts_from_new_image"]
    assert "bridge-interfaces" in report["init_scripts_kept_from_old"]


def test_system_conf_keeps_operator_values_and_names_the_new_version(migrated):
    out, report = migrated
    conf = _read(out, "etc/gadnet/system.conf").decode()
    assert 'export GADNET_VERSION="0.1.24"' in conf
    assert 'export GADNET_FRONTEND_VERSION="0.1.24"' in conf
    assert 'export ROUTER_IP="192.168.1.1"' in conf
    assert 'export OPERATOR_TUNED="yes"' in conf
    assert 'export NEW_FLAG="false"' in conf
    assert "export NEW_PATH='/var/lib/gadnet/new'" in conf
    assert "export NEW_BARE=30" in conf
    assert "NEW_UNSAFE" not in conf
    assert report["system_conf_keys_appended"] == ["NEW_FLAG", "NEW_PATH", "NEW_BARE"]
    assert report["system_conf_keys_skipped_unsafe"] == ["NEW_UNSAFE"]
    assert "0.1.23" not in conf
    members = _members(out)
    assert members["etc/gadnet/system.conf"].mode == 0o640


@pytest.mark.parametrize("old_guard,expected_guard", [("180", "900"), ("240", "240")])
def test_release_timeouts_are_persisted_in_migrated_overlay(
    tmp_path, old_guard, expected_guard
):
    boot, _ = _old_card(tmp_path, with_root=False)
    original = boot / "gadnet.lan.apkovl.tar.gz"
    updated = boot / "updated.tgz"
    with tarfile.open(original, "r:gz") as src, tarfile.open(updated, "w:gz") as dst:
        for member in src:
            data = src.extractfile(member).read() if member.isfile() else None
            if member.name == "etc/gadnet/system.conf":
                data += f'export CONSOLE_GUARD_TIMEOUT_SEC="{old_guard}"\nexport BOOT_BANNER_SETTLE_TIMEOUT_SEC="300"\n'.encode()
                member.size = len(data)
            dst.addfile(member, io.BytesIO(data) if data is not None else None)
    os.replace(updated, original)
    work = tmp_path / "work"
    mig.harvest(work, boot, None)
    output = work / "new.apkovl.tar.gz"
    mig.migrate(work, output, "0.1.24", _new_root(tmp_path))
    config = _read(output, "etc/gadnet/system.conf").decode()
    assert f'export CONSOLE_GUARD_TIMEOUT_SEC="{expected_guard}"' in config
    assert 'export BOOT_BANNER_SETTLE_TIMEOUT_SEC="900"' in config


def test_migrate_refuses_a_non_release_version(tmp_path: Path):
    boot, root = _old_card(tmp_path)
    work = tmp_path / "work"
    mig.harvest(work, boot, root)
    with pytest.raises(mig.MigrateError, match="release version"):
        mig.migrate(work, work / "o.tar.gz", "0.1.24; rm -rf /", _new_root(tmp_path))


def test_cli_round_trip(tmp_path: Path, capsys):
    boot, root = _old_card(tmp_path)
    work = tmp_path / "work"
    assert (
        mig._main(
            [
                "harvest",
                "--out",
                str(work),
                "--old-boot",
                str(boot),
                "--old-root",
                str(root),
            ]
        )
        == 0
    )
    out = work / "gadnet.lan.apkovl.tar.gz"
    assert (
        mig._main(
            [
                "migrate",
                "--work",
                str(work),
                "--out",
                str(out),
                "--new-version",
                "0.1.24",
                "--new-root",
                str(_new_root(tmp_path)),
            ]
        )
        == 0
    )
    report = json.loads((work / "migrate.json").read_text())
    assert report["members_kept"] > 0
    assert out.exists()


def test_fstab_follows_the_new_cards_partitions():
    old = (
        "UUID=7da9b6c2-1c89-46e5-8e7c-9ff63fe109db  /      ext4  defaults,noatime  0 1\n"
        "UUID=E303-5A83  /boot  vfat  defaults,noatime,ro,uid=0  0  2\n"
        "# UUID=E303-5A83  /boot  comment stays\n"
        "tmpfs              /tmp   tmpfs nosuid,nodev,size=512M  0 0\n"
    )
    decisions: dict = {}
    new = mig.rewrite_fstab(
        old,
        {"/": "ec189394-bfb5-43d2-930a-9b6340ba57f2", "/boot": "9D24-D557"},
        decisions,
    )
    lines = new.splitlines()
    assert lines[0].startswith("UUID=ec189394-bfb5-43d2-930a-9b6340ba57f2  /      ext4")
    assert lines[1].startswith("UUID=9D24-D557  /boot  vfat  defaults,noatime,ro,uid=0")
    assert lines[2] == "# UUID=E303-5A83  /boot  comment stays"
    assert lines[3].startswith("tmpfs")
    assert decisions["fstab_rewritten"] == ["/", "/boot"]


def test_migrate_rewrites_fstab_only_when_given_uuids(migrated):
    assert "fstab_rewritten" not in migrated[1]


_POSIX_MODES = sys.platform != "win32"


def _extras_copy(tmp_path: Path) -> Path:
    root = tmp_path / "extras-root"
    for rel, data, mode in (
        ("etc/gadnet/ca/.keypass", b"passphrase", 0o600),
        ("data/encrypted/backup-slhdsa-priv.pem", b"PRIV", 0o400),
        ("data/encrypted/mlkem/x3dh-identity.key", b"KEM", 0o640),
        ("var/lib/gadnet/history/ai-usage/d.jsonl", b"{}\n", 0o640),
        ("var/lib/dhcp/dhcpd.leases", b"lease\n", 0o660),
    ):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.chmod(p, mode)
    os.chmod(root / "data/encrypted", 0o700)
    os.chmod(root / "data/encrypted/mlkem", 0o700)
    os.chmod(root / "var/lib/gadnet/history", 0o750)
    return root


def test_harvest_from_an_extras_copy_leaves_the_overlay_alone(tmp_path: Path):
    boot, _ = _old_card(tmp_path, with_root=False)
    work = tmp_path / "work"
    report = mig.harvest(work, boot, None, extras_root=_extras_copy(tmp_path))
    assert report["members_from_root"] == 0
    with tarfile.open(work / "state.tar") as tf:
        assert tf.getmember("etc/gadnet/system.conf").gid == 101
    paths = {e["path"]: e for e in report["root_extras"]}
    for rel in (
        "etc/gadnet/ca/.keypass",
        "data/encrypted/backup-slhdsa-priv.pem",
        "data/encrypted/mlkem",
        "data/encrypted/mlkem/x3dh-identity.key",
        "var/lib/gadnet/history",
        "var/lib/gadnet/history/ai-usage/d.jsonl",
        "var/lib/dhcp/dhcpd.leases",
    ):
        assert rel in paths, rel
    assert paths["data/encrypted"]["ancestor"] is True
    assert "ancestor" not in paths["data/encrypted/mlkem"]
    assert paths["data/encrypted/mlkem"]["type"] == "dir"
    order = [e["path"] for e in report["root_extras"]]
    assert order.index("data/encrypted") < order.index("data/encrypted/mlkem")
    assert (work / "root-extras/var/lib/dhcp/dhcpd.leases").read_bytes() == b"lease\n"


def test_harvest_records_the_old_factory_firewall_backend(tmp_path: Path):
    boot, _ = _old_card(tmp_path, with_root=False)
    ov = boot / "gadnet.lan.apkovl.tar.gz"
    with tarfile.open(ov, "r:gz") as tf:
        members = [
            (ti, tf.extractfile(ti).read() if ti.isfile() else None) for ti in tf
        ]
    with tarfile.open(ov, "w:gz") as tf:
        for ti, data in members:
            tf.addfile(ti, io.BytesIO(data) if data is not None else None)
        _tar_add(
            tf,
            "opt/gadnet/config/system.conf.factory",
            b'export FIREWALL_BACKEND="iptables"\n',
        )
    report = mig.harvest(tmp_path / "work", boot, None)
    assert report["old_factory_firewall_backend"] == "iptables"
    (tmp_path / "b").mkdir()
    boot2, _ = _old_card(tmp_path / "b", with_root=False)
    assert (
        mig.harvest(tmp_path / "w2", boot2, None)["old_factory_firewall_backend"]
        is None
    )


@pytest.mark.skipif(not _POSIX_MODES, reason="POSIX modes")
def test_restore_extras_keeps_modes_and_existing_parents(tmp_path: Path):
    boot, _ = _old_card(tmp_path, with_root=False)
    work = tmp_path / "work"
    mig.harvest(work, boot, None, extras_root=_extras_copy(tmp_path))
    new_root = tmp_path / "new-root"
    (new_root / "var/lib").mkdir(parents=True)
    os.chmod(new_root / "var/lib", 0o711)
    report = mig.restore_extras(work, new_root, chown=False)
    assert "data/encrypted/mlkem/x3dh-identity.key" in report["restored"]

    def mode(rel: str) -> int:
        return os.stat(new_root / rel).st_mode & 0o7777

    assert mode("var/lib") == 0o711
    assert mode("data/encrypted") == 0o700
    assert mode("data/encrypted/mlkem") == 0o700
    assert mode("var/lib/gadnet/history") == 0o750
    assert mode("data/encrypted/mlkem/x3dh-identity.key") == 0o640
    assert mode("data/encrypted/backup-slhdsa-priv.pem") == 0o400
    assert mode("var/lib/dhcp/dhcpd.leases") == 0o660
    assert (new_root / "etc/gadnet/ca/.keypass").read_bytes() == b"passphrase"
    assert not list(new_root.rglob(".*.gadnet-restore"))


@pytest.mark.skipif(not _POSIX_MODES, reason="symlinks")
def test_restore_extras_refuses_a_symlink_target(tmp_path: Path):
    boot, _ = _old_card(tmp_path, with_root=False)
    work = tmp_path / "work"
    mig.harvest(work, boot, None, extras_root=_extras_copy(tmp_path))
    new_root = tmp_path / "new-root"
    (new_root / "var/lib/dhcp").mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("x")
    (new_root / "var/lib/dhcp/dhcpd.leases").symlink_to(elsewhere)
    with pytest.raises(mig.MigrateError):
        mig.restore_extras(work, new_root, chown=False)
    assert elsewhere.read_text() == "x"
