#!/usr/bin/env python3
"""Carry a router's configuration across an SD-card reflash.

Until 2026-10-05 a release that changed the Python dependency lock could only
be installed by reflashing the card ("Reflash or use the offline SD-card
path", api/updates/planner.py), and a reflash started the router from scratch:
new CA, new master key, empty Redis, the setup wizard again. The saved
configuration was all there - in the ``<hostname>.apkovl.tar.gz`` overlay on
the boot partition and on the ext4 root - but nothing moved it onto the new
image, and moving it by hand (disaster-recovery.md, Scenario B) only works
between images of the SAME version: the overlay carries ``/opt/gadnet`` and
``/etc/gadnet/system.conf`` of the OLD release, which would lay the old code
tree and the old version keys over the new image.

This tool is the offline path. Two steps, both pure file operations:

``harvest``  reads the OLD card (its boot partition and, when readable, its
             ext4 root) and writes a work directory: the files the overlay
             persists, the boot-partition extras, and facts the restore needs
             (hostname, overlay file name, the gadnet uid/gid).
``migrate``  turns that work directory into an overlay for the NEW image:
             the old release's code tree, update state and package lists are
             dropped, init scripts the new image ships are taken from it,
             ``system.conf`` keeps every operator value, gains the keys new in
             this release and names the new version. The restore side copies
             the result to the new card (tools/router-recovery/sd-reflash-keep-data.sh).

What persists is decided the way ``lbu`` decides it: the member list of the
old overlay (``/etc`` as ``apk audit`` saw it) plus every path under a ``+``
include of ``/etc/apk/protected_paths.d/*.list``, minus the ``-`` excludes.
When the old root is readable its bytes win over the overlay's, because the
overlay is only as fresh as the last ``lbu commit``.

Standard library only: this runs under WSL's python3 and under the test suite
on Windows. Nothing here touches a block device.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

VERSION_PATTERN = re.compile(r"^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.]+)?$")

DROP_PREFIXES = (
    "opt/gadnet",
    "var/lib/gadnet/updates",
    "var/lib/gadnet-update",
    "etc/apk/world",
    "etc/apk/repositories",
    "etc/lbu/.lbu-commit",
)

BOOT_EXTRAS = (
    ".gadnet-provisioned",
    "gadnet/apkovl-pubkey.slhdsa.pem",
)

ROOT_EXTRAS = (
    "etc/gadnet/ca/.keypass",
    "data/encrypted/backup-slhdsa-priv.pem",
    "data/encrypted/backup-slhdsa-pub.pem",
    "var/lib/dhcp/dhcpd.leases",
)

ROOT_EXTRA_DIRS = (
    "data/encrypted/mlkem",
    "var/lib/gadnet/history",
)

SIG_SUFFIX = ".slhdsa.sig"
SYSTEM_CONF = "etc/gadnet/system.conf"
FACTORY_SYSTEM_CONF = "opt/gadnet/config/system.conf.factory"
FSTAB = "etc/fstab"
SHIPPED_SYSTEM_CONF = "opt/gadnet/config/system.conf"
VERSION_KEYS = ("GADNET_VERSION", "GADNET_FRONTEND_VERSION")

_GENERAL = "var/lib/gadnet/encrypted/general"
_HISTORY_FILE = re.compile(
    r"(?:security_event_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    r"|(?:router_history|system_alerts)_[0-9]+)\.enc"
)
_ARCHIVE_DIRS = ("var/lib/gadnet/logs", "var/lib/gadnet/hotfix-backups")

_KEY_LINE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]*)=(.*)$")
_VALUE_SQ = re.compile(r"^'[^']*'([ \t]+#.*)?$")
_VALUE_DQ = re.compile(r'^"[^"$`\\]*"([ \t]+#.*)?$')
_VALUE_BARE = re.compile(r"^[A-Za-z0-9._:/,@+%=-]*([ \t]+#.*)?$")


class MigrateError(Exception):
    pass


@dataclass
class LbuRules:
    includes: list[str] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)

    @classmethod
    def parse(cls, text: str) -> LbuRules:
        rules = cls()
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            sign, path = line[0], line[1:].strip().strip("/")
            if not path:
                continue
            if sign == "+":
                rules.includes.append(path)
            elif sign == "-":
                rules.excludes.append(path)
        return rules

    def excluded(self, rel: str) -> bool:
        for pattern in self.excludes:
            if any(ch in pattern for ch in "*?["):
                if fnmatch.fnmatchcase(rel, pattern) or fnmatch.fnmatchcase(
                    rel, pattern + "/*"
                ):
                    return True
            elif rel == pattern or rel.startswith(pattern + "/"):
                return True
        return False


def _norm(name: str) -> str:
    p = PurePosixPath(name)
    parts = [x for x in p.parts if x not in ("", ".", "/")]
    if any(x == ".." for x in parts):
        raise MigrateError(f"path traversal in overlay member: {name!r}")
    return "/".join(parts)


def _under(rel: str, prefixes: tuple[str, ...]) -> bool:
    return any(rel == p or rel.startswith(p + "/") for p in prefixes)


def _defer_overlay_member(rel: str, ti: tarfile.TarInfo) -> bool:
    parent, _, name = rel.rpartition("/")
    return _under(rel, _ARCHIVE_DIRS) or (
        parent == _GENERAL and ti.isfile() and _HISTORY_FILE.fullmatch(name) is not None
    )


@dataclass
class Member:
    rel: str
    info: tarfile.TarInfo
    data: bytes | Path | None
    source: str

    def read(self) -> bytes:
        return (
            self.data.read_bytes() if isinstance(self.data, Path) else self.data or b""
        )


def _tarinfo_from_fs(rel: str, path: Path) -> tuple[tarfile.TarInfo, Path | None]:
    st = os.lstat(path)
    ti = tarfile.TarInfo(rel)
    ti.mtime = int(st.st_mtime)
    ti.uid, ti.gid = st.st_uid, st.st_gid
    ti.mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode):
        ti.type = tarfile.SYMTYPE
        ti.linkname = os.readlink(path)
        return ti, None
    if stat.S_ISDIR(st.st_mode):
        ti.type = tarfile.DIRTYPE
        return ti, None
    if not stat.S_ISREG(st.st_mode):
        raise MigrateError(f"unsupported file type: {path}")
    ti.size = st.st_size
    return ti, path


def _walk(root: Path, rel_dir: str):
    base = root / rel_dir
    if not base.exists():
        return
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        rel_here = _norm(os.path.relpath(dirpath, root).replace(os.sep, "/"))
        yield rel_here
        for name in sorted(filenames):
            yield rel_here + "/" + name


def read_lbu_rules(old_root: Path | None, old_overlay: Path | None) -> LbuRules:
    text = ""
    if old_root is not None:
        d = old_root / "etc/apk/protected_paths.d"
        if d.is_dir():
            for f in sorted(d.glob("*.list")):
                text += f.read_text(encoding="utf-8", errors="replace") + "\n"
    if not text and old_overlay is not None:
        with tarfile.open(old_overlay, "r|gz") as tf:
            for ti in tf:
                if ti.isfile() and _norm(ti.name).startswith(
                    "etc/apk/protected_paths.d/"
                ):
                    fh = tf.extractfile(ti)
                    if fh:
                        text += fh.read().decode("utf-8", "replace") + "\n"
    return LbuRules.parse(text)


def collect_members(
    old_root: Path | None,
    old_overlay: Path | None,
    rules: LbuRules,
    payloads: Path,
    *,
    offline_boot: bool = False,
) -> dict[str, Member]:
    members: dict[str, Member] = {}

    if old_overlay is not None:
        with tarfile.open(old_overlay, "r|gz") as tf:
            for index, ti in enumerate(tf):
                rel = _norm(ti.name)
                if not rel:
                    continue
                if offline_boot and (
                    _defer_overlay_member(rel, ti)
                    or (rel != FACTORY_SYSTEM_CONF and _under(rel, DROP_PREFIXES))
                ):
                    continue
                if rules.excluded(rel):
                    continue
                data = None
                if ti.isfile():
                    fh = tf.extractfile(ti)
                    data = payloads / str(index)
                    with data.open("wb") as target:
                        if fh is not None:
                            with fh:
                                shutil.copyfileobj(fh, target)
                ti.name = rel
                members[rel] = Member(rel, ti, data, "overlay")

    if old_root is not None:
        for rel, m in list(members.items()):
            p = old_root / rel
            if p.exists() or p.is_symlink():
                try:
                    ti, data = _tarinfo_from_fs(rel, p)
                except (MigrateError, OSError):
                    continue
                if os.name != "posix":
                    ti.uid, ti.gid, ti.mode = m.info.uid, m.info.gid, m.info.mode
                members[rel] = Member(rel, ti, data, "root")
        for inc in rules.includes:
            for rel in _walk(old_root, inc):
                if rules.excluded(rel) or (
                    rel in members and members[rel].source == "root"
                ):
                    continue
                try:
                    ti, data = _tarinfo_from_fs(rel, old_root / rel)
                except (MigrateError, OSError):
                    continue
                members[rel] = Member(rel, ti, data, "root")
    return members


def _passwd_ids(
    members: dict[str, Member], user: str = "gadnet"
) -> tuple[int, int] | None:
    m = members.get("etc/passwd")
    if not m or m.data is None:
        return None
    for line in m.read().decode("utf-8", "replace").splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] == user:
            try:
                return int(parts[2]), int(parts[3])
            except ValueError:
                return None
    return None


_VALUE_PARTS = re.compile(r"""^\s*(?:"([^"]*)"|'([^']*)'|([^#\s]*))""")


def _conf_value(text: str, key: str) -> str | None:
    for line in text.splitlines():
        m = _KEY_LINE.match(line)
        if m and m.group(1) == key:
            v = _VALUE_PARTS.match(m.group(2))
            if not v:
                return None
            return next((g for g in v.groups() if g is not None), "")
    return None


def _ancestors(rel: str) -> list[str]:
    parts = rel.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts))]


def _harvest_root_extras(src_root: Path, dst_root: Path) -> list[dict]:
    entries: list[dict] = []
    seen: set[str] = set()

    def record(rel: str, kind: str, ancestor: bool = False) -> None:
        if rel in seen:
            return
        src = src_root / rel
        st = os.lstat(src)
        entry = {
            "path": rel,
            "type": kind,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode": stat.S_IMODE(st.st_mode),
        }
        if ancestor:
            entry["ancestor"] = True
        dst = dst_root / rel
        if kind == "dir":
            dst.mkdir(parents=True, exist_ok=True)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())
            os.chmod(dst, entry["mode"])
            if os.name == "posix" and os.geteuid() == 0:
                os.chown(dst, st.st_uid, st.st_gid)
        seen.add(rel)
        entries.append(entry)

    def record_parents(rel: str) -> None:
        for anc in _ancestors(rel):
            p = src_root / anc
            if p.is_dir() and not p.is_symlink():
                record(anc, "dir", ancestor=True)

    for rel in ROOT_EXTRAS:
        p = src_root / rel
        if p.is_file() and not p.is_symlink():
            record_parents(rel)
            record(rel, "file")
    for rel in ROOT_EXTRA_DIRS:
        base = src_root / rel
        if not base.is_dir() or base.is_symlink():
            continue
        record_parents(rel)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(
                d for d in dirnames if not (Path(dirpath) / d).is_symlink()
            )
            here = _norm(os.path.relpath(dirpath, src_root).replace(os.sep, "/"))
            record(here, "dir")
            for name in sorted(filenames):
                f = Path(dirpath) / name
                if f.is_file() and not f.is_symlink():
                    record(here + "/" + name, "file")
    return entries


def harvest(
    out: Path,
    old_boot: Path | None,
    old_root: Path | None,
    old_overlay: Path | None = None,
    extras_root: Path | None = None,
    *,
    offline_boot: bool = False,
) -> dict:
    if old_boot is None and old_overlay is None:
        raise MigrateError(
            "harvest needs --old-boot (the FAT partition) or --old-apkovl"
        )
    out.mkdir(parents=True, exist_ok=True)
    report: dict = {"harvested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    if old_overlay is None:
        cands = sorted(
            old_boot.glob("*.apkovl.tar.gz"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if not cands:
            raise MigrateError(f"no *.apkovl.tar.gz on {old_boot}")
        old_overlay = cands[0]
    if offline_boot and old_root is not None:
        raise MigrateError(
            "offline boot expects a verified overlay and root extras only"
        )
    if not offline_boot:
        with tarfile.open(old_overlay, "r:gz") as tf:
            tf.getmembers()
    report["overlay_name"] = old_overlay.name
    report["overlay_source"] = str(old_overlay)

    rules = read_lbu_rules(old_root, old_overlay)
    report["lbu_includes"] = rules.includes
    report["lbu_excludes"] = rules.excludes
    with tempfile.TemporaryDirectory(prefix="payloads-", dir=out) as spool:
        members = collect_members(
            old_root, old_overlay, rules, Path(spool), offline_boot=offline_boot
        )
        if "etc/gadnet/system.conf" not in members:
            raise MigrateError(
                "the old card carries no etc/gadnet/system.conf - not a provisioned router"
            )
        state = out / "state.tar"
        with tarfile.open(state, "w") as tf:
            for rel in sorted(members):
                m = members[rel]
                if isinstance(m.data, Path):
                    with m.data.open("rb") as payload:
                        tf.addfile(m.info, payload)
                else:
                    tf.addfile(
                        m.info, io.BytesIO(m.data) if m.data is not None else None
                    )
        for rel in ("etc/hostname", SYSTEM_CONF, "etc/passwd", FACTORY_SYSTEM_CONF):
            if rel in members and members[rel].data is not None:
                members[rel].data = members[rel].read()
    report["members"] = len(members)
    report["members_from_root"] = sum(1 for m in members.values() if m.source == "root")

    hostname = None
    if "etc/hostname" in members and members["etc/hostname"].data is not None:
        hostname = members["etc/hostname"].read().decode("utf-8", "replace").strip()
    report["hostname"] = hostname
    conf = members["etc/gadnet/system.conf"].read().decode("utf-8", "replace")
    report["old_version"] = _conf_value(conf, "GADNET_VERSION")
    ids = _passwd_ids(members)
    report["gadnet_uid"], report["gadnet_gid"] = ids if ids else (None, None)
    factory = members.get(FACTORY_SYSTEM_CONF)
    report["old_factory_firewall_backend"] = (
        _conf_value(factory.read().decode("utf-8", "replace"), "FIREWALL_BACKEND")
        if factory is not None and factory.data is not None
        else None
    )

    boot_dir = out / "boot"
    boot_dir.mkdir(exist_ok=True)
    extras = []
    if old_boot is not None:
        for rel in BOOT_EXTRAS:
            src = old_boot / rel
            if src.is_file():
                dst = boot_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(src.read_bytes())
                extras.append(rel)
    report["boot_extras"] = extras

    root_dir = out / "root-extras"
    root_dir.mkdir(exist_ok=True)
    src_root = extras_root if extras_root is not None else old_root
    report["root_extras"] = (
        _harvest_root_extras(src_root, root_dir) if src_root is not None else []
    )
    (out / "harvest.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    return report


def _keep_init_script(rel: str, new_root: Path | None, decisions: dict) -> bool:
    name = rel[len("etc/init.d/") :]
    if "/" in name or not name:
        return True
    if new_root is not None and (
        (new_root / "etc/init.d" / name).exists()
        or (new_root / "opt/gadnet/scripts/deployment/init.d" / name).is_file()
    ):
        decisions.setdefault("init_scripts_from_new_image", []).append(name)
        return False
    decisions.setdefault("init_scripts_kept_from_old", []).append(name)
    return True


def merge_system_conf(
    old: str, shipped: str | None, new_version: str, decisions: dict
) -> str:
    if not VERSION_PATTERN.match(new_version):
        raise MigrateError(f"not a release version: {new_version!r}")
    have = {m.group(1) for m in map(_KEY_LINE.match, old.splitlines()) if m}
    if not have & set(VERSION_KEYS):
        raise MigrateError("old system.conf has no GADNET_VERSION line")

    migrations = {}
    migration_file = Path(__file__).with_name("release-default-migrations.conf")
    if migration_file.is_file():
        for row in migration_file.read_text(encoding="utf-8").splitlines():
            parts = row.split("#", 1)[0].split()
            if (
                len(parts) == 3
                and re.fullmatch(r"[A-Z][A-Z0-9_]*", parts[0])
                and all(
                    re.fullmatch(r"[A-Za-z0-9_.:,-]+", value) for value in parts[1:]
                )
            ):
                migrations[parts[0]] = (parts[1], parts[2])
    migrated = []
    out_lines = []
    for line in old.splitlines():
        m = _KEY_LINE.match(line)
        if m and m.group(1) in VERSION_KEYS:
            out_lines.append(f'export {m.group(1)}="{new_version}"')
        elif (
            m
            and m.group(1) in migrations
            and _conf_value(line, m.group(1)) == migrations[m.group(1)][0]
        ):
            key = m.group(1)
            comment = re.search(r"\s+(#.*)$", line)
            out_lines.append(
                f'export {key}="{migrations[key][1]}"'
                + (f" {comment[1]}" if comment else "")
            )
            migrated.append(key)
        else:
            out_lines.append(line.rstrip("\r"))

    appended, skipped = [], []
    if shipped:
        block = []
        for line in shipped.splitlines():
            line = line.rstrip("\r")
            m = _KEY_LINE.match(line)
            if not m or m.group(1) in have:
                continue
            key, value = m.group(1), m.group(2).rstrip()
            if key in VERSION_KEYS:
                continue
            if (
                _VALUE_SQ.match(value)
                or _VALUE_DQ.match(value)
                or _VALUE_BARE.match(value)
            ):
                block.append(f"export {key}={value}")
                appended.append(key)
                have.add(key)
            else:
                skipped.append(key)
        if block:
            out_lines.append("")
            out_lines.append(
                f"# ==== keys new in {new_version} (sd-reflash-keep-data, appended) ===="
            )
            out_lines.extend(block)
    decisions["system_conf_keys_appended"] = appended
    decisions["system_conf_defaults_migrated"] = migrated
    decisions["system_conf_keys_skipped_unsafe"] = skipped
    decisions["system_conf_version"] = new_version
    return "\n".join(out_lines) + "\n"


def rewrite_fstab(text: str, uuids: dict[str, str], decisions: dict) -> str:
    out = []
    changed = []
    for line in text.splitlines(keepends=True):
        fields = line.split()
        if fields and not fields[0].startswith("#") and len(fields) >= 2:
            new = uuids.get(fields[1])
            if new and fields[0] != f"UUID={new}":
                line = line.replace(fields[0], f"UUID={new}", 1)
                changed.append(fields[1])
        out.append(line)
    decisions["fstab_rewritten"] = changed
    return "".join(out)


def migrate(
    work: Path,
    out_overlay: Path,
    new_version: str,
    new_root: Path | None = None,
    shipped_system_conf: Path | None = None,
    root_uuid: str | None = None,
    boot_uuid: str | None = None,
) -> dict:
    state = work / "state.tar"
    if not state.is_file():
        raise MigrateError(f"{state} missing - run harvest first")
    harvest_report = json.loads((work / "harvest.json").read_text(encoding="utf-8"))
    decisions: dict = {"dropped": [], "new_version": new_version}

    shipped = None
    if shipped_system_conf is not None:
        shipped = shipped_system_conf.read_text(encoding="utf-8", errors="replace")
    elif new_root is not None:
        for rel in (SHIPPED_SYSTEM_CONF, SYSTEM_CONF):
            if (new_root / rel).is_file():
                shipped = (new_root / rel).read_text(encoding="utf-8", errors="replace")
                break

    fstab_uuids = {
        mnt: uuid for mnt, uuid in (("/", root_uuid), ("/boot", boot_uuid)) if uuid
    }
    kept = 0
    with tarfile.open(state, "r") as src, tarfile.open(out_overlay, "w:gz") as dst:
        for ti in src:
            rel = _norm(ti.name)
            if _under(rel, DROP_PREFIXES):
                decisions["dropped"].append(rel)
                continue
            if rel.startswith("etc/init.d/") and not _keep_init_script(
                rel, new_root, decisions
            ):
                continue
            ti.name = rel
            if ti.isfile() and rel not in (FSTAB, SYSTEM_CONF):
                payload = src.extractfile(ti)
                if payload is not None:
                    with payload:
                        dst.addfile(ti, payload)
                    kept += 1
                    continue
            data = None
            if ti.isfile():
                fh = src.extractfile(ti)
                data = fh.read() if fh else b""
            if rel == FSTAB and data is not None and fstab_uuids:
                data = rewrite_fstab(
                    data.decode("utf-8", "replace"), fstab_uuids, decisions
                ).encode("utf-8")
                ti.size = len(data)
            if rel == SYSTEM_CONF and data is not None:
                data = merge_system_conf(
                    data.decode("utf-8", "replace"), shipped, new_version, decisions
                ).encode("utf-8")
                ti.size = len(data)
            ti.name = rel
            dst.addfile(ti, io.BytesIO(data) if data is not None else None)
            kept += 1
    decisions["members_kept"] = kept
    decisions["members_dropped"] = len(decisions["dropped"])
    decisions["dropped"] = _summarise(decisions["dropped"])
    decisions["overlay"] = str(out_overlay)
    decisions["overlay_name"] = harvest_report.get("overlay_name")
    (work / "migrate.json").write_text(
        json.dumps(decisions, indent=2) + "\n", encoding="utf-8"
    )
    return decisions


def _apply_meta(path: Path, entry: dict, chown: bool, warnings: list[str]) -> None:
    os.chmod(path, int(entry["mode"]))
    if chown and hasattr(os, "chown"):
        try:
            os.chown(path, int(entry["uid"]), int(entry["gid"]))
        except PermissionError:
            warnings.append(f"cannot chown {entry['path']} (not root?)")


def restore_extras(work: Path, root: Path, chown: bool = True) -> dict:
    report = json.loads((work / "harvest.json").read_text(encoding="utf-8"))
    src_root = work / "root-extras"
    restored: list[str] = []
    warnings: list[str] = []
    for raw in report.get("root_extras") or []:
        rel = _norm(raw["path"])
        if not rel:
            continue
        target = root / rel
        if target.is_symlink():
            raise MigrateError(f"refusing to restore over a symlink: {target}")
        src = src_root / rel
        entry = dict(raw)
        if entry.get("type", "file") == "dir":
            if target.exists() and not target.is_dir():
                raise MigrateError(f"{target} exists and is not a directory")
            existed = target.is_dir()
            target.mkdir(parents=True, exist_ok=True)
            if existed and entry.get("ancestor"):
                continue
            entry.setdefault("mode", 0o755)
            _apply_meta(target, entry, chown, warnings)
            continue
        if not src.is_file():
            raise MigrateError(f"harvest lists {rel} but holds no copy of it")
        entry.setdefault("mode", stat.S_IMODE(src.stat().st_mode))
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.parent / f".{target.name}.gadnet-restore"
        tmp.write_bytes(src.read_bytes())
        _apply_meta(tmp, entry, chown, warnings)
        os.replace(tmp, target)
        restored.append(rel)
    return {"restored": restored, "warnings": warnings}


def _summarise(paths: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for p in paths:
        for prefix in DROP_PREFIXES:
            if p == prefix or p.startswith(prefix + "/"):
                counts[prefix] = counts.get(prefix, 0) + 1
                break
    return counts


RESTORE_RUNLEVELS = {
    "boot": (
        "root",
        "localmount",
        "networking",
        "syslog",
        "klogd",
        "sysctl",
        "mount-boot-media",
        "overlay-check",
        "gadnet-initd-sync",
        "gadnet-update-recover",
        "load-bridge-modules",
    ),
    "default": (
        "bridge-interfaces",
        "redis",
        "dnsmasq",
        "unbound",
        "iptables-base",
        "iptables-zones",
        "gadnet",
        "gadnet-worker",
        "gadnet-enforcer",
        "gadnet-browser-gateway",
        "crond",
    ),
}


def _root_path(root: Path, rel: str) -> Path:
    if (
        not root.is_absolute()
        or ".." in root.parts
        or any(parent.is_symlink() for parent in (root, *root.parents))
    ):
        raise MigrateError(f"unsafe restored root path: {root}")
    path = root
    for part in PurePosixPath(_norm(rel)).parts:
        path = path / part
        if path.is_symlink():
            raise MigrateError(f"refusing symlink in restored service path: {path}")
    return path


def restore_services(root: Path, chown: bool = True) -> dict:
    complete = _root_path(root, "etc/gadnet/.first-boot-completed").is_file()
    stage1 = _root_path(root, "etc/gadnet/.stage1-completed").is_file()
    if not (complete or stage1):
        raise MigrateError("restored root has no Stage 1/2 completion marker")
    if (
        not _root_path(root, "etc/machine-id").is_file()
        or not (root / "etc/machine-id").read_text().strip()
    ):
        raise MigrateError(
            "restored machine-id is missing; refusing to replace router identity"
        )

    for name in ("first-boot-stage1.sh", "first-boot-stage2.sh"):
        script = _root_path(root, f"opt/gadnet/scripts/deployment/first-boot/{name}")
        if not script.is_file():
            raise MigrateError(f"new image lacks {name}")
        if chown:
            os.chown(script, 0, 0)
        script.chmod(0o755)

    levels = _root_path(root, "etc/runlevels")
    required = RESTORE_RUNLEVELS if complete else {"default": ("first-boot-stage2",)}
    for level, names in required.items():
        directory = _root_path(root, f"etc/runlevels/{level}")
        directory.mkdir(parents=True, exist_ok=True)
        for name in names:
            link = directory / name
            if link.exists() and not link.is_symlink():
                raise MigrateError(f"invalid runlevel entry: {link}")
            if not link.is_symlink():
                link.symlink_to(f"/etc/init.d/{name}")

    names = {"first-boot", "first-boot-stage2"}
    checked = 0
    for directory in levels.iterdir():
        if directory.is_symlink() or not directory.is_dir():
            raise MigrateError(f"invalid runlevel directory: {directory}")
        for link in directory.iterdir():
            expected = f"/etc/init.d/{link.name}"
            target = os.readlink(link) if link.is_symlink() else ""
            actual = posixpath.normpath(
                posixpath.join(f"/etc/runlevels/{directory.name}", target)
            )
            if actual != expected:
                raise MigrateError(f"invalid runlevel service link: {link}")
            names.add(link.name)
            checked += 1

    refreshed = []
    for name in sorted(names):
        src = _root_path(root, f"opt/gadnet/scripts/deployment/init.d/{name}")
        dst = _root_path(root, f"etc/init.d/{name}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_file():
            fd, temp = tempfile.mkstemp(prefix=f".{name}.", dir=dst.parent)
            try:
                with os.fdopen(fd, "wb") as out, src.open("rb") as source:
                    shutil.copyfileobj(source, out)
                    out.flush()
                    os.fsync(out.fileno())
                os.chmod(temp, 0o755)
                if chown:
                    os.chown(temp, 0, 0)
                os.replace(temp, dst)
                refreshed.append(name)
            finally:
                if os.path.exists(temp):
                    os.unlink(temp)
        if not dst.is_file():
            raise MigrateError(f"registered service script missing from image: {name}")
        if b"\r\n" in dst.read_bytes():
            raise MigrateError(f"CRLF in registered service: {name}")
        if chown:
            os.chown(dst, 0, 0)
        dst.chmod(0o755)
    return {
        "stage1_script": True,
        "stage2_script": True,
        "provisioning_complete": complete,
        "stage2_pending": not complete,
        "runlevel_links_checked": checked,
        "services_refreshed": refreshed,
    }


def check_root_space(overlay: Path, root: Path) -> dict:
    fs = os.statvfs(root)
    block = fs.f_frsize or fs.f_bsize
    needed, inodes = 64 * 1024 * 1024, 128
    with tarfile.open(overlay, "r|gz") as archive:
        for member in archive:
            inodes += 1
            needed += max(1, (member.size + block - 1) // block) * block
    available = fs.f_bavail * block
    if needed > available or (fs.f_files and inodes > fs.f_favail):
        raise MigrateError(
            f"insufficient root capacity: need {needed} bytes/{inodes} inodes, "
            f"available {available} bytes/{fs.f_favail} inodes; "
            "expand the root filesystem before restoring"
        )
    return {
        "root_bytes_required": needed,
        "root_inodes_required": inodes,
        "root_bytes_available": available,
        "root_inodes_available": fs.f_favail,
    }


def _restore_history_files(root: Path, work: Path) -> tuple[int, int]:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(root, flags)
    restored = already_present = 0
    try:
        for component in _GENERAL.split("/"):
            child = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        owner = os.fstat(directory)
        for payload in work.iterdir():
            os.chown(payload, owner.st_uid, owner.st_gid)
        os.sync()
        for payload in work.iterdir():
            try:
                os.link(payload, payload.name, dst_dir_fd=directory)
            except FileExistsError:
                already_present += 1
            else:
                restored += 1
        os.fsync(directory)
    finally:
        os.close(directory)
    return restored, already_present


def recover_offline_data(root: Path, staging: Path) -> dict:
    import fcntl

    reports = []
    with (staging / "recovery.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"recovery": "already running"}

        work = staging / ".recovery-work"
        if work.exists():
            shutil.rmtree(work)
        for pending in sorted(staging.glob("pending-*.tgz")):
            match = re.fullmatch(r"pending-([0-9a-f]{64})\.tgz", pending.name)
            if match is None:
                continue
            with pending.open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != match[1]:
                    raise MigrateError(
                        f"checksum mismatch for queued overlay: {pending.name}"
                    )
            archived = staging / f"recovered-{match[1]}.tar"
            work.mkdir(mode=0o700)
            history = work / "history"
            history.mkdir()
            old_logs = work / "logs.tar"
            log_entries = 0
            restored = already_present = 0
            try:
                rules = read_lbu_rules(None, pending)
                with tarfile.open(pending, "r|gz") as src, tarfile.open(
                    old_logs, "w"
                ) as dst:
                    for ti in src:
                        rel = _norm(ti.name)
                        if not _defer_overlay_member(rel, ti) or rules.excluded(rel):
                            continue
                        payload = src.extractfile(ti) if ti.isfile() else None
                        if _under(rel, _ARCHIVE_DIRS):
                            ti.name = rel
                            ti.pax_headers.pop("path", None)
                            dst.addfile(ti, payload)
                            log_entries += 1
                        else:
                            path = history / PurePosixPath(rel).name
                            with path.open("wb") as target:
                                shutil.copyfileobj(payload, target)
                            path.chmod(0o600)
                            os.utime(path, (ti.mtime, ti.mtime))
                        if payload is not None:
                            payload.close()
                if any(history.iterdir()):
                    restored, already_present = _restore_history_files(root, history)
                if log_entries:
                    old_logs.replace(archived)
            finally:
                shutil.rmtree(work)
            os.sync()
            pending.unlink()
            reports.append(
                {
                    "restored_records": restored,
                    "existing_records": already_present,
                    "archived_entries": log_entries,
                    "archive": str(archived) if log_entries else None,
                }
            )
    return {"offline_data_recovery": reports}


def _main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("harvest", help="read the old card into a work directory")
    h.add_argument("--out", type=Path, required=True)
    h.add_argument(
        "--old-boot", type=Path, help="mounted FAT boot partition of the old card"
    )
    h.add_argument(
        "--old-root", type=Path, help="mounted ext4 root of the old card (optional)"
    )
    h.add_argument(
        "--old-apkovl", type=Path, help="an overlay file instead of --old-boot"
    )
    h.add_argument(
        "--extras-root",
        type=Path,
        help="a tree holding only the root extras (instead of --old-root)",
    )
    h.add_argument(
        "--offline-boot", action="store_true", help="restore startup data only"
    )

    d = sub.add_parser("recover-offline-data", help="restore deferred offline data")
    d.add_argument("--root", type=Path, required=True)
    d.add_argument("--staging", type=Path, required=True)

    x = sub.add_parser("restore-extras", help="put the root extras onto a root")
    x.add_argument("--work", type=Path, required=True)
    x.add_argument("--root", type=Path, required=True)
    x.add_argument("--no-chown", action="store_true")

    v = sub.add_parser(
        "restore-services", help="restore and verify Stage 1/2 service setup"
    )
    v.add_argument("--root", type=Path, required=True)
    v.add_argument("--no-chown", action="store_true")

    c = sub.add_parser(
        "check-root-space", help="check expanded root capacity before merge"
    )
    c.add_argument("--overlay", type=Path, required=True)
    c.add_argument("--root", type=Path, required=True)

    m = sub.add_parser("migrate", help="write the overlay for the new image")
    m.add_argument("--work", type=Path, required=True)
    m.add_argument("--out", type=Path, required=True, help="overlay .tar.gz to write")
    m.add_argument("--new-version", required=True)
    m.add_argument("--new-root", type=Path, help="mounted ext4 root of the NEW card")
    m.add_argument(
        "--shipped-system-conf", type=Path, help="config/system.conf of the release"
    )
    m.add_argument("--root-uuid", help="UUID of the NEW card's ext4 root (fstab)")
    m.add_argument("--boot-uuid", help="UUID of the NEW card's FAT boot (fstab)")

    a = ap.parse_args(argv)
    try:
        if a.cmd == "harvest":
            r = harvest(
                a.out,
                a.old_boot,
                a.old_root,
                a.old_apkovl,
                a.extras_root,
                offline_boot=a.offline_boot,
            )
        elif a.cmd == "recover-offline-data":
            r = recover_offline_data(a.root, a.staging)
        elif a.cmd == "restore-extras":
            r = restore_extras(a.work, a.root, chown=not a.no_chown)
        elif a.cmd == "restore-services":
            r = restore_services(a.root, chown=not a.no_chown)
        elif a.cmd == "check-root-space":
            r = check_root_space(a.overlay, a.root)
        else:
            r = migrate(
                a.work,
                a.out,
                a.new_version,
                a.new_root,
                a.shipped_system_conf,
                a.root_uuid,
                a.boot_uuid,
            )
    except (MigrateError, OSError, tarfile.TarError) as exc:
        print(f"apkovl_migrate: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(r, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
