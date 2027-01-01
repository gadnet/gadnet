#!/usr/bin/env python3
"""Pack the Python libraries and Alpine packages of one release for an OTA.

Runs against the root file system of the image being released, so a router
updated over the network ends up with exactly what a fresh card has. The
device side is ``scripts/lib/system-payload.sh``.

``plan`` prints the ``name=version`` archives to collect: every package of the
image except the image-only ones, at the versions installed in it. ``pack``
writes
``gadnet-system-<version>.tar.gz`` and ``gadnet-system-<version>.json``; the
latter feeds build_update_bundle.py and the signed manifest.

Two kinds of constraint go out. ``name>=version`` is a requirement (the
packages named in release-apk-requires.conf / release-apk-security.conf): the
router installs it or refuses the release. ``~name>=version`` is an upgrade:
applied when the router has the package, never a reason to refuse. Routers
from before 2026-12-29 skip the entries that start with ``~``.

libc, PID 1, kernel and firmware never travel this way: a bad one cannot be
repaired over the network. Neither does Redis, which holds the router's data.

Standard library only - it runs in the image build environment.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path

SCHEMA = 1
NEVER = frozenset(
    {
        "musl",
        "musl-utils",
        "busybox",
        "busybox-binsh",
        "linux-rpi",
        "linux-firmware",
        "raspberrypi-bootloader",
    }
)
IMAGE_ONLY_PREFIXES = ("linux-firmware-", "linux-rpi-", "raspberrypi-bootloader-")
IMAGE_ONLY = frozenset({"redis", "redis-openrc"})
MAX_PAYLOAD_BYTES = 512 * 1024 * 1024
NAME = re.compile(r"^[a-z0-9][a-z0-9+._-]*$")
IMPORTS = (
    "fastapi",
    "uvicorn",
    "pydantic",
    "pydantic_settings",
    "redis",
    "jwt",
    "argon2",
    "cryptography.hazmat.bindings._rust",
    "aiohttp",
    "psutil",
    "jinja2",
)
VERSION = re.compile(r"^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.]+)?$")


def installed_packages(rootfs: Path) -> dict[str, dict]:
    packages: dict[str, dict] = {}
    text = (rootfs / "lib/apk/db/installed").read_text("utf-8", "replace")
    for block in text.split("\n\n"):
        fields = dict(
            line.split(":", 1) for line in block.splitlines() if line[1:2] == ":"
        )
        if "P" in fields and "V" in fields:
            packages[fields["P"]] = {
                "version": fields["V"],
                "depends": fields.get("D", "").split(),
                "provides": fields.get("p", "").split(),
            }
    if not packages:
        raise SystemExit(f"no installed packages found under {rootfs}")
    return packages


def required_names(configs: list[Path]) -> list[str]:
    names: list[str] = []
    for config in configs:
        for raw in config.read_text("utf-8").splitlines():
            entry = raw.split("#", 1)[0].strip().lstrip("~")
            name = re.split(r"[<>=~]", entry, maxsplit=1)[0]
            if name and NAME.match(name) and name not in names:
                names.append(name)
    return names


def closure(packages: dict[str, dict], names: list[str]) -> list[str]:
    provider = {name: name for name in packages}
    for name, info in packages.items():
        for provided in info["provides"]:
            provider.setdefault(provided.split("=", 1)[0], name)
    found: set[str] = set()
    queue = [name for name in names if name in packages]
    while queue:
        name = queue.pop()
        if name in found or name in NEVER:
            continue
        found.add(name)
        for dependency in packages[name]["depends"]:
            if dependency.startswith("!"):
                continue
            wanted = re.split(r"[<>=~]", dependency, maxsplit=1)[0]
            if wanted in provider:
                queue.append(provider[wanted])
    return sorted(found)


def image_only(packages: dict[str, dict]) -> set[str]:
    held = {
        name
        for name in packages
        if name in NEVER or name in IMAGE_ONLY or name.startswith(IMAGE_ONLY_PREFIXES)
    }
    while True:
        locked = {
            name
            for name, info in packages.items()
            if name not in held
            and any(
                dependency.partition("=")[0] in held
                for dependency in info["depends"]
                if re.match(r"^[a-z0-9][a-z0-9+._-]*=", dependency)
            )
        }
        if not locked:
            return held
        held |= locked


def archives(packages: dict[str, dict], names: list[str]) -> list[str]:
    return sorted(
        set(closure(packages, names)) | (set(packages) - image_only(packages))
    )


def constraints(packages: dict[str, dict], names: list[str]) -> list[str]:
    required = {name for name in names if name in packages and name not in NEVER}
    upgrades = set(packages) - image_only(packages) - required
    return [f"{name}>={packages[name]['version']}" for name in sorted(required)] + [
        f"~{name}>={packages[name]['version']}" for name in sorted(upgrades)
    ]


def python_version(venv: Path) -> str:
    found = sorted(venv.glob("lib/python3.*/site-packages"))
    if len(found) != 1:
        raise SystemExit(f"{venv} holds {len(found)} Python library directories")
    return found[0].parent.name.removeprefix("python")


def venv_files(venv: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for path in sorted(venv.rglob("*")):
        rel = path.relative_to(venv)
        if rel.parts[0] not in ("bin", "lib") or "__pycache__" in rel.parts:
            continue
        if path.is_symlink():
            if rel.parts[0] == "bin":
                continue
            raise SystemExit(f"{path} is a link; the device refuses links")
        if not path.is_file():
            continue
        if re.search(r"[\x00-\x1f\x7f]", rel.as_posix()):
            raise SystemExit(f"control character in {path}")
        files[f"system/venv/{rel.as_posix()}"] = path
    if not files:
        raise SystemExit(f"{venv} is empty")
    return files


def write_archive(out: Path, files: dict[str, Path | bytes], mtime: int) -> int:
    directories: set[str] = set()
    for name in files:
        parent = name.rpartition("/")[0]
        while parent:
            directories.add(parent)
            parent = parent.rpartition("/")[0]
    total = 0
    with out.open("wb") as raw, gzip.GzipFile(
        filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6
    ) as packed, tarfile.open(
        fileobj=packed, mode="w", format=tarfile.GNU_FORMAT
    ) as tar:
        for name in sorted(directories):
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, mtime
            tar.addfile(info)
        for name in sorted(files):
            source = files[name]
            data = source if isinstance(source, bytes) else source.read_bytes()
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), mtime
            info.mode = 0o755 if name.startswith("system/venv/bin/") else 0o644
            tar.addfile(info, io.BytesIO(data))
            total += (len(data) + 4095) // 4096 * 4
    return total + 4 * len(directories)


def pack(args: argparse.Namespace) -> dict:
    if not VERSION.match(args.version):
        raise SystemExit(f"{args.version!r} is not a release version")
    rootfs: Path = args.rootfs
    venv = rootfs / args.home.strip("/") / "venv"
    lock = args.lock.read_bytes()
    installed_lock = (rootfs / args.home.strip("/") / "requirements.lock").read_bytes()
    if lock != installed_lock:
        raise SystemExit("the image was built from another requirements.lock")

    packages = installed_packages(rootfs)
    names = required_names(args.requires)
    files: dict[str, Path | bytes] = dict(venv_files(venv))
    files["system/requirements.lock"] = lock
    files["system/imports"] = ("\n".join(IMPORTS) + "\n").encode()
    index = args.apk_dir / "APKINDEX.tar.gz"
    if not index.is_file():
        raise SystemExit(f"no {index}")
    files["system/apk/APKINDEX.tar.gz"] = index
    for name in archives(packages, names):
        archive = args.apk_dir / f"{name}-{packages[name]['version']}.apk"
        if not archive.is_file():
            raise SystemExit(f"package archive missing: {archive.name}")
        files[f"system/apk/{archive.name}"] = archive

    args.output.mkdir(parents=True, exist_ok=True)
    out = args.output / f"gadnet-system-{args.version}.tar.gz"
    unpacked = write_archive(out, files, args.mtime)
    if out.stat().st_size > MAX_PAYLOAD_BYTES:
        size = out.stat().st_size
        out.unlink()
        raise SystemExit(
            f"the payload is {size} bytes; routers refuse more than {MAX_PAYLOAD_BYTES}"
        )
    digest = hashlib.sha256()
    with out.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    info = {
        "schema_version": SCHEMA,
        "version": args.version,
        "file": out.name,
        "sha256": digest.hexdigest(),
        "size": out.stat().st_size,
        "requirements_sha256": hashlib.sha256(lock).hexdigest(),
        "python": python_version(venv),
        "arch": args.arch,
        "unpacked_kb": unpacked,
        "packages": constraints(packages, names),
    }
    (args.output / f"gadnet-system-{args.version}.json").write_text(
        json.dumps(info, indent=2, sort_keys=True) + "\n", "utf-8", newline="\n"
    )
    return info


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("plan", "pack"):
        sub = commands.add_parser(command)
        sub.add_argument("--rootfs", type=Path, required=True)
        sub.add_argument("--requires", type=Path, action="append", required=True)
        if command == "plan":
            continue
        sub.add_argument("--version", required=True)
        sub.add_argument("--home", default="/opt/gadnet")
        sub.add_argument("--lock", type=Path, required=True)
        sub.add_argument("--apk-dir", type=Path, required=True)
        sub.add_argument("--arch", default="aarch64")
        sub.add_argument("--mtime", type=int, default=0)
        sub.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "plan":
        packages = installed_packages(args.rootfs)
        for name in archives(packages, required_names(args.requires)):
            print(f"{name}={packages[name]['version']}")
        return 0
    info = pack(args)
    print(f"system payload: {info['file']} ({info['size']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
