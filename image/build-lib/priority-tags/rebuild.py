#!/usr/bin/env python3
"""Rebuild the release's VLAN action from pinned Alpine headers and Linux sources."""

import argparse
import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

ABI = "6.18.64-0-rpi"
HEADERS_SHA256 = "cac003e259beede4eb557f9c21b657197424d0649a1dd628bfc368a2b7655121"
MUSL_SHA256 = "2e17864102278d9049c3a56f1bceed9e8cf287065617e579325123443daed8a5"
SOURCES = {
    "linux-6.18.tar.xz": "88599ffdec96d150c1feb9b261ba93bb0301a9d0e1ad6bef7aeab1f5372cbfc57d8b43c7e902bd8f76921d1dbd8189663c142ea869e51d0e2b483b150ee00fe0",
    "patch-6.18.64.xz": "5bb845a5c20b1b4b5136f1f136047314c38e618e2cacfc1eb4b79a9f15654b38c7aa5952e7c197650ebbb373c0b84ad712ba30c0d0ede40b907146b6edb68e61",
}


def checked(path, expected, algorithm="sha256"):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, algorithm).hexdigest() != expected:
            raise ValueError(f"Digest mismatch: {path.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headers-apk", type=Path, required=True)
    parser.add_argument("--musl-apk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    checked(args.headers_apk, HEADERS_SHA256)
    checked(args.musl_apk, MUSL_SHA256)
    with tempfile.TemporaryDirectory(prefix="gadnet-vlan-build-") as temporary:
        root = Path(temporary)
        headers = root / "headers"
        headers.mkdir()
        with tarfile.open(args.headers_apk) as archive:
            archive.extractall(
                headers,
                members=[m for m in archive if m.name.startswith("usr/src/")],
                filter="data",
            )
        loader = root / "ld-musl-aarch64.so.1"
        with tarfile.open(args.musl_apk) as archive:
            loader.write_bytes(archive.extractfile("lib/ld-musl-aarch64.so.1").read())
        loader.chmod(0o755)
        for binary in headers.rglob("*"):
            if (
                binary.is_file()
                and not binary.is_symlink()
                and binary.stat().st_mode & 0o111
            ):
                data = binary.read_bytes()
                if data.startswith(b"\x7fELF") and b"/lib/ld-musl-aarch64.so.1" in data:
                    original = binary.with_name(binary.name + ".musl")
                    binary.rename(original)
                    binary.write_text(f'#!/bin/sh\nexec "{loader}" "{original}" "$@"\n')
                    binary.chmod(0o755)
        for name, digest in SOURCES.items():
            target = root / name
            subprocess.run(
                [
                    "curl",
                    "-fsS",
                    "--proto",
                    "=https",
                    f"https://cdn.kernel.org/pub/linux/kernel/v6.x/{name}",
                    "-o",
                    str(target),
                ],
                check=True,
            )
            checked(target, digest, "sha512")
        module = root / "net/sched"
        module.mkdir(parents=True)
        with tarfile.open(root / "linux-6.18.tar.xz") as archive:
            (module / "act_vlan.c").write_bytes(
                archive.extractfile("linux-6.18/net/sched/act_vlan.c").read()
            )
        import lzma

        patch = root / "patch.diff"
        patch.write_bytes(lzma.decompress((root / "patch-6.18.64.xz").read_bytes()))
        subprocess.run(
            ["git", "apply", "--include=net/sched/act_vlan.c", str(patch)],
            cwd=root,
            check=True,
        )
        (module / "Makefile").write_text("obj-m += act_vlan.o\n")
        environment = dict(
            os.environ,
            KBUILD_BUILD_TIMESTAMP="1970-01-01",
            KBUILD_BUILD_USER="gadnet",
            KBUILD_BUILD_HOST="builder",
        )
        subprocess.run(
            [
                "make",
                "-C",
                str(headers / "usr/src" / f"linux-headers-{ABI}"),
                f"M={module}",
                "ARCH=arm64",
                "CC=gcc",
                "HOSTCC=gcc",
                "-j1",
                "modules",
            ],
            env=environment,
            check=True,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(module / "act_vlan.ko", args.output)
        shutil.copyfile(module / "act_vlan.c", args.output.with_suffix(".c"))
        print(hashlib.sha256(args.output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
