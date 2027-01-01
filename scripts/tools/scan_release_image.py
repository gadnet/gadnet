#!/usr/bin/env python3
"""Check a finished image for secrets and private data before it is published.

    sudo python3 scripts/tools/scan_release_image.py IMAGE.img[.gz|.xz] \
        --private-patterns FILE

Two passes. The raw pass reads every byte of the image, so it also sees what a
deleted file left in free blocks. The file pass mounts both partitions read
only, looks inside gzip and tar files and refuses names that belong to one
installed router. Any finding makes the exit status 1.

The mount needs root on Linux; ``--raw-only`` skips it.
"""

import argparse
import contextlib
import functools
import gzip
import lzma
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import BinaryIO

sys.path.insert(0, str(Path(__file__).resolve().parent))
from export_public_tree import (  # noqa: E402
    PRIVATE_PATTERNS,
    digest,
    find,
    leaks,
    private_values,
)

CHUNK = 16 << 20
OVERLAP = 4096
MAX_FILE = 512 << 20
ROUTER_ONLY = re.compile(
    r"(?:^|/)(?:ssh_host_[^/]*_key|\.keypass|\.master\.key|config\.env"
    r"|\.setup-complete|\.env(?:\.local)?|fleet-attestation\.key"
    r"|device-identity\.key|root_ca\.key|\.(?:ash|bash|python)_history"
    r"|id_(?:rsa|ed25519)|[^/]*\.apkovl\.tar\.gz|dump\.rdb"
    r"|dnsmasq\.leases)$"
    r"|^etc/ssh/gadnet/authorized_keys/.|^etc/wpa_supplicant/.*\.conf$"
)


def open_image(path: Path) -> BinaryIO:
    if path.suffix == ".gz":
        return gzip.open(path, "rb")  # type: ignore[return-value]
    if path.suffix == ".xz":
        return lzma.open(path, "rb")  # type: ignore[return-value]
    return path.open("rb")


def unpack(stream: BinaryIO, target: Path) -> None:
    size = 0
    with target.open("wb") as copy:
        while chunk := stream.read(CHUNK):
            if chunk.count(0) == len(chunk):
                copy.seek(len(chunk), os.SEEK_CUR)
            else:
                copy.write(chunk)
            size += len(chunk)
        copy.truncate(size)


def scan_raw(
    stream: BinaryIO, private: list[bytes], published: frozenset[bytes] = frozenset()
) -> list[str]:
    problems: list[str] = []
    tail, start = b"", 0
    while chunk := stream.read(CHUNK):
        empty = chunk.count(0) == len(chunk)
        data = tail + chunk
        base = start - len(tail)
        found = [] if empty else find(data, private, published)
        problems += [
            f"raw image, byte {base + begin}: {what}"
            for begin, end, what in found
            if end > len(tail)
        ]
        start += len(chunk)
        tail = data[-OVERLAP:]
    return problems


def published_keys(root: Path) -> frozenset[bytes]:
    digests = set()
    for library in root.glob("usr/lib/libgnutls.so*"):
        data = library.read_bytes()
        digests |= {digest(data[begin:end]) for begin, end, _kind in find(data, [])}
    return frozenset(digests)


def scan_file(
    root: Path, name: str, private: list[bytes], published: frozenset[bytes]
) -> list[str]:
    path = root / name
    problems = []
    size = path.stat().st_size
    if ROUTER_ONLY.search(name) or (name == "etc/machine-id" and size):
        problems.append(f"{name}: belongs to one router")
    if size > MAX_FILE:
        print(f"  note: {name} is {size >> 20} MB, not unpacked")
        return problems
    return problems + leaks(name, path.read_bytes(), private, published)


def scan_tree(
    root: Path, private: list[bytes], published: frozenset[bytes] = frozenset()
) -> list[str]:
    names = [
        Path(folder, name).relative_to(root).as_posix()
        for folder, _dirs, files in os.walk(root)
        for name in files
    ]
    names = [n for n in names if not (root / n).is_symlink() and (root / n).is_file()]
    check = functools.partial(scan_file, root, private=private, published=published)
    if len(names) < 1000:
        return [problem for name in names for problem in check(name)]
    with ProcessPoolExecutor(max(1, (os.cpu_count() or 2) // 2)) as pool:
        return [p for found in pool.map(check, names, chunksize=32) for p in found]


@contextlib.contextmanager
def mounted(image: Path) -> Iterator[list[Path]]:

    def run(*command: str) -> str:
        done = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True)
        return done.stdout.strip()

    device = run("losetup", "--find", "--show", "--read-only", "--partscan", str(image))
    base = Path(tempfile.mkdtemp(prefix="gadnet-scan-"))
    points: list[Path] = []
    try:
        names = run("lsblk", "-lnpo", "NAME,TYPE", device).splitlines()
        partitions = [row.split()[0] for row in names if row.split()[1] == "part"]
        if not partitions:
            raise SystemExit(f"{image} has no partitions")
        for partition in partitions:
            point = base / Path(partition).name
            point.mkdir()
            kind = run("blkid", "-o", "value", "-s", "TYPE", partition)
            options = "ro,noload" if kind == "ext4" else "ro"
            run("mount", "-o", options, partition, str(point))
            points.append(point)
        yield points
    finally:
        for point in points:
            subprocess.run(["umount", str(point)], check=False)
        subprocess.run(["losetup", "--detach", device], check=False)
        for leftover in base.iterdir():
            leftover.rmdir()
        base.rmdir()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("image", type=Path)
    parser.add_argument("--private-patterns", type=Path, default=PRIVATE_PATTERNS)
    parser.add_argument("--raw-only", action="store_true")
    parser.add_argument("--work", type=Path, help="directory for the unpacked image")
    args = parser.parse_args(argv)
    if not args.private_patterns.is_file():
        parser.error(f"{args.private_patterns} is missing, list private values there")
    private = private_values(args.private_patterns)

    work = Path(tempfile.mkdtemp(prefix="gadnet-image-", dir=args.work))
    try:
        plain = args.image
        if args.image.suffix in {".gz", ".xz"}:
            plain = work / "image.img"
            with open_image(args.image) as stream:
                unpack(stream, plain)
        problems = []
        published: frozenset[bytes] = frozenset()
        if not args.raw_only:
            with mounted(plain) as points:
                for point in points:
                    published |= published_keys(point)
                for point in points:
                    found = scan_tree(point, private, published)
                    problems += [f"{point.name}/{problem}" for problem in found]
        with plain.open("rb") as stream:
            problems += scan_raw(stream, private, published)
    finally:
        shutil.rmtree(work)
    for problem in problems:
        print(f"  {problem}")
    print(f"NOT FIT TO PUBLISH: {len(problems)} finding(s)" if problems else "OK")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
