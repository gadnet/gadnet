"""Bounded synthetic encrypted-read and live read-only nft benchmarks.

Load selected production definitions without application startup. Never read
the router's encrypted store or export its rules, keys or addresses.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import json
import logging
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any


def definitions(path: Path, class_name: str, methods: set[str], namespace: dict):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    cls = next(
        n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == class_name
    )
    cls.bases = []
    cls.body = [n for n in cls.body if getattr(n, "name", "") in methods]
    module = ast.Module(body=[cls], type_ignores=[])
    exec(  # noqa: S102
        compile(ast.fix_missing_locations(module), str(path), "exec"), namespace
    )  # noqa: S102
    return namespace[class_name]


def load_reader(path: Path, **extra):
    from collections.abc import Callable

    namespace = dict(
        asyncio=asyncio,
        Path=Path,
        Any=Any,
        Callable=Callable,
        get_module_logger=lambda _: logging.getLogger(__name__),
        __name__=__name__,
        **extra,
    )
    return definitions(
        path,
        "EncryptedFileBackend",
        {
            "_read_decrypt_file_sync",
            "_load_encrypted_file_unlocked",
            "_run_locked_file_io",
        },
        namespace,
    )


def load_state(path: Path, nft):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    tree.body = [
        n
        for n in tree.body
        if not isinstance(n, (ast.Import, ast.ImportFrom))
        and getattr(n, "name", "") != "_cache_seconds"
    ]
    from dataclasses import dataclass, field

    names = SimpleNamespace(
        FAMILY="inet",
        TABLE="gadnet",
        BASE_INPUT="input",
        BASE_PREROUTING="prerouting",
        BASE_NAT_OUTPUT="nat_output",
        BASE_POSTROUTING="postrouting",
        PREROUTING_DISPATCH=(),
        NAT_OUTPUT_DISPATCH=(),
        POSTROUTING_DISPATCH=(),
    )
    namespace = {
        "asyncio": asyncio,
        "time": time,
        "dataclass": dataclass,
        "field": field,
        "Any": Any,
        "nft": nft,
        "names": names,
        "_cache_seconds": lambda: 25,
    }
    exec(compile(tree, str(path), "exec"), namespace)  # noqa: S102
    return SimpleNamespace(**namespace)


async def encrypted_reads(before: Path, after: Path, count: int):
    import aiofiles
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    cipher = AESGCM(AESGCM.generate_key(bit_length=256))
    nonce = b"\0" * 12
    expected = {"benchmark": "synthetic" * 64}
    payload = cipher.encrypt(nonce, json.dumps(expected).encode(), None)

    def decrypt(raw):
        return json.loads(cipher.decrypt(nonce, raw, None))

    async def decrypt_async(raw):
        return await asyncio.to_thread(decrypt, raw)

    rows = []
    with tempfile.TemporaryDirectory(prefix="gadnet-read-benchmark-") as directory:
        files = [Path(directory) / f"sample-{i}.enc" for i in range(count)]
        for path in files:
            path.write_bytes(payload)
        for label, source in [("before", before), ("after", after)]:
            reader = load_reader(source, aiofiles=aiofiles)()
            reader._decrypt_data_sync = decrypt
            reader._decrypt_data = decrypt_async
            reader._failed_files = set()
            reader._recovered_dirs = set()
            wall, cpu = [], []
            for _ in range(3):
                started, cpu_start = time.perf_counter(), time.process_time()
                for path in files:
                    assert await reader._load_encrypted_file_unlocked(path) == expected
                wall.append(time.perf_counter() - started)
                cpu.append(time.process_time() - cpu_start)
            rows.append(
                {
                    "version": label,
                    "files": count,
                    "wall_seconds": wall,
                    "cpu_seconds": cpu,
                }
            )
    return rows


async def firewall_reads(before: Path, after: Path):
    import resource

    rows = []
    for label, source in [("before", before), ("after", after)]:
        calls = []

        async def list_table(**_):
            started = time.perf_counter()
            proc = await asyncio.create_subprocess_exec(
                "nft",
                "-j",
                "-t",
                "list",
                "table",
                "inet",
                "gadnet",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            raw, _ = await proc.communicate()
            if proc.returncode:
                raise RuntimeError("Read-only nft listing failed")
            data = json.loads(raw)
            calls.append(
                {
                    "bytes": len(raw),
                    "rules": sum("rule" in item for item in data.get("nftables", [])),
                    "wall_seconds": time.perf_counter() - started,
                }
            )
            return data

        nft = SimpleNamespace(
            write_generation=lambda: 0,
            list_table=list_table,
            rules_from=lambda data: [
                i["rule"] for i in data["nftables"] if "rule" in i
            ],
        )
        state = load_state(source, nft)
        started, cpu = time.perf_counter(), time.process_time()
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        views = await asyncio.gather(*(state.read_table() for _ in range(6)))
        assert all(view.chains for view in views)
        end_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        rows.append(
            {
                "version": label,
                "readers": 6,
                "listings": len(calls),
                "wall_seconds": time.perf_counter() - started,
                "parent_cpu_seconds": time.process_time() - cpu,
                "child_cpu_seconds": (
                    end_usage.ru_utime
                    + end_usage.ru_stime
                    - usage.ru_utime
                    - usage.ru_stime
                ),
                "calls": calls,
            }
        )
    return rows


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before-read", type=Path, required=True)
    parser.add_argument("--after-read", type=Path, required=True)
    parser.add_argument("--before-state", type=Path, required=True)
    parser.add_argument("--after-state", type=Path, required=True)
    parser.add_argument("--files", type=int, default=500)
    parser.add_argument("--live-nft", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.files <= 2000:
        parser.error("Use 1..2000 synthetic files")
    result = {
        "at_utc": datetime.now(UTC).isoformat(),
        "scope": "synthetic encrypted reads; optional read-only live nft listing",
        "reads": await encrypted_reads(args.before_read, args.after_read, args.files),
    }
    if args.live_nft:
        result["firewall"] = await firewall_reads(args.before_state, args.after_state)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
