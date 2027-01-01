#!/usr/bin/env python3
"""Compare NAT rendering and fresh key enumeration, without decrypting data.

Loads only named production definitions, never the router application. Storage
reads are replaced at the decryption boundary; filenames are not exported.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import fnmatch
import hashlib
import importlib.util
import ipaddress
import json
import logging
import math
import os
import re
import statistics
import sys
import time
import types
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path
from typing import Any

ROOT = (
    Path(os.environ["GADNET_BENCHMARK_ROOT"])
    if "GADNET_BENCHMARK_ROOT" in os.environ
    else Path(__file__).resolve().parents[2]
)


def definitions(path: Path, names: set[str], namespace: dict) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if getattr(n, "name", "") in names]
    if len(nodes) != len(names):
        raise RuntimeError("Production definitions changed")
    module = ast.Module(
        body=[
            ast.ImportFrom(
                module="__future__", names=[ast.alias(name="annotations")], level=0
            ),
            *nodes,
        ],
        type_ignores=[],
    )
    exec(  # noqa: S102
        compile(ast.fix_missing_locations(module), str(path), "exec"), namespace
    )


def load_nat(path: Path):
    spec = importlib.util.spec_from_file_location(
        "_nat_expr_bench", ROOT / "router/api/network/netfilter/expr.py"
    )
    assert spec and spec.loader
    expr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(expr)
    module = types.ModuleType(
        "_nat_render_bench_" + hashlib.sha256(str(path).encode()).hexdigest()[:10]
    )
    sys.modules[module.__name__] = module
    module.__dict__.update(E=expr, dataclass=dataclass, ipaddress=ipaddress)
    definitions(path, {"Mapping", "rules_for", "mappings_from_dump"}, module.__dict__)
    return module


def load_storage(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    cls = next(
        n
        for n in tree.body
        if isinstance(n, ast.ClassDef) and n.name == "EncryptedFileBackend"
    )
    wanted = {
        "keys",
        "_iter_key_file_data",
        "_filename_could_match",
        "_key_file_candidates",
        "_matches_pattern",
        "_record_deadline",
        "_record_expired",
    }
    cls.body = [n for n in cls.body if getattr(n, "name", "") in wanted]
    cls.bases = []
    namespace = {
        "Path": Path,
        "os": os,
        "re": re,
        "fnmatch": fnmatch,
        "Iterator": Iterator,
        "AsyncIterator": AsyncIterator,
        "Any": Any,
        "islice": islice,
        "math": math,
        "UTC": UTC,
        "datetime": datetime,
        "StorageError": ValueError,
        "get_module_logger": lambda _name: logging.getLogger(__name__),
        "__name__": __name__,
    }
    exec(  # noqa: S102
        compile(
            ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[])),
            str(path),
            "exec",
        ),
        namespace,
    )
    subject = namespace["EncryptedFileBackend"]

    async def load_mocked_batch(self, paths):
        loaded = []
        for candidate in paths:
            try:
                loaded.append((candidate, await self._load_encrypted_file(candidate)))
            except Exception as error:
                logging.getLogger(__name__).warning(
                    "Mocked file read failed: %s", error
                )
        return loaded

    subject._load_key_batch = load_mocked_batch
    subject._HASHED_STEM_RE = re.compile(r"_[0-9a-f]{64}$")
    return subject


def measure(call, repeats):
    values = []
    result = None
    for _ in range(repeats):
        started = time.perf_counter()
        result = call()
        values.append(1000 * (time.perf_counter() - started))
    return result, {
        "median_ms": round(statistics.median(values), 3),
        "runs_ms": [round(v, 3) for v in values],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in [
        "before-nat",
        "after-nat",
        "before-storage",
        "after-storage",
        "data-dir",
    ]:
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 5:
        parser.error("Use 1..5 repeats")
    if not args.data_dir.is_dir():
        parser.error("The existing encrypted storage directory is required")
    result = {"scope": __doc__, "nat": [], "storage": [], "source_hashes": {}}
    for name in ["before_nat", "after_nat", "before_storage", "after_storage"]:
        result["source_hashes"][name] = hashlib.sha256(
            getattr(args, name).read_bytes()
        ).hexdigest()
    before, after = load_nat(args.before_nat), load_nat(args.after_nat)
    scopes = [f"192.0.2.{i}/32" for i in range(36)]
    for size in [100, 500]:
        outputs, row = [], {"mappings": size, "scopes": len(scopes)}
        for name, module in [("before", before), ("after", after)]:
            mappings = [
                module.Mapping(
                    "tcp", f"192.0.2.{i%200+1}", 10000 + i, "203.0.113.1", 20000 + i
                )
                for i in range(size)
            ]
            output, row[name] = measure(
                lambda: module.rules_for(mappings, scopes), args.repeats
            )
            outputs.append(output)
        assert outputs[0] == outputs[1], "NAT rule text changed"
        row["identical_rules"] = True
        row["rule_counts"] = [len(r) for r in outputs[0]]
        result["nat"].append(row)
    for pattern in [
        "users:*",
        "devices:*",
        "policies:*",
        "no_such_benchmark_prefix:*",
        "*",
    ]:
        row = {"pattern": pattern}
        outputs = []
        for name, path in [
            ("before", args.before_storage),
            ("after", args.after_storage),
        ]:
            subject = load_storage(path)()
            subject.data_dir = args.data_dir

            def enumerate_paths():
                paths = []

                async def load(file_path):
                    paths.append(str(file_path.relative_to(args.data_dir)))

                subject._load_encrypted_file = load
                asyncio.run(subject.keys(pattern))
                return paths

            paths, row[name] = measure(enumerate_paths, args.repeats)
            outputs.append(sorted(paths))
        row["identical_candidates"] = outputs[0] == outputs[1]
        row["candidate_counts"] = [len(paths) for paths in outputs]
        if pattern == "*" and not outputs[0]:
            raise RuntimeError("The storage benchmark requires existing files")
        result["storage"].append(row)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
