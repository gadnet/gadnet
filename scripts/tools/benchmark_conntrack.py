#!/usr/bin/env python3
"""Measure production conntrack parsers on synthetic data, without network I/O.

This is a CPU/memory microbenchmark, not a router throughput measurement.
The hairpin parser is loaded from its AST without starting router services.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import ipaddress
import json
import os
import platform
import statistics
import sys
import time
import tracemalloc
import types
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ROOT = (
    Path(os.environ["GADNET_BENCHMARK_ROOT"])
    if "GADNET_BENCHMARK_ROOT" in os.environ
    else Path(__file__).resolve().parents[2]
)


def load_parsers():
    path = ROOT / "router/api/network/traffic_accounting/parser.py"
    spec = importlib.util.spec_from_file_location("_bench_conntrack_parser", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    hairpin_path = ROOT / "router/api/network/dynamic_hairpin.py"
    tree = ast.parse(hairpin_path.read_text(encoding="utf-8"))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef | ast.FunctionDef)
        and node.name in {"Mapping", "mappings_from_dump"}
    ]
    if len(selected) != 2:
        raise RuntimeError("Production hairpin parser layout changed")
    hairpin = types.ModuleType("_bench_hairpin_parser")
    hairpin.__dict__.update(ipaddress=ipaddress, dataclass=dataclass)
    sys.modules[hairpin.__name__] = hairpin
    exec(  # noqa: S102
        compile(ast.Module(body=selected, type_ignores=[]), str(hairpin_path), "exec"),
        hairpin.__dict__,
    )
    return module.parse_conntrack_extended, hairpin.mappings_from_dump


def synthetic_dump(count: int) -> str:
    if not 1 <= count <= 50_000:
        raise ValueError("Flow count must be 1..50000")
    return "\n".join(
        "ipv4 2 tcp 6 431999 ESTABLISHED "
        f"src=192.0.2.{i % 200 + 1} dst=198.51.100.10 "
        f"sport={10000 + i} dport=443 packets=12 bytes=3456 "
        "src=198.51.100.10 dst=203.0.113.1 "
        f"sport=443 dport={10000 + i} packets=10 bytes=18000 "
        "[ASSURED] mark=0 use=1"
        for i in range(count)
    )


def measure(call, expected: int, repeats: int) -> dict:
    if len(call()) != expected:
        raise RuntimeError("Parser did not return every synthetic flow")
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        result = call()
        elapsed = time.perf_counter() - start
        if len(result) != expected:
            raise RuntimeError("Unstable parser result")
        samples.append(elapsed * 1000)
        del result
    tracemalloc.start()
    result = call()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    del result
    return {
        "median_ms": round(statistics.median(samples), 3),
        "max_ms": round(max(samples), 3),
        "samples_ms": [round(value, 3) for value in samples],
        "peak_python_mib": round(peak / 1024**2, 3),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flows", nargs="+", type=int, default=[1000, 8192, 20000])
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 30:
        parser.error("--repeats must be 1..30")
    accounting, hairpin = load_parsers()
    results = []
    for count in args.flows:
        raw = synthetic_dump(count)
        row = {"flows": count, "dump_bytes": len(raw.encode("utf-8"))}
        row["accounting"] = measure(lambda: accounting(raw), count, args.repeats)
        if count <= 8192:
            row["hairpin"] = measure(
                lambda: hairpin(raw, ["192.0.2.0/24"], {"203.0.113.1"}, 8192),
                count,
                args.repeats,
            )
        else:
            try:
                hairpin(raw, ["192.0.2.0/24"], {"203.0.113.1"}, 8192)
            except ValueError:
                row["hairpin"] = {"status": "rejected_above_default_8192_limit"}
            else:
                raise RuntimeError("Hairpin flow limit was not enforced")
        results.append(row)
    report = {
        "created_utc": datetime.now(UTC).isoformat(),
        "scope": "synthetic parser CPU/memory only; not NAT, VPN or Wi-Fi throughput",
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "repeats": args.repeats,
        "source_sha256": {
            name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in (
                "router/api/network/traffic_accounting/parser.py",
                "router/api/network/dynamic_hairpin.py",
            )
        },
        "results": results,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
