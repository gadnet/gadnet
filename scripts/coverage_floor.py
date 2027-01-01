#!/usr/bin/env python3
"""Fail when any top-level package of ``api/`` falls below a coverage floor.

The global ``--cov-fail-under`` is an average over ~125k statements, so a
package can sit at 20% while the total stays green - the startup lifespan and
``api/main.py`` did exactly that (2026-10-13). This reads the JSON report that
``pytest --cov-report=json:<path>`` writes and checks every package directly
under ``api/`` (modules sitting in ``api/`` itself count as ``api/(root)``).

Usage: python scripts/coverage_floor.py coverage.json [--floor 78]
Packages smaller than ``--min-statements`` are ignored. Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from collections.abc import Iterable
from pathlib import PurePath

DEFAULT_FLOOR = 78.0
DEFAULT_MIN_STATEMENTS = 50
DEFAULT_SUBPACKAGES: tuple[str, ...] = (
    "api/admin/voice",
    "api/network/dns_filter",
)


def _normalize_api_parts(name: str) -> tuple[str, ...] | None:
    parts = PurePath(name.replace("\\", "/")).parts
    if parts[:2] == ("router", "api"):
        parts = parts[1:]
    if not parts or parts[0] != "api":
        return None
    return parts


def package_coverage(report: dict) -> dict[str, tuple[int, int]]:
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for name, data in report.get("files", {}).items():
        parts = _normalize_api_parts(name)
        if parts is None:
            continue
        key = "/".join(parts[:2]) if len(parts) > 2 else "api/(root)"
        summary = data["summary"]
        totals[key][0] += summary["covered_lines"]
        totals[key][1] += summary["num_statements"]
    return {key: (c, n) for key, (c, n) in totals.items()}


def subpackage_coverage(
    report: dict, subpackages: Iterable[str]
) -> dict[str, tuple[int, int]]:
    normalized: list[tuple[str, tuple[str, ...]]] = []
    for raw in subpackages:
        sub = raw.replace("\\", "/").strip("/")
        sub = sub.removeprefix("router/")
        if sub:
            normalized.append((sub, PurePath(sub).parts))
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for name, data in report.get("files", {}).items():
        parts = _normalize_api_parts(name)
        if parts is None:
            continue
        summary = data["summary"]
        for key, sub_parts in normalized:
            sub_len = len(sub_parts)
            is_match = (len(parts) > sub_len and parts[:sub_len] == sub_parts) or (
                len(parts) == sub_len
                and parts[:-1] == sub_parts[:-1]
                and parts[-1] == f"{sub_parts[-1]}.py"
            )
            if is_match:
                totals[key][0] += summary["covered_lines"]
                totals[key][1] += summary["num_statements"]
    return {key: (c, n) for key, (c, n) in totals.items()}


def _find_below(
    totals: dict[str, tuple[int, int]], floor: float, min_statements: int
) -> list[tuple[float, int, str]]:
    below = []
    for key, (covered, statements) in sorted(totals.items()):
        if statements < min_statements:
            continue
        percent = 100.0 * covered / statements
        if percent < floor:
            below.append((percent, statements, key))
    return below


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("report", help="coverage JSON report")
    parser.add_argument("--floor", type=float, default=DEFAULT_FLOOR)
    parser.add_argument("--min-statements", type=int, default=DEFAULT_MIN_STATEMENTS)
    parser.add_argument(
        "--subpackage",
        action="append",
        dest="subpackages",
        default=None,
        help="Sub-package under api/ to gate independently (repeatable). "
        f"Defaults to: {', '.join(DEFAULT_SUBPACKAGES)}.",
    )
    parser.add_argument(
        "--no-subpackages",
        action="store_true",
        help="Disable sub-package coverage checks.",
    )
    parser.add_argument(
        "--subpackage-floor",
        type=float,
        default=None,
        help="Minimum coverage percent for sub-packages (defaults to --floor).",
    )
    args = parser.parse_args(argv)

    with open(args.report, encoding="utf-8") as handle:
        report = json.load(handle)

    below = _find_below(package_coverage(report), args.floor, args.min_statements)
    if args.no_subpackages:
        subpackages: tuple[str, ...] = ()
    elif args.subpackages:
        subpackages = tuple(args.subpackages)
    else:
        subpackages = DEFAULT_SUBPACKAGES
    sub_floor = args.floor if args.subpackage_floor is None else args.subpackage_floor
    sub_below = (
        _find_below(
            subpackage_coverage(report, subpackages), sub_floor, args.min_statements
        )
        if subpackages
        else []
    )

    if not below and not sub_below:
        if subpackages:
            print(
                f"coverage floor: every api/ package >= {args.floor:.0f}% "
                f"and sub-packages ({', '.join(subpackages)}) >= {sub_floor:.0f}%"
            )
        else:
            print(f"coverage floor: every api/ package >= {args.floor:.0f}%")
        return 0
    for percent, statements, key in sorted(below):
        print(f"  {key}: {percent:.1f}% of {statements} statements")
    for percent, statements, key in sorted(sub_below):
        print(
            f"  [subpackage] {key}: {percent:.1f}% of {statements} statements "
            f"(floor {sub_floor:.0f}%)"
        )
    if below:
        print(f"coverage floor: {len(below)} package(s) below {args.floor:.0f}%")
    if sub_below:
        print(f"coverage floor: {len(sub_below)} sub-package(s) below {sub_floor:.0f}%")
    return 1


if __name__ == "__main__":
    sys.exit(main())
