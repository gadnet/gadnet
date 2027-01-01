#!/usr/bin/env python3

from __future__ import annotations

import functools
import re

__all__ = ["at_least", "compare", "is_apk_version", "newest", "parse"]

_SUFFIX_NAMES = ("alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p")

_APK_RE = re.compile(
    r"^(?P<numbers>\d+(?:\.\d+)*)"
    r"(?P<letter>[a-z])?"
    r"(?P<suffixes>(?:_(?:" + "|".join(_SUFFIX_NAMES) + r")\d*)*)"
    r"(?:~(?P<commit>[0-9a-f]+))?"
    r"(?:-r(?P<revision>\d+))?$"
)

_SUFFIX_RE = re.compile(r"_(" + "|".join(_SUFFIX_NAMES) + r")(\d*)")

_NO_SUFFIX_RANK = 4
_SUFFIX_RANK = {
    "alpha": 0,
    "beta": 1,
    "pre": 2,
    "rc": 3,
    "cvs": 5,
    "svn": 6,
    "git": 7,
    "hg": 8,
    "p": 9,
}
_NO_SUFFIX = (_NO_SUFFIX_RANK, 0)

_ParsedVersion = tuple[
    tuple[int, ...],
    str,
    tuple[tuple[int, int], ...],
    str,
    int,
]


def parse(version: str) -> _ParsedVersion | None:
    match = _APK_RE.match(version.strip())
    if match is None:
        return None

    numbers = tuple(int(part) for part in match.group("numbers").split("."))
    suffixes = tuple(
        (_SUFFIX_RANK[name], int(number) if number else 0)
        for name, number in _SUFFIX_RE.findall(match.group("suffixes") or "")
    )
    revision = match.group("revision")
    return (
        numbers,
        match.group("letter") or "",
        suffixes,
        match.group("commit") or "",
        int(revision) if revision is not None else 0,
    )


def is_apk_version(version: str) -> bool:
    return parse(version) is not None


def compare(a: str, b: str) -> int | None:
    left, right = parse(a), parse(b)
    if left is None or right is None:
        return None

    for lhs, rhs in ((left[0], right[0]), (left[1], right[1])):
        if lhs != rhs:
            return -1 if lhs < rhs else 1

    width = max(len(left[2]), len(right[2]))
    lhs_suffixes = left[2] + (_NO_SUFFIX,) * (width - len(left[2]))
    rhs_suffixes = right[2] + (_NO_SUFFIX,) * (width - len(right[2]))
    if lhs_suffixes != rhs_suffixes:
        return -1 if lhs_suffixes < rhs_suffixes else 1

    for lhs, rhs in ((left[3], right[3]), (left[4], right[4])):
        if lhs != rhs:
            return -1 if lhs < rhs else 1
    return 0


def at_least(current: str, wanted: str) -> bool:
    verdict = compare(current, wanted)
    return verdict is not None and verdict >= 0


def newest(versions: list[str]) -> str | None:
    if not versions:
        return None
    if any(parse(version) is None for version in versions):
        return None
    return max(versions, key=functools.cmp_to_key(_compare_parsed))


def _compare_parsed(a: str, b: str) -> int:
    verdict = compare(a, b)
    if verdict is None:  # pragma: no cover
        raise ValueError(f"unparseable apk version in comparison: {a!r} vs {b!r}")
    return verdict
