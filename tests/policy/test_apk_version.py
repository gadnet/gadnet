from __future__ import annotations

import itertools
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import apk_version  # noqa: E402

GREATER_THAN = [
    ("2.8.5-r0", "2.8.4-r0"),
    ("2.8.4-r1", "2.8.4-r0"),
    ("2.11-r4", "2.11"),
    ("1.2.1", "1.2"),
    ("1.2.0.1", "1.2"),
    ("1.2a", "1.2"),
    ("1.2b", "1.2a"),
    ("1.2", "1.2_alpha1"),
    ("1.2", "1.2_beta1"),
    ("1.2", "1.2_pre1"),
    ("1.2", "1.2_rc1"),
    ("1.2_cvs", "1.2"),
    ("1.2_svn", "1.2_cvs"),
    ("1.2_git", "1.2_svn"),
    ("1.2_hg", "1.2_git"),
    ("1.2_p", "1.2_hg"),
    ("1.2_rc2", "1.2_rc1"),
    ("1.2_alpha2", "1.2_alpha1"),
    ("1.2_rc1_p2", "1.2_rc1"),
    ("2.8.5-r0", "2.8.4-r99"),
    ("1.25.2-r2", "1.25.1-r9"),
    ("3.14.7-r1", "3.14.6-r5"),
    ("0.9-r0", "0.9_rc4-r0"),
]

EQUAL = [
    ("2.8.5-r0", "2.8.5-r0"),
    ("1.2", "1.2-r0"),
    ("1.2_rc", "1.2_rc0"),
]

UNREADABLE = [
    "",
    "junk",
    "2.0.0rc1",
    "v1.2.3",
    "1.2-r",
    "1.2_nope1",
    "1.2.3-r1-extra",
]


@pytest.mark.parametrize(("greater", "lesser"), GREATER_THAN)
def test_ordering_is_strict_in_both_directions(greater: str, lesser: str) -> None:
    assert apk_version.compare(greater, lesser) == 1
    assert apk_version.compare(lesser, greater) == -1


@pytest.mark.parametrize(("left", "right"), EQUAL)
def test_equal_versions_compare_equal(left: str, right: str) -> None:
    assert apk_version.compare(left, right) == 0
    assert apk_version.compare(right, left) == 0


@pytest.mark.parametrize("version", UNREADABLE)
def test_an_unreadable_version_is_refused_not_guessed(version: str) -> None:
    assert apk_version.parse(version) is None
    assert apk_version.is_apk_version(version) is False
    assert apk_version.compare(version, "1.0") is None
    assert apk_version.compare("1.0", version) is None


@pytest.mark.parametrize("version", UNREADABLE)
def test_at_least_is_false_for_an_unreadable_operand(version: str) -> None:
    assert apk_version.at_least(version, "1.0") is False
    assert apk_version.at_least("1.0", version) is False


def test_at_least_is_inclusive() -> None:
    assert apk_version.at_least("2.8.5-r0", "2.8.5-r0") is True
    assert apk_version.at_least("2.8.6-r0", "2.8.5-r0") is True
    assert apk_version.at_least("2.8.4-r0", "2.8.5-r0") is False


def test_newest_picks_the_highest() -> None:
    assert apk_version.newest(["2.8.4-r0", "2.8.5-r0", "2.8.4-r9"]) == "2.8.5-r0"
    assert apk_version.newest(["1.2_rc1", "1.2", "1.2_p1"]) == "1.2_p1"
    assert apk_version.newest(["2.8.5-r0"]) == "2.8.5-r0"


def test_newest_refuses_the_whole_list_when_one_entry_is_unreadable() -> None:
    assert apk_version.newest(["2.8.5-r0", "junk"]) is None
    assert apk_version.newest([]) is None


def test_parse_reports_the_structure_it_read() -> None:
    numbers, letter, suffixes, commit, revision = apk_version.parse("1.2.3a_rc4-r5")
    assert numbers == (1, 2, 3)
    assert letter == "a"
    assert suffixes == ((3, 4),)
    assert commit == ""
    assert revision == 5


def test_a_commit_hash_is_accepted() -> None:
    assert apk_version.is_apk_version("1.2.3~abc123-r1") is True
    assert apk_version.compare("1.2.3~abc124", "1.2.3~abc123") == 1


def test_the_ordering_is_transitive_across_the_whole_suffix_ladder() -> None:
    ladder = [
        "1.2_alpha1",
        "1.2_beta1",
        "1.2_pre1",
        "1.2_rc1",
        "1.2",
        "1.2_cvs",
        "1.2_svn",
        "1.2_git",
        "1.2_hg",
        "1.2_p",
    ]
    for lower, higher in itertools.pairwise(ladder):
        assert apk_version.compare(higher, lower) == 1, f"{higher} should beat {lower}"
