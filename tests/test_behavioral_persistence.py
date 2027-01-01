from __future__ import annotations

from collections import defaultdict, deque
from datetime import UTC, datetime
from pathlib import Path

import pytest

from api.detection.anomaly_detector import BehavioralAnalyzer


def _seed(analyzer: BehavioralAnalyzer) -> None:
    analyzer.user_patterns["alice"] = {
        "login_times": [9, 10, 11, 14, 16],
        "session_durations": [1800.0, 2400.5, 3600.0],
        "access_patterns": defaultdict(int, {"/admin": 4, "/zones": 7}),
        "device_preferences": defaultdict(int, {"mac:aa:bb": 12}),
        "last_updated": datetime(2026, 5, 28, 12, 0, 0, tzinfo=UTC),
    }
    analyzer.device_patterns["aa:bb:cc:dd:ee:ff"] = {
        "traffic_patterns": deque([1_000, 1_500, 2_000], maxlen=1000),
        "connection_patterns": defaultdict(list, {9: [10, 12, 8], 14: [15, 18]}),
        "resource_usage": deque([0.1, 0.2, 0.3], maxlen=500),
        "last_updated": datetime(2026, 5, 28, 13, 0, 0, tzinfo=UTC),
    }


@pytest.mark.asyncio
async def test_save_then_load_round_trips_full_state(tmp_path: Path) -> None:
    src = BehavioralAnalyzer()
    _seed(src)
    path = tmp_path / "ml" / "tier3_behavioral.json"

    assert await src.save(str(path)) is True
    assert path.exists()

    dst = BehavioralAnalyzer()
    assert await dst.load(str(path)) is True

    alice = dst.user_patterns["alice"]
    assert alice["login_times"] == [9, 10, 11, 14, 16]
    assert alice["session_durations"] == [1800.0, 2400.5, 3600.0]
    assert dict(alice["access_patterns"]) == {"/admin": 4, "/zones": 7}
    assert dict(alice["device_preferences"]) == {"mac:aa:bb": 12}
    assert alice["last_updated"].tzinfo is not None

    assert alice["access_patterns"]["never_seen"] == 0

    dev = dst.device_patterns["aa:bb:cc:dd:ee:ff"]
    assert list(dev["traffic_patterns"]) == [1_000, 1_500, 2_000]
    assert dict(dev["connection_patterns"]) == {9: [10, 12, 8], 14: [15, 18]}
    assert list(dev["resource_usage"]) == [0.1, 0.2, 0.3]

    assert isinstance(dev["traffic_patterns"], deque)
    assert dev["traffic_patterns"].maxlen == 1000
    assert isinstance(dev["resource_usage"], deque)
    assert dev["resource_usage"].maxlen == 500


@pytest.mark.asyncio
async def test_load_missing_file_returns_false_without_raising(
    tmp_path: Path,
) -> None:
    analyzer = BehavioralAnalyzer()
    missing = tmp_path / "no-such" / "tier3.json"
    assert await analyzer.load(str(missing)) is False
    assert analyzer.user_patterns == {}
    assert analyzer.device_patterns == {}


@pytest.mark.asyncio
async def test_load_skips_malformed_entries_without_failing(
    tmp_path: Path,
) -> None:
    path = tmp_path / "tier3.json"
    path.write_text(
        """
        {
            "schema": 1,
            "user_patterns": {
                "good": {
                    "login_times": [9],
                    "session_durations": [60.0],
                    "access_patterns": {"/a": 1},
                    "device_preferences": {},
                    "last_updated": "2026-05-28T12:00:00+00:00"
                },
                "bad": "this is not a dict"
            },
            "device_patterns": {
                "good_dev": {
                    "traffic_patterns": [1, 2, 3],
                    "connection_patterns": {"9": [10]},
                    "resource_usage": [0.5],
                    "last_updated": "2026-05-28T13:00:00+00:00"
                },
                "bad_dev": 42
            }
        }
        """,
        encoding="utf-8",
    )
    analyzer = BehavioralAnalyzer()
    assert await analyzer.load(str(path)) is True
    assert "good" in analyzer.user_patterns
    assert "bad" not in analyzer.user_patterns
    assert "good_dev" in analyzer.device_patterns
    assert "bad_dev" not in analyzer.device_patterns


@pytest.mark.asyncio
async def test_save_is_atomic_no_tmp_left_behind(tmp_path: Path) -> None:
    src = BehavioralAnalyzer()
    _seed(src)
    path = tmp_path / "ml" / "tier3_behavioral.json"

    assert await src.save(str(path)) is True
    siblings = list(path.parent.iterdir())
    assert all(not s.name.startswith(".tier3-behavioral.") for s in siblings)
    assert path in siblings


@pytest.mark.asyncio
async def test_save_creates_parent_directory(tmp_path: Path) -> None:
    analyzer = BehavioralAnalyzer()
    _seed(analyzer)
    deep = tmp_path / "a" / "b" / "c" / "tier3.json"
    assert await analyzer.save(str(deep)) is True
    assert deep.exists()


@pytest.mark.asyncio
async def test_empty_analyzer_save_load_round_trip(tmp_path: Path) -> None:
    src = BehavioralAnalyzer()
    path = tmp_path / "tier3.json"
    assert await src.save(str(path)) is True
    dst = BehavioralAnalyzer()
    assert await dst.load(str(path)) is True
    assert dst.user_patterns == {}
    assert dst.device_patterns == {}
