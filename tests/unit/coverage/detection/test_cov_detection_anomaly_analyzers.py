from __future__ import annotations

import json
import sys
from datetime import UTC, datetime

import pytest

import api.detection.anomaly_detector  # noqa: F401

ad = sys.modules["api.detection.anomaly_detector"]


def _filled(name: str, values) -> ad.StatisticalAnalyzer:
    sa = ad.StatisticalAnalyzer(window_size=200)
    for v in values:
        sa.add_data_point(name, v)
    return sa


def test_z_score_requires_ten_points_and_variance():
    sa = _filled("m", [1.0] * 9)
    assert sa.calculate_z_score("m", 50) == 0.0
    assert sa.calculate_z_score("other", 50) == 0.0
    sa.add_data_point("m", 1.0)
    assert sa.calculate_z_score("m", 50) == 0.0
    sa2 = _filled("m", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
    z = sa2.calculate_z_score("m", 5.5 + 3 * 3.0277)
    assert z == pytest.approx(3.0, rel=1e-3)
    assert sa2.calculate_z_score("m", -100) > 0


def test_trend_change_detection():
    assert not _filled("m", [1] * 19).detect_trend_change("m")
    assert _filled("m", [10] * 10 + [20] * 10).detect_trend_change("m")
    assert not _filled("m", [10] * 10 + [11] * 10).detect_trend_change("m")
    assert _filled("m", [0] * 10 + [1] * 10).detect_trend_change("m")
    assert not _filled("m", [0] * 20).detect_trend_change("m")


def test_iqr_outliers():
    assert _filled("m", [1, 2, 3]).detect_outliers_iqr("m") == []
    out = _filled("m", [10, 11, 12, 10, 11, 12, 10, 500]).detect_outliers_iqr("m")
    assert [o["value"] for o in out] == [500]
    assert out[0]["index"] == 7
    lo, hi = out[0]["bounds"]
    assert lo < 10 < hi < 500


def test_iqr_outliers_survive_bad_values():
    sa = ad.StatisticalAnalyzer()
    for v in ["a", "b", "c", "d"]:
        sa.data_windows["m"].append({"value": v, "timestamp": "t"})
    assert sa.detect_outliers_iqr("m") == []


async def test_user_behavior_scoring_and_bounds():
    ba = ad.BehavioralAnalyzer()
    assert await ba.analyze_user_behavior("u", {"session_duration": 10}) == 0.0
    s = await ba.analyze_user_behavior(
        "u", {"session_duration": 10, "accessed_resources": ["/a"]}
    )
    assert s == pytest.approx(0.1)
    s = await ba.analyze_user_behavior(
        "u",
        {"session_duration": 1000, "accessed_resources": [f"/r{i}" for i in range(20)]},
    )
    assert s == 1.0
    ba.user_patterns["u"]["login_times"] = [(datetime.now(UTC).hour + 12) % 24] * 5
    ba.user_patterns["u"]["session_durations"] = [10]
    s = await ba.analyze_user_behavior("u", {})
    assert s == pytest.approx(0.3)
    ba.user_patterns["u"]["login_times"] = [1] * 150
    ba.user_patterns["u"]["session_durations"] = [1] * 60
    await ba.analyze_user_behavior("u", {"session_duration": 1})
    assert len(ba.user_patterns["u"]["login_times"]) == 100
    assert len(ba.user_patterns["u"]["session_durations"]) == 50


async def test_user_behavior_error_is_zero():
    ba = ad.BehavioralAnalyzer()
    ba.user_patterns["u"] = {"login_times": ["bad"]}
    assert await ba.analyze_user_behavior("u", {}) == 0.0


async def test_device_behavior_scoring():
    ba = ad.BehavioralAnalyzer()
    base = {"bytes_sent": 50, "bytes_received": 50, "connections": 2}
    assert await ba.analyze_device_behavior("d", base) == 0.0
    s = await ba.analyze_device_behavior(
        "d", {"bytes_sent": 5000, "bytes_received": 0, "connections": 100}
    )
    assert s == pytest.approx(0.8)
    hour = datetime.now(UTC).hour
    ba.device_patterns["d"]["connection_patterns"][hour] = [1] * 40
    await ba.analyze_device_behavior("d", {"connections": 1})
    assert len(ba.device_patterns["d"]["connection_patterns"][hour]) == 30
    ba.device_patterns["d"]["traffic_patterns"] = None
    assert await ba.analyze_device_behavior("d", base) == 0.0


async def test_behavioral_save_load_round_trip(tmp_path):
    ba = ad.BehavioralAnalyzer()
    await ba.analyze_user_behavior("u1", {"session_duration": 5})
    await ba.analyze_device_behavior(
        "d1", {"bytes_sent": 1, "bytes_received": 2, "connections": 3}
    )
    path = tmp_path / "sub" / "beh.json"
    assert await ba.save(str(path)) is True
    payload = json.loads(path.read_text())
    assert payload["schema"] == 1
    assert list(payload["device_patterns"]["d1"]["connection_patterns"].keys())

    fresh = ad.BehavioralAnalyzer()
    assert await fresh.load(str(path)) is True
    dev = fresh.device_patterns["d1"]
    assert list(dev["traffic_patterns"]) == [3]
    assert dev["traffic_patterns"].maxlen == 1000
    assert all(isinstance(k, int) for k in dev["connection_patterns"])
    assert fresh.user_patterns["u1"]["session_durations"] == [5]
    assert await fresh.analyze_device_behavior("d1", {"connections": 3}) == 0.0


async def test_behavioral_load_tolerates_bad_records(tmp_path):
    ba = ad.BehavioralAnalyzer()
    assert await ba.load(str(tmp_path / "missing.json")) is False

    p = tmp_path / "list.json"
    p.write_text("[]")
    assert await ba.load(str(p)) is False

    p = tmp_path / "garbage.json"
    p.write_text("{not json")
    assert await ba.load(str(p)) is False

    p = tmp_path / "mixed.json"
    p.write_text(
        json.dumps(
            {
                "user_patterns": {
                    "ok": {"login_times": [1]},
                    "notdict": 5,
                    "baddate": {"last_updated": "not-a-date"},
                },
                "device_patterns": {
                    "ok": {
                        "connection_patterns": {"3": [1], "x": [2], "4": "nolist"},
                        "last_updated": "2026-01-01T00:00:00+00:00",
                    },
                    "notdict": [],
                    "baddate": {"last_updated": "nope"},
                },
            }
        )
    )
    assert await ba.load(str(p)) is True
    assert set(ba.user_patterns) == {"ok"}
    assert set(ba.device_patterns) == {"ok"}
    assert dict(ba.device_patterns["ok"]["connection_patterns"]) == {3: [1], 4: []}


async def test_behavioral_save_failure_returns_false(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    assert await ad.BehavioralAnalyzer().save(str(blocker / "beh.json")) is False


def test_drivers_context_only(monkeypatch):
    from api.core import config as cfg

    monkeypatch.setattr(cfg, "_get_system_value", lambda k, d=None, *a, **kw: d)
    assert ad._drivers_are_context_only(None) is False
    assert ad._drivers_are_context_only([]) is False
    assert ad._drivers_are_context_only(["hour", "zone"]) is True
    assert ad._drivers_are_context_only(["hour", "connections"]) is False
    monkeypatch.setattr(cfg, "_get_system_value", lambda k, d=None, *a, **kw: "yes")
    assert ad._drivers_are_context_only(["hour"]) is False


def test_tier1_key_fallbacks():
    assert ad._tier1_key({}) == ("unknown", "unknown")
    assert ad._tier1_key({"ip_address": "1.1.1.1", "metric_name": "m"}) == (
        "1.1.1.1",
        "m",
    )
