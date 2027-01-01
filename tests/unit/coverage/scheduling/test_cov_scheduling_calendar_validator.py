from __future__ import annotations

import sys
import types
from datetime import date, datetime, timedelta

import pytest
import pytz

from api.auth.models import CalendarRestrictions, DateRange, WeeklySchedule
from api.scheduling import calendar_manager as cm_mod
from api.scheduling import get_calendar_manager, validate_schedule
from api.scheduling.calendar_manager import CalendarManager
from api.scheduling.schedule_validator import ScheduleValidator

_ALL_DAYS = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
)


class _FakeHolidays(dict):
    pass


def _fake_holidays_module():
    mod = types.ModuleType("holidays")
    table = {
        "PL": {(1, 1): "New Year", (12, 25): "Christmas Day"},
        "DE": {(10, 3): "Unity Day"},
    }

    def country_holidays(country, years):
        return _FakeHolidays(
            {date(years, m, d): n for (m, d), n in table.get(country, {}).items()}
        )

    mod.country_holidays = country_holidays
    return mod


@pytest.fixture(autouse=True)
def _fresh_holiday_cache(monkeypatch):
    monkeypatch.setitem(sys.modules, "holidays", _fake_holidays_module())
    monkeypatch.setattr(CalendarManager, "_holiday_cache", {})


def _restr(**kw):
    return CalendarRestrictions(**kw)


def test_get_holidays_unsupported_country_returns_none():
    assert CalendarManager.get_holidays("XX", 2026) is None


def test_get_holidays_loads_and_caches(monkeypatch):
    import holidays

    calls = []
    real = holidays.country_holidays

    def counting(country, years):
        calls.append((country, years))
        return real(country, years=years)

    monkeypatch.setattr(holidays, "country_holidays", counting)
    first = CalendarManager.get_holidays("PL", 2026)
    second = CalendarManager.get_holidays("PL", 2026)
    assert first is second
    assert calls == [("PL", 2026)]
    assert first[date(2026, 1, 1)] == "New Year"


def test_get_holidays_import_error_returns_none(monkeypatch):
    monkeypatch.setitem(sys.modules, "holidays", None)
    assert CalendarManager.get_holidays("PL", 2026) is None


def test_get_holidays_library_error_returns_none(monkeypatch):
    import holidays

    def boom(*_a, **_k):
        raise RuntimeError("bad data")

    monkeypatch.setattr(holidays, "country_holidays", boom)
    assert CalendarManager.get_holidays("DE", 2027) is None


def test_is_holiday_true_false_and_unavailable():
    ok, name = CalendarManager.is_holiday(date(2026, 12, 25), "PL")
    assert (ok, name) == (True, "Christmas Day")
    assert CalendarManager.is_holiday(date(2026, 3, 3), "PL") == (False, None)
    assert CalendarManager.is_holiday(date(2026, 12, 25), "ZZ") == (False, None)


def test_is_date_allowed_blocked_first():
    r = _restr(blocked_dates=[date(2026, 5, 5)])
    assert CalendarManager.is_date_allowed(date(2026, 5, 5), r) == (
        False,
        "Date is explicitly blocked",
    )


def test_is_date_allowed_outside_and_inside_allowed_ranges():
    r = _restr(
        allowed_dates=[
            DateRange(start_date=date(2026, 1, 1), end_date=date(2026, 1, 10)),
            DateRange(start_date=date(2026, 2, 1), end_date=date(2026, 2, 10)),
        ]
    )
    assert CalendarManager.is_date_allowed(date(2026, 1, 20), r)[0] is False
    assert CalendarManager.is_date_allowed(date(2026, 2, 5), r) == (
        True,
        "Date is allowed",
    )


def test_is_date_allowed_holiday_respected_only_when_enabled():
    xmas = date(2026, 12, 25)
    on = _restr(respect_holidays=True, holiday_calendar="PL")
    off = _restr(respect_holidays=False, holiday_calendar="PL")
    allowed, reason = CalendarManager.is_date_allowed(xmas, on)
    assert allowed is False and reason.startswith("Date is a holiday")
    assert CalendarManager.is_date_allowed(xmas, off)[0] is True


def test_validate_restrictions_ok_and_far_future_warning(monkeypatch):
    warned = []

    class _L:
        def warning(self, m):
            warned.append(m)

    monkeypatch.setattr(cm_mod, "get_module_logger", lambda _n: _L())
    far = date.today() + timedelta(days=365 * 6)
    ok, err = CalendarManager.validate_restrictions(_restr(blocked_dates=[far]))
    assert (ok, err) == (True, None)
    assert warned and "5 years" in warned[0]


def test_validate_restrictions_overlapping_ranges_rejected():
    r = _restr(
        allowed_dates=[
            DateRange(start_date=date(2026, 1, 1), end_date=date(2026, 1, 10)),
            DateRange(start_date=date(2026, 1, 10), end_date=date(2026, 1, 20)),
        ]
    )
    ok, err = CalendarManager.validate_restrictions(r)
    assert ok is False and "Overlapping" in err


def test_validate_restrictions_disjoint_ranges_accepted():
    r = _restr(
        allowed_dates=[
            DateRange(start_date=date(2026, 1, 1), end_date=date(2026, 1, 9)),
            DateRange(start_date=date(2026, 1, 10), end_date=date(2026, 1, 20)),
        ]
    )
    assert CalendarManager.validate_restrictions(r) == (True, None)


def test_validate_restrictions_unsupported_country(monkeypatch):
    r = _restr(respect_holidays=True)
    monkeypatch.setattr(CalendarManager, "SUPPORTED_COUNTRIES", {"US": "x"})
    ok, err = CalendarManager.validate_restrictions(r)
    assert ok is False and "Unsupported country code: PL" in err


def test_validate_restrictions_exception_path():
    class Broken:
        respect_holidays = False
        holiday_calendar = None

        @property
        def allowed_dates(self):
            raise ValueError("boom")

    ok, err = CalendarManager.validate_restrictions(Broken())  # type: ignore[arg-type]
    assert ok is False and "Validation error: boom" in err


def test_get_calendar_manager_singleton(monkeypatch):
    monkeypatch.setattr(cm_mod, "_calendar_manager", None)
    a = get_calendar_manager()
    assert a is get_calendar_manager()
    assert isinstance(a, CalendarManager)


MON_10 = pytz.UTC.localize(datetime(2026, 10, 12, 10, 0))


def _sched(**kw):
    kw.setdefault("timezone", "UTC")
    return WeeklySchedule(**kw)


def test_no_restrictions_allows():
    assert ScheduleValidator.is_access_allowed(None, None) == (True, "No restrictions")


@pytest.mark.parametrize(
    ("raw", "window", "allowed", "change"),
    [
        (
            "2026-03-29T00:45:00+00:00",
            "02:50-03:20",
            False,
            "2026-03-29T03:00:00+02:00",
        ),
        ("2026-10-25T00:45:00+00:00", "02:30-03:00", True, "2026-10-25T02:00:00+01:00"),
        (
            "2026-10-25T01:15:00+00:00",
            "02:30-03:00",
            False,
            "2026-10-25T02:30:00+01:00",
        ),
    ],
)
def test_access_timeline_covers_both_daylight_saving_changes(
    raw, window, allowed, change
):
    schedule = _sched(sunday=[window], timezone="Europe/Warsaw")
    now = datetime.fromisoformat(raw)
    current, next_change = ScheduleValidator.access_timeline(schedule, None, now)
    assert current is allowed
    assert next_change is not None and next_change.isoformat() == change
    assert (
        ScheduleValidator.is_access_allowed(schedule, None, next_change)[0]
        is not allowed
    )
    assert (
        ScheduleValidator.is_access_allowed(
            schedule, None, next_change.astimezone(pytz.UTC) - timedelta(seconds=1)
        )[0]
        is allowed
    )


def test_access_timeline_skips_adjacent_and_overlapping_boundaries():
    schedule = _sched(monday=["20:00-23:59", "19:00-21:00"], tuesday=["00:00-03:00"])
    now = MON_10.replace(hour=20)
    assert ScheduleValidator.access_timeline(schedule, None, now) == (
        True,
        MON_10.replace(hour=3) + timedelta(days=1),
    )


def test_access_timeline_honors_calendar_only_policies_and_lookahead():
    restrictions = CalendarRestrictions(blocked_dates=[MON_10.date()])
    assert ScheduleValidator.access_timeline(None, restrictions, MON_10) == (
        False,
        MON_10.replace(hour=0) + timedelta(days=1),
    )
    distant = CalendarRestrictions(
        allowed_dates=[
            DateRange(start_date=date(2026, 11, 1), end_date=date(2026, 11, 2))
        ]
    )
    assert ScheduleValidator.access_timeline(None, distant, MON_10) == (False, None)


def test_access_timeline_denies_empty_week_without_loading_timezone(monkeypatch):
    schedule = _sched(timezone="UTC")
    restrictions = CalendarRestrictions(blocked_dates=[MON_10.date()])

    def unexpected_lookup(_zone):
        pytest.fail("An empty weekly schedule needs no timezone lookup")

    monkeypatch.setattr(pytz, "timezone", unexpected_lookup)
    assert ScheduleValidator.access_timeline(schedule, restrictions, MON_10) == (
        False,
        None,
    )


def test_access_timeline_skips_holidays_and_days_outside_allowed_ranges(monkeypatch):
    schedule = _sched(
        monday=["09:00-12:00"], tuesday=["09:00-12:00"], wednesday=["09:00-12:00"]
    )
    restrictions = CalendarRestrictions(
        allowed_dates=[
            DateRange(start_date=date(2026, 10, 13), end_date=date(2026, 10, 14))
        ],
        respect_holidays=True,
    )
    monkeypatch.setattr(
        CalendarManager, "get_holidays", lambda *_: {date(2026, 10, 13): "test holiday"}
    )
    assert ScheduleValidator.access_timeline(schedule, restrictions, MON_10) == (
        False,
        MON_10.replace(hour=9) + timedelta(days=2),
    )


def test_inside_and_outside_weekly_window():
    s = _sched(monday=["09:00-12:00", "14:00-16:00"])
    assert ScheduleValidator.is_access_allowed(s, None, MON_10)[0] is True
    late = MON_10.replace(hour=13)
    ok, reason = ScheduleValidator.is_access_allowed(s, None, late)
    assert ok is False and "Outside allowed time ranges on Monday" in reason
    ok, _ = ScheduleValidator.is_access_allowed(s, None, MON_10.replace(hour=12))
    assert ok is False


def test_day_without_ranges_denied():
    ok, reason = ScheduleValidator.is_access_allowed(_sched(), None, MON_10)
    assert ok is False and reason == "No access allowed on Monday"


def test_timezone_conversion_changes_the_decision():
    s = _sched(monday=["09:00-11:00"], timezone="Europe/Warsaw")
    assert ScheduleValidator.is_access_allowed(s, None, MON_10)[0] is False
    s_utc = _sched(monday=["09:00-11:00"])
    assert ScheduleValidator.is_access_allowed(s_utc, None, MON_10)[0] is True


def test_invalid_timezone_falls_back_to_utc():
    s = _sched(monday=["09:00-11:00"])
    object.__setattr__(s, "timezone", "Not/AZone")
    assert ScheduleValidator.is_access_allowed(s, None, MON_10)[0] is True
    win = ScheduleValidator.get_next_access_window(s, None, MON_10.replace(hour=8))
    assert win[0].hour == 9
    end = ScheduleValidator.get_current_access_window_end(s, MON_10)
    assert end.hour == 11


def test_calendar_block_wins_over_schedule():
    s = _sched(monday=["09:00-12:00"])
    r = _restr(blocked_dates=[MON_10.date()])
    ok, reason = ScheduleValidator.is_access_allowed(s, r, MON_10)
    assert ok is False and reason == "Date is explicitly blocked"
    assert ScheduleValidator.is_access_allowed(None, _restr(), MON_10) == (
        True,
        "Access allowed",
    )


def test_default_check_time_is_now():
    s = _sched(**{d: ["00:00-23:59"] for d in _ALL_DAYS})
    ok, _ = ScheduleValidator.is_access_allowed(s, None)
    now = datetime.now(pytz.UTC)
    assert ok is ((now.hour, now.minute) != (23, 59))


def test_next_access_window_same_day_later_and_next_day():
    s = _sched(monday=["14:00-15:00"], tuesday=["08:00-09:00"])
    start, end = ScheduleValidator.get_next_access_window(s, None, MON_10)
    assert (start.day, start.hour, end.hour) == (12, 14, 15)
    start, _ = ScheduleValidator.get_next_access_window(
        s, None, MON_10.replace(hour=16)
    )
    assert (start.day, start.hour) == (13, 8)


def test_next_access_window_skips_blocked_dates_and_none_cases():
    s = _sched(monday=["14:00-15:00"], tuesday=["08:00-09:00"])
    r = _restr(blocked_dates=[date(2026, 10, 12)])
    start, _ = ScheduleValidator.get_next_access_window(s, r, MON_10)
    assert start.day == 13
    assert ScheduleValidator.get_next_access_window(None, None) is None
    assert ScheduleValidator.get_next_access_window(_sched(), None, MON_10) is None
    every_day = _sched(
        **{d: ["00:00-23:59"] for d in _ALL_DAYS}, timezone="Europe/Warsaw"
    )
    assert ScheduleValidator.get_next_access_window(every_day, None) is not None


def test_current_access_window_end():
    s = _sched(monday=["09:00-12:00"], timezone="UTC")
    end = ScheduleValidator.get_current_access_window_end(s, MON_10)
    assert (end.hour, end.minute) == (12, 0)
    assert (
        ScheduleValidator.get_current_access_window_end(s, MON_10.replace(hour=13))
        is None
    )
    assert ScheduleValidator.get_current_access_window_end(None) is None
    always = _sched(**{d: ["00:00-23:59"] for d in _ALL_DAYS})
    now = datetime.now(pytz.UTC)
    got = ScheduleValidator.get_current_access_window_end(always)
    if (now.hour, now.minute) != (23, 59):
        assert (got.hour, got.minute) == (23, 59)


def test_validate_schedule_detects_overlap_and_bad_timezone():
    assert validate_schedule(_sched(monday=["09:00-10:00", "10:00-11:00"])) == (
        True,
        None,
    )
    ok, err = validate_schedule(_sched(friday=["09:00-11:00", "10:30-12:00"]))
    assert ok is False and "Overlapping time ranges on friday" in err
    bad = _sched()
    object.__setattr__(bad, "timezone", "Mars/Olympus")
    ok, err = ScheduleValidator.validate_schedule(bad)
    assert ok is False and err.startswith("Validation error")
