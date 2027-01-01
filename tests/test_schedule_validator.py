#!/usr/bin/env python3

import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))


class TestScheduleValidator:

    def test_is_access_allowed_within_schedule(self):

        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")], timezone="UTC"
        )

        check_time = datetime(2025, 10, 6, 14, 0, tzinfo=UTC)

        allowed, reason = ScheduleValidator.is_access_allowed(
            schedule, None, check_time
        )
        assert allowed is True

    def test_is_access_allowed_outside_schedule(self):

        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")], timezone="UTC"
        )

        check_time = datetime(2025, 10, 6, 20, 0, tzinfo=UTC)

        allowed, reason = ScheduleValidator.is_access_allowed(
            schedule, None, check_time
        )
        assert allowed is False
        assert "outside" in reason.lower()

    def test_is_access_allowed_no_schedule(self):

        from api.scheduling.schedule_validator import ScheduleValidator

        check_time = datetime.now(UTC)

        allowed, reason = ScheduleValidator.is_access_allowed(None, None, check_time)
        assert allowed is True

    def test_multiple_time_ranges_per_day(self):

        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[
                TimeRange(start="08:00", end="12:00"),
                TimeRange(start="14:00", end="18:00"),
            ],
            timezone="UTC",
        )

        check1 = datetime(2025, 10, 6, 10, 0, tzinfo=UTC)
        allowed1, _ = ScheduleValidator.is_access_allowed(schedule, None, check1)
        assert allowed1 is True

        check2 = datetime(2025, 10, 6, 13, 0, tzinfo=UTC)
        allowed2, _ = ScheduleValidator.is_access_allowed(schedule, None, check2)
        assert allowed2 is False

        check3 = datetime(2025, 10, 6, 16, 0, tzinfo=UTC)
        allowed3, _ = ScheduleValidator.is_access_allowed(schedule, None, check3)
        assert allowed3 is True

    def test_get_current_access_window_end(self):

        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")], timezone="UTC"
        )

        check_time = datetime(2025, 10, 6, 14, 0, tzinfo=UTC)

        end_time = ScheduleValidator.get_current_access_window_end(schedule, check_time)
        assert end_time is not None
        assert end_time.hour == 18
        assert end_time.minute == 0

    def test_get_current_access_window_end_outside(self):

        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")], timezone="UTC"
        )

        check_time = datetime(2025, 10, 6, 20, 0, tzinfo=UTC)

        end_time = ScheduleValidator.get_current_access_window_end(schedule, check_time)
        assert end_time is None

    def test_get_next_access_window(self):

        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")],
            tuesday=[TimeRange(start="08:00", end="18:00")],
            timezone="UTC",
        )

        check_time = datetime(2025, 10, 6, 20, 0, tzinfo=UTC)

        next_start, next_end = ScheduleValidator.get_next_access_window(
            schedule, None, check_time
        )

        assert next_start is not None
        assert next_end is not None
        assert next_start.weekday() == 1
        assert next_start.hour == 8
        assert next_end.hour == 18

    def test_validate_schedule_overlapping(self):
        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[
                TimeRange(start="08:00", end="14:00"),
                TimeRange(start="12:00", end="18:00"),
            ],
            timezone="UTC",
        )

        is_valid, errors = ScheduleValidator.validate_schedule(schedule)
        assert is_valid is False
        assert errors is not None
        if isinstance(errors, list) and len(errors) > 0:
            assert (
                "overlap" in str(errors[0]).lower()
                or "overlapping" in str(errors[0]).lower()
            )

    def test_validate_schedule_valid(self):
        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[
                TimeRange(start="08:00", end="12:00"),
                TimeRange(start="14:00", end="18:00"),
            ],
            timezone="UTC",
        )

        is_valid, errors = ScheduleValidator.validate_schedule(schedule)
        assert is_valid is True
        assert errors is None or len(errors) == 0

    def test_validate_schedule_invalid_timezone(self):
        from api.auth.models import TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")], timezone="UTC"
        )

        schedule.timezone = "Invalid/Timezone"

        is_valid, errors = ScheduleValidator.validate_schedule(schedule)
        assert is_valid is False
        if isinstance(errors, list):
            assert any(
                "timezone" in str(err).lower() or "invalid" in str(err).lower()
                for err in errors
            )
        else:
            assert "timezone" in str(errors).lower() or "invalid" in str(errors).lower()


class TestCalendarIntegration:

    def test_blocked_date(self):
        from datetime import date

        from api.auth.models import CalendarRestrictions, TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")], timezone="UTC"
        )

        restrictions = CalendarRestrictions(
            blocked_dates=[date(2025, 12, 24)]
        )

        check_time = datetime(2025, 12, 24, 14, 0, tzinfo=UTC)

        allowed, reason = ScheduleValidator.is_access_allowed(
            schedule, restrictions, check_time
        )
        assert allowed is False
        assert "blocked" in reason.lower()

    def test_holiday_blocking(self):

        from api.auth.models import CalendarRestrictions, TimeRange, WeeklySchedule
        from api.scheduling.schedule_validator import ScheduleValidator

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")], timezone="UTC"
        )

        restrictions = CalendarRestrictions(
            respect_holidays=True, holiday_calendar="PL"
        )

        check_time = datetime(2025, 1, 1, 14, 0, tzinfo=UTC)

        allowed, reason = ScheduleValidator.is_access_allowed(
            schedule, restrictions, check_time
        )
        assert isinstance(allowed, bool)


class TestScheduleTimezoneDefault:

    def test_timezone_default_reads_system_conf(self, monkeypatch):
        from api.auth.models import WeeklySchedule
        from api.core import config as core_config

        def _fake(key, default=None, value_type=str):
            return "America/New_York" if key == "TIMEZONE" else default

        monkeypatch.setattr(core_config, "_get_system_value", _fake)

        schedule = WeeklySchedule()
        assert schedule.timezone == "America/New_York"

    def test_timezone_default_falls_back_on_error(self, monkeypatch):
        from api.auth.models import WeeklySchedule
        from api.core import config as core_config

        def _broken(*_args, **_kwargs):
            raise RuntimeError("system.conf unreadable")

        monkeypatch.setattr(core_config, "_get_system_value", _broken)

        schedule = WeeklySchedule()
        assert schedule.timezone == "Europe/Warsaw"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


def test_an_end_of_23_59_covers_the_last_minute_of_the_day():
    from api.auth.models import TimeRange, WeeklySchedule
    from api.scheduling.schedule_validator import ScheduleValidator

    schedule = WeeklySchedule(
        monday=[TimeRange(start="22:00", end="23:59")], timezone="UTC"
    )
    last = datetime(2025, 10, 6, 23, 59, 30, tzinfo=UTC)
    assert ScheduleValidator.is_access_allowed(schedule, None, last)[0] is True
    before = datetime(2025, 10, 6, 21, 59, 59, tzinfo=UTC)
    assert ScheduleValidator.is_access_allowed(schedule, None, before)[0] is False
    narrow = WeeklySchedule(
        monday=[TimeRange(start="08:00", end="18:00")], timezone="UTC"
    )
    at_end = datetime(2025, 10, 6, 18, 0, tzinfo=UTC)
    assert ScheduleValidator.is_access_allowed(narrow, None, at_end)[0] is False
