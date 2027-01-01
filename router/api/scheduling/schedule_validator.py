#!/usr/bin/env python3

from datetime import UTC, date, datetime, time, timedelta

import pytz

from ..auth.models import CalendarRestrictions, TimeRange, WeeklySchedule
from ..infrastructure.logging.logger_factory import get_module_logger
from .calendar_manager import CalendarManager

_LAST_MINUTE = time(23, 59)
_WEEKDAYS = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
)
ACCESS_PREVIEW_HOURS = 168


class ScheduleValidator:

    @staticmethod
    def is_access_allowed(
        schedule: WeeklySchedule | None,
        calendar_restrictions: CalendarRestrictions | None,
        check_time: datetime | None = None,
    ) -> tuple[bool, str]:
        if check_time is None:
            check_time = datetime.now(pytz.UTC)

        if schedule is None and calendar_restrictions is None:
            return True, "No restrictions"

        if schedule and schedule.timezone:
            try:
                tz = pytz.timezone(schedule.timezone)
                check_time = check_time.astimezone(tz)
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Invalid timezone {schedule.timezone}: {e}"
                )
                check_time = check_time.astimezone(pytz.UTC)

        if calendar_restrictions:
            calendar_allowed, calendar_reason = ScheduleValidator._check_calendar(
                calendar_restrictions, check_time.date()
            )
            if not calendar_allowed:
                return False, calendar_reason

        if schedule:
            schedule_allowed, schedule_reason = (
                ScheduleValidator._check_weekly_schedule(schedule, check_time)
            )
            if not schedule_allowed:
                return False, schedule_reason

        return True, "Access allowed"

    @staticmethod
    def _check_weekly_schedule(
        schedule: WeeklySchedule, check_time: datetime
    ) -> tuple[bool, str]:
        day_name = _WEEKDAYS[check_time.weekday()]

        day_ranges: list[TimeRange] = getattr(schedule, day_name, [])

        if not day_ranges:
            return False, f"No access allowed on {day_name.capitalize()}"

        current_time = check_time.time()

        for time_range in day_ranges:
            start_time = ScheduleValidator._parse_time(time_range.start)
            end_time = ScheduleValidator._parse_time(time_range.end)

            if ScheduleValidator._in_range(start_time, end_time, current_time):
                return (
                    True,
                    f"Within allowed time range {time_range.start}-{time_range.end}",
                )

        return False, f"Outside allowed time ranges on {day_name.capitalize()}"

    @staticmethod
    def _check_calendar(
        restrictions: CalendarRestrictions, check_date: date
    ) -> tuple[bool, str]:
        return CalendarManager.is_date_allowed(check_date, restrictions)

    @staticmethod
    def _in_range(start_time: time, end_time: time, current_time: time) -> bool:
        if end_time == _LAST_MINUTE:
            return start_time <= current_time
        return start_time <= current_time < end_time

    @staticmethod
    def _parse_time(time_str: str) -> time:
        parts = time_str.split(":")
        return time(hour=int(parts[0]), minute=int(parts[1]))

    @classmethod
    def access_timeline(
        cls,
        schedule: WeeklySchedule | None,
        calendar_restrictions: CalendarRestrictions | None,
        check_time: datetime,
    ) -> tuple[bool, datetime | None]:
        if schedule is None and calendar_restrictions is None:
            return True, None
        if schedule is not None and not any(
            getattr(schedule, day) for day in _WEEKDAYS
        ):
            return False, None

        allowed, _ = cls.is_access_allowed(schedule, calendar_restrictions, check_time)
        zone = pytz.timezone(schedule.timezone) if schedule else UTC
        boundaries = [
            {
                cls._parse_time(value)
                for interval in getattr(schedule, day, ())
                for value in (interval.start, interval.end)
            }
            for day in _WEEKDAYS
        ]
        now = check_time.astimezone(UTC)
        limit = now + timedelta(hours=ACCESS_PREVIEW_HOURS)
        previous = now.astimezone(zone)
        if schedule is None:
            cursor = now.replace(hour=0, minute=0, second=0, microsecond=0)
            step = timedelta(days=1)
        else:
            cursor = now.replace(second=0, microsecond=0)
            step = timedelta(minutes=1)
        cursor += step
        while cursor <= limit:
            local = cursor.astimezone(zone)
            if (
                local.date() != previous.date()
                or local.utcoffset() != previous.utcoffset()
                or local.time() in boundaries[local.weekday()]
            ):
                later, _ = cls.is_access_allowed(
                    schedule, calendar_restrictions, cursor
                )
                if later != allowed:
                    return allowed, local
            previous = local
            cursor += step
        return allowed, None

    @staticmethod
    def get_next_access_window(
        schedule: WeeklySchedule | None,
        calendar_restrictions: CalendarRestrictions | None,
        from_time: datetime | None = None,
    ) -> tuple[datetime, datetime] | None:
        if from_time is None:
            from_time = datetime.now(pytz.UTC)

        if schedule is None:
            return None

        if schedule.timezone:
            try:
                tz = pytz.timezone(schedule.timezone)
                from_time = from_time.astimezone(tz)
            except Exception:
                from_time = from_time.astimezone(pytz.UTC)

        day_names = [
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        ]

        for day_offset in range(7):
            check_date = (from_time + timedelta(days=day_offset)).date()
            check_weekday = check_date.weekday()
            day_name = day_names[check_weekday]

            if calendar_restrictions:
                calendar_allowed, _ = ScheduleValidator._check_calendar(
                    calendar_restrictions, check_date
                )
                if not calendar_allowed:
                    continue

            day_ranges: list[TimeRange] = getattr(schedule, day_name, [])

            for time_range in day_ranges:
                start_time = ScheduleValidator._parse_time(time_range.start)
                end_time = ScheduleValidator._parse_time(time_range.end)

                window_start = datetime.combine(
                    check_date, start_time, tzinfo=from_time.tzinfo
                )
                window_end = datetime.combine(
                    check_date, end_time, tzinfo=from_time.tzinfo
                )

                if window_start > from_time:
                    return window_start, window_end

        return None

    @staticmethod
    def get_current_access_window_end(
        schedule: WeeklySchedule | None, check_time: datetime | None = None
    ) -> datetime | None:
        if check_time is None:
            check_time = datetime.now(pytz.UTC)

        if schedule is None:
            return None

        if schedule.timezone:
            try:
                tz = pytz.timezone(schedule.timezone)
                check_time = check_time.astimezone(tz)
            except Exception:
                check_time = check_time.astimezone(pytz.UTC)

        day_of_week = check_time.weekday()
        day_names = [
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        ]
        day_name = day_names[day_of_week]

        day_ranges: list[TimeRange] = getattr(schedule, day_name, [])
        current_time = check_time.time()

        for time_range in day_ranges:
            start_time = ScheduleValidator._parse_time(time_range.start)
            end_time = ScheduleValidator._parse_time(time_range.end)

            if ScheduleValidator._in_range(start_time, end_time, current_time):
                return datetime.combine(
                    check_time.date(), end_time, tzinfo=check_time.tzinfo
                )

        return None

    @staticmethod
    def validate_schedule(schedule: WeeklySchedule) -> tuple[bool, str | None]:
        try:
            import pytz

            pytz.timezone(schedule.timezone)

            day_names = [
                "monday",
                "tuesday",
                "wednesday",
                "thursday",
                "friday",
                "saturday",
                "sunday",
            ]

            for day_name in day_names:
                day_ranges: list[TimeRange] = getattr(schedule, day_name, [])

                for i, range1 in enumerate(day_ranges):
                    for _, range2 in enumerate(day_ranges[i + 1 :], start=i + 1):
                        start1 = ScheduleValidator._parse_time(range1.start)
                        end1 = ScheduleValidator._parse_time(range1.end)
                        start2 = ScheduleValidator._parse_time(range2.start)
                        end2 = ScheduleValidator._parse_time(range2.end)

                        if not (end1 <= start2 or end2 <= start1):
                            return (
                                False,
                                f"Overlapping time ranges on {day_name}: {range1.start}-{range1.end} and {range2.start}-{range2.end}",
                            )

            return True, None

        except Exception as e:
            return False, f"Validation error: {e!s}"


def validate_schedule(schedule: WeeklySchedule) -> tuple[bool, str | None]:
    return ScheduleValidator.validate_schedule(schedule)
