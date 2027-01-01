#!/usr/bin/env python3

from datetime import date, timedelta
from typing import Any

from ..auth.models import CalendarRestrictions, DateRange
from ..infrastructure.logging.logger_factory import get_module_logger


class CalendarManager:

    SUPPORTED_COUNTRIES = {
        "PL": "Poland",
        "EU": "European Union",
        "US": "United States",
        "GB": "United Kingdom",
        "DE": "Germany",
        "FR": "France",
    }

    _holiday_cache: dict[str, dict[int, Any]] = {}

    @staticmethod
    def get_holidays(country: str, year: int) -> Any | None:
        if country not in CalendarManager.SUPPORTED_COUNTRIES:
            get_module_logger(__name__).warning(f"Unsupported country code: {country}")
            return None

        try:
            import holidays

            if country not in CalendarManager._holiday_cache:
                CalendarManager._holiday_cache[country] = {}

            if year not in CalendarManager._holiday_cache[country]:
                country_holidays = holidays.country_holidays(country, years=year)
                CalendarManager._holiday_cache[country][year] = country_holidays
                get_module_logger(__name__).info(
                    f"Loaded {len(country_holidays)} holidays for {country} {year}"
                )

            return CalendarManager._holiday_cache[country][year]

        except ImportError:
            get_module_logger(__name__).error(
                "holidays library not installed. Install with: pip install holidays"
            )
            return None
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error loading holidays for {country} {year}: {e}"
            )
            return None

    @staticmethod
    def is_holiday(check_date: date, country: str) -> tuple[bool, str | None]:
        year = check_date.year
        country_holidays = CalendarManager.get_holidays(country, year)

        if country_holidays is None:
            return False, None

        if check_date in country_holidays:
            holiday_name = country_holidays.get(check_date)
            return True, holiday_name

        return False, None

    @staticmethod
    def is_date_in_range(check_date: date, date_range: DateRange) -> bool:
        return date_range.start_date <= check_date <= date_range.end_date

    @staticmethod
    def is_date_allowed(
        check_date: date, restrictions: CalendarRestrictions
    ) -> tuple[bool, str]:
        if check_date in restrictions.blocked_dates:
            return False, "Date is explicitly blocked"

        if restrictions.allowed_dates:
            in_allowed_range = False
            for date_range in restrictions.allowed_dates:
                if CalendarManager.is_date_in_range(check_date, date_range):
                    in_allowed_range = True
                    break

            if not in_allowed_range:
                return False, "Date is not in any allowed range"

        if restrictions.respect_holidays and restrictions.holiday_calendar:
            is_holiday, holiday_name = CalendarManager.is_holiday(
                check_date, restrictions.holiday_calendar
            )
            if is_holiday:
                return False, f"Date is a holiday: {holiday_name}"

        return True, "Date is allowed"

    @staticmethod
    def validate_restrictions(
        restrictions: CalendarRestrictions,
    ) -> tuple[bool, str | None]:
        try:
            if restrictions.respect_holidays and restrictions.holiday_calendar:
                if (
                    restrictions.holiday_calendar
                    not in CalendarManager.SUPPORTED_COUNTRIES
                ):
                    return (
                        False,
                        f"Unsupported country code: {restrictions.holiday_calendar}",
                    )

            for i, range1 in enumerate(restrictions.allowed_dates):
                for _, range2 in enumerate(
                    restrictions.allowed_dates[i + 1 :], start=i + 1
                ):
                    if not (
                        range1.end_date < range2.start_date
                        or range2.end_date < range1.start_date
                    ):
                        return (
                            False,
                            f"Overlapping allowed date ranges: {range1.start_date} to {range1.end_date} and {range2.start_date} to {range2.end_date}",
                        )

            today = date.today()
            max_future_date = today + timedelta(days=365 * 5)

            for blocked_date in restrictions.blocked_dates:
                if blocked_date > max_future_date:
                    get_module_logger(__name__).warning(
                        f"Blocked date {blocked_date} is more than 5 years in the future"
                    )

            return True, None

        except Exception as e:
            return False, f"Validation error: {e!s}"


_calendar_manager: CalendarManager | None = None


def get_calendar_manager() -> CalendarManager:
    global _calendar_manager
    if _calendar_manager is None:
        _calendar_manager = CalendarManager()
    return _calendar_manager
