#!/usr/bin/env python3

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))


class TestImports:

    def test_import_pytz(self):
        import pytz

        assert pytz is not None

        utc = pytz.UTC
        assert utc is not None

        warsaw = pytz.timezone("Europe/Warsaw")
        assert warsaw is not None

    def test_import_holidays(self):
        import holidays

        assert holidays is not None

        pl_holidays = holidays.Poland(years=2025)
        assert len(pl_holidays) > 0

    def test_import_models(self):
        from api.auth.models import (
            ActiveUserSession,
            CalendarRestrictions,
            UserSessionPolicy,
            WeeklySchedule,
        )

        assert UserSessionPolicy is not None
        assert ActiveUserSession is not None
        assert WeeklySchedule is not None
        assert CalendarRestrictions is not None

    def test_import_schedule_validator(self):
        from api.scheduling.schedule_validator import ScheduleValidator

        assert ScheduleValidator is not None

    def test_import_calendar_manager(self):
        from api.scheduling.calendar_manager import CalendarManager

        assert CalendarManager is not None

    def test_import_user_context_authenticator(self):
        from api.auth.user_context import user_context_authenticator

        assert user_context_authenticator is not None


class TestBasicModels:

    def test_time_range_model(self):
        from api.auth.models import TimeRange

        tr = TimeRange(start="08:00", end="18:00")
        assert tr.start == "08:00"
        assert tr.end == "18:00"

    def test_time_range_validation(self):
        from pydantic import ValidationError

        from api.auth.models import TimeRange

        with pytest.raises(ValidationError):
            TimeRange(start="8:00", end="18:00")

    def test_weekly_schedule_model(self):
        from api.auth.models import TimeRange, WeeklySchedule

        schedule = WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")],
            tuesday=[TimeRange(start="08:00", end="18:00")],
            timezone="UTC",
        )

        assert len(schedule.monday) == 1
        assert schedule.timezone == "UTC"

    def test_calendar_restrictions_model(self):
        from datetime import date

        from api.auth.models import CalendarRestrictions

        restrictions = CalendarRestrictions(
            respect_holidays=True,
            holiday_calendar="PL",
            blocked_dates=[date(2025, 12, 24)],
        )

        assert restrictions.respect_holidays is True
        assert restrictions.holiday_calendar == "PL"
        assert len(restrictions.blocked_dates) == 1

    def test_user_session_policy_model(self):

        from api.auth.models import UserSessionPolicy

        policy = UserSessionPolicy(
            policy_id="pol_test_123",
            username="test.user",
            device_mac="aa:bb:cc:dd:ee:ff",
            device_name="TestDevice",
            session_mode="per_user",
            timeout_minutes=480,
            require_reauthentication=True,
            unauthorized_action="quarantine",
            allowed_zones=["trusted"],
            created_by="admin",
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )

        assert policy.policy_id == "pol_test_123"
        assert policy.session_mode == "per_user"
        assert policy.timeout_minutes == 480

    def test_active_user_session_model(self):
        import pytz

        from api.auth.models import ActiveUserSession

        now = datetime.now(pytz.UTC)

        session = ActiveUserSession(
            session_id="sess_test_123",
            device_mac="aa:bb:cc:dd:ee:ff",
            username="test.user",
            windows_username="testuser",
            policy_id="pol_test_123",
            zone="trusted",
            ip_address="192.168.1.100",
            login_time=now,
            last_heartbeat=now,
            expires_at=now + timedelta(hours=8),
        )

        assert session.session_id == "sess_test_123"
        assert session.zone == "trusted"
        assert session.is_expired is False
        assert session.heartbeat_expired is False

    def test_active_session_expiration(self):
        import pytz

        from api.auth.models import ActiveUserSession

        now = datetime.now(pytz.UTC)

        expired_session = ActiveUserSession(
            session_id="sess_expired",
            device_mac="aa:bb:cc:dd:ee:ff",
            username="test.user",
            policy_id="pol_test",
            zone="trusted",
            ip_address="192.168.1.100",
            login_time=now - timedelta(hours=10),
            last_heartbeat=now - timedelta(hours=1),
            expires_at=now - timedelta(hours=1),
        )

        assert expired_session.is_expired is True

    def test_active_session_heartbeat_expiration(self):
        import pytz

        from api.auth.models import ActiveUserSession

        now = datetime.now(pytz.UTC)

        stale_session = ActiveUserSession(
            session_id="sess_stale",
            device_mac="aa:bb:cc:dd:ee:ff",
            username="test.user",
            policy_id="pol_test",
            zone="trusted",
            ip_address="192.168.1.100",
            login_time=now - timedelta(hours=1),
            last_heartbeat=now - timedelta(minutes=15),
            expires_at=now + timedelta(hours=1),
        )

        assert stale_session.heartbeat_expired is True


class TestRequestModels:

    def test_login_request_model(self):
        from api.auth.models import UserContextLoginRequest

        request = UserContextLoginRequest(
            device_mac="aa:bb:cc:dd:ee:ff",
            username="test.user",
            windows_username="testuser",
            ip_address="192.168.1.100",
        )

        assert request.device_mac == "aa:bb:cc:dd:ee:ff"
        assert request.username == "test.user"

    def test_heartbeat_request_model(self):
        from api.auth.models import UserContextHeartbeatRequest

        request = UserContextHeartbeatRequest(
            device_mac="aa:bb:cc:dd:ee:ff", session_id="sess_123"
        )

        assert request.device_mac == "aa:bb:cc:dd:ee:ff"
        assert request.session_id == "sess_123"

    def test_logout_request_model(self):
        from api.auth.models import UserContextLogoutRequest

        request = UserContextLogoutRequest(
            device_mac="aa:bb:cc:dd:ee:ff", session_id="sess_123"
        )

        assert request.device_mac == "aa:bb:cc:dd:ee:ff"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
