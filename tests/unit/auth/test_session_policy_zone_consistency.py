from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from api.auth.models import CalendarRestrictions, UserSessionPolicy
from api.auth.roles.models import RoleSessionDefaults
from api.auth.schemas import CreatePolicyRequest
from api.auth.user_context.auth import UserContextAuthenticator


@pytest.mark.parametrize(
    "model", [UserSessionPolicy, RoleSessionDefaults, CreatePolicyRequest]
)
def test_session_policy_zones_use_one_normalization_contract(model):
    policy = model(
        username="member",
        device_name="phone",
        created_by="admin",
        session_mode="per_user",
        allowed_zones=[" Trusted ", "trusted", "guest", "quarantine", "isolated"],
    )
    assert policy.allowed_zones == ["trusted", "guest", "isolation"]


@pytest.mark.parametrize(
    "model", [UserSessionPolicy, RoleSessionDefaults, CreatePolicyRequest]
)
@pytest.mark.parametrize("zone", ["admin", "not-a-zone", "guest;accept"])
def test_session_policy_rejects_invalid_or_privileged_zones(model, zone):
    with pytest.raises(ValidationError, match="Invalid zone"):
        model(
            username="member",
            device_name="phone",
            created_by="admin",
            session_mode="per_user",
            allowed_zones=[zone],
        )


@pytest.mark.parametrize("mode", ["per_device", "per_user", "per_user_with_schedule"])
def test_calendar_exception_is_honored_in_every_session_mode(mode):
    policy = UserSessionPolicy(
        username="member",
        device_name="phone",
        created_by="admin",
        session_mode=mode,
        calendar_restrictions=CalendarRestrictions(
            blocked_dates=[datetime.now(UTC).date()]
        ),
    )
    allowed, _ = UserContextAuthenticator().check_policy_schedule(policy)
    assert allowed is False


@pytest.mark.parametrize(
    "model", [UserSessionPolicy, RoleSessionDefaults, CreatePolicyRequest]
)
def test_operator_defined_zone_is_accepted_in_every_policy_form(model):
    config = SimpleNamespace(
        network=SimpleNamespace(allowed_zones=lambda: {"guest", "custom_lan", "admin"})
    )
    with patch("api.core.config.get_config", return_value=config):
        policy = model(
            username="member",
            device_name="phone",
            created_by="admin",
            session_mode="per_user",
            allowed_zones=["custom_lan"],
        )
    assert policy.allowed_zones == ["custom_lan"]
