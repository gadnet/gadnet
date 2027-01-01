from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.admin.routes import internet_access as routes
from api.core.exceptions import HTTPValidationError
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetProfileInput,
)


@pytest.mark.parametrize("applied", [True, False])
@pytest.mark.parametrize("updating", [True, False])
async def test_profile_reports_real_apply_result_without_creating_a_rule(
    applied, updating
):
    profile = InternetProfile(
        name="Vendor updates", domains=["updates.example.com"], ports=[443]
    )
    body = InternetProfileInput(
        name=profile.name, domains=profile.domains, ports=["443"]
    )
    policy = InternetPolicy(profiles=[profile])
    with (
        patch.object(routes.service, "load_policy", AsyncMock(return_value=policy)),
        patch.object(routes.service, "upsert_profile", AsyncMock()) as save,
        patch.object(routes.service, "upsert_rule", AsyncMock()) as rule_save,
        patch.object(routes, "_apply", AsyncMock(return_value=applied)),
        patch.object(routes.audit_logger, "log_security_event", AsyncMock()),
    ):
        if updating:
            result = await routes.update_internet_profile(
                body, profile.profile_id, SimpleNamespace(username="parent")
            )
            assert result["profile"]["profile_id"] == profile.profile_id
        else:
            result = await routes.create_internet_profile(
                body, SimpleNamespace(username="parent")
            )
        assert result["success"] is True
        assert result["applied"] is applied
        assert result["profile"]["ports"] == [443]
        save.assert_awaited_once()
        rule_save.assert_not_awaited()


async def test_empty_profile_is_rejected_before_storage():
    with patch.object(routes.service, "upsert_profile", AsyncMock()) as save:
        with pytest.raises(HTTPValidationError):
            await routes.create_internet_profile(
                InternetProfileInput(name="Empty"), SimpleNamespace(username="parent")
            )
        save.assert_not_awaited()
