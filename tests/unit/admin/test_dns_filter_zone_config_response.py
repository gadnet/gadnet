from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.admin.routes import dns_filter as routes
from api.network.dns_filter.api_response_models import ZoneDNSConfigResponse
from api.network.dns_filter.models import ZoneDNSAssignment, ZoneDNSAssignmentUpdate


class _User:
    username = "admin"
    roles = ["admin"]


def _assignment(zone_id: str) -> ZoneDNSAssignment:
    return ZoneDNSAssignment(zone_id=zone_id, enabled_sources=["src-1"])


@pytest.mark.asyncio
async def test_put_zone_config_answer_validates_against_response_model():
    with (
        patch.object(routes.zone_manager, "get_zone_info", AsyncMock(return_value={})),
        patch.object(
            routes.dns_filter_manager,
            "update_zone_assignment",
            AsyncMock(return_value=_assignment("admin")),
        ),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
    ):
        result = await routes.update_zone_dns_config(
            request=ZoneDNSAssignmentUpdate(enabled_sources=["src-1"]),
            zone_id="admin",
            current_user=_User(),
        )

    answer = ZoneDNSConfigResponse.model_validate(result)
    assert answer.success is True
    assert answer.zone_id == "admin"
    assert answer.config.enabled_sources == ["src-1"]


@pytest.mark.asyncio
async def test_get_zone_config_answer_validates_against_response_model():
    with patch.object(
        routes.dns_filter_manager,
        "get_or_create_zone_assignment",
        AsyncMock(return_value=_assignment("guest")),
    ):
        result = await routes.get_zone_dns_config(zone_id="guest", current_user=_User())

    answer = ZoneDNSConfigResponse.model_validate(result)
    assert answer.zone_id == "guest"
    assert answer.config.zone_id == "guest"
