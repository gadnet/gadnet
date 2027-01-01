#!/usr/bin/env python3

import os
import sys
from unittest.mock import AsyncMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api.auth.middleware import _AUTH_RECOVERY_PATHS, _AUTH_REFRESH_PATHS
from api.core.config import get_config
from api.security.manager import SecurityManager


@pytest.mark.asyncio
async def test_api_and_auth_recovery_use_distinct_buckets_and_config_ceilings():
    mgr = SecurityManager()
    sec = get_config().security

    captured: list[tuple[str, int]] = []

    async def _fake_check_rate_limit(identifier, max_requests):
        captured.append((identifier, max_requests))
        return False, {"remaining": max_requests, "reset_time": 0}

    with (
        patch("api.security.manager.IS_DEVELOPMENT", False),
        patch.object(
            mgr, "check_rate_limit", AsyncMock(side_effect=_fake_check_rate_limit)
        ),
    ):
        await mgr.check_enhanced_rate_limit("1.2.3.4", limit_type="api")
        await mgr.check_enhanced_rate_limit("1.2.3.4", limit_type="auth_recovery")

    assert len(captured) == 2
    (api_id, api_limit), (rec_id, rec_limit) = captured

    assert api_id != rec_id
    assert api_id.endswith(":type:api")
    assert rec_id.endswith(":type:auth_recovery")

    assert api_limit == sec.RATE_LIMIT_API_PER_MINUTE
    assert rec_limit == sec.RATE_LIMIT_AUTH_RECOVERY_PER_MINUTE


@pytest.mark.asyncio
async def test_auth_refresh_uses_its_own_bucket_isolated_from_recovery():
    mgr = SecurityManager()
    sec = get_config().security

    captured: list[tuple[str, int]] = []

    async def _fake_check_rate_limit(identifier, max_requests):
        captured.append((identifier, max_requests))
        return False, {"remaining": max_requests, "reset_time": 0}

    with (
        patch("api.security.manager.IS_DEVELOPMENT", False),
        patch.object(
            mgr, "check_rate_limit", AsyncMock(side_effect=_fake_check_rate_limit)
        ),
    ):
        await mgr.check_enhanced_rate_limit("1.2.3.4", limit_type="auth_recovery")
        await mgr.check_enhanced_rate_limit("1.2.3.4", limit_type="auth_refresh")

    assert len(captured) == 2
    (rec_id, _rec_limit), (ref_id, ref_limit) = captured

    assert rec_id != ref_id
    assert rec_id.endswith(":type:auth_recovery")
    assert ref_id.endswith(":type:auth_refresh")

    assert ref_limit == sec.RATE_LIMIT_AUTH_REFRESH_PER_MINUTE


def test_reauth_flow_paths_are_bucketed_away_from_the_api_pool():
    for path in (
        "/auth/csrf-token",
        "/auth/admin-status",
        "/auth/login",
        "/auth/logout",
        "/health",
    ):
        assert path in _AUTH_RECOVERY_PATHS

    assert "/auth/refresh" in _AUTH_REFRESH_PATHS
    assert "/auth/refresh" not in _AUTH_RECOVERY_PATHS


def test_block_duration_is_no_longer_punitive():
    sec = get_config().security
    assert sec.RATE_LIMIT_BLOCK_DURATION <= 600
    assert sec.RATE_LIMIT_BLOCK_DURATION > 0
    assert sec.MAX_RATE_VIOLATIONS >= 1
