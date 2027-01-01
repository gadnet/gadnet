from __future__ import annotations

import fnmatch
from typing import Any
from unittest.mock import patch

import pytest

_SUB_KEY = "push_subscription:admin-uuid:abc"


class _FakeDB:
    def __init__(self, store: dict[str, Any] | None = None):
        self.store: dict[str, Any] = dict(store or {})

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def get(self, key):
        return self.store.get(key)


def _sysval(overrides: dict[str, str]):
    def _get(key, default=None, value_type=str):
        return overrides.get(key, default)

    return _get


async def _coverage(db: _FakeDB, **sysconf: str):
    from api.admin.routes import push_protection as pp
    from api.core import config as config_mod

    with (
        patch.object(pp, "_get_db", return_value=db),
        patch.object(config_mod, "_get_system_value", _sysval(sysconf)),
    ):
        return await pp.get_push_coverage(current_user=None)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_detection_on_with_no_subscription_is_reported_as_a_gap():
    result = await _coverage(
        _FakeDB(),
        ANOMALY_DETECTION_ENABLED="true",
        IPS_ENFORCEMENT_MODE="dry_run",
        WEBPUSH_PAGE_PATH="/onboarding",
    )

    assert result.subscriptions == 0
    assert result.detection_enabled is True
    assert result.reachable is False
    assert result.warning, "the gap must be stated, not left to be inferred"
    assert result.enrol_path, "the warning needs somewhere to send the operator"


@pytest.mark.asyncio
async def test_a_subscribed_router_reports_no_warning():
    result = await _coverage(
        _FakeDB(
            {
                "users:admin": {
                    "uuid": "admin-uuid",
                    "roles": ["admin"],
                    "is_active": True,
                },
                _SUB_KEY: {"user_uuid": "admin-uuid", "endpoint": "https://x/y"},
            }
        ),
        ANOMALY_DETECTION_ENABLED="true",
        IPS_ENFORCEMENT_MODE="dry_run",
    )

    assert result.subscriptions == 1
    assert result.reachable is True
    assert result.warning == ""


@pytest.mark.asyncio
async def test_dry_run_still_counts_as_detection():
    result = await _coverage(
        _FakeDB(),
        ANOMALY_DETECTION_ENABLED="false",
        IPS_ENFORCEMENT_MODE="dry_run",
    )
    assert result.detection_enabled is True
    assert result.warning


@pytest.mark.asyncio
async def test_everything_off_is_not_reported_as_a_gap():
    result = await _coverage(
        _FakeDB(),
        ANOMALY_DETECTION_ENABLED="false",
        IPS_ENFORCEMENT_MODE="off",
    )
    assert result.detection_enabled is False
    assert result.warning == ""


@pytest.mark.asyncio
async def test_a_recent_prune_is_surfaced():
    from api.infrastructure.notifications.push_worker import PUSH_LAST_PRUNE_KEY

    db = _FakeDB(
        {
            PUSH_LAST_PRUNE_KEY: {
                "endpoint_hash": "deadbeef",
                "status": 404,
                "at": "2026-09-13T00:00:00+00:00",
            }
        }
    )
    result = await _coverage(
        db,
        ANOMALY_DETECTION_ENABLED="false",
        IPS_ENFORCEMENT_MODE="off",
    )

    assert result.last_prune_at == "2026-09-13T00:00:00+00:00"
    assert result.warning, "a pruned subscription with none left must be flagged"
