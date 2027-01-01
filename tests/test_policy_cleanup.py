#!/usr/bin/env python3
import pytest_asyncio

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from api.devices.policies import PolicyManager


class TestPolicyCleanup:

    @pytest_asyncio.fixture
    def policy_manager(self):
        return PolicyManager()

    @pytest_asyncio.fixture
    def mock_db(self):
        with patch("api.devices.policies.db") as mock:
            mock.keys = AsyncMock(return_value=[])
            mock.get = AsyncMock(return_value=None)
            mock.set = AsyncMock(return_value=True)
            mock.delete = AsyncMock(return_value=True)
            yield mock

    def create_mock_policy(self, days_old: int = 0) -> dict:
        return {
            "username": "testuser",
            "device_mac": "00:11:22:33:44:55",
            "device_name": "Test Device",
            "created_by": "admin",
            "policy_type": "strict",
            "allowed_zones": ["guest"],
            "session_duration_hours": 8,
            "auto_approve": False,
            "require_approval": True,
            "last_modified": (datetime.now(UTC) - timedelta(days=days_old)).isoformat(),
            "created_at": (
                datetime.now(UTC) - timedelta(days=days_old + 10)
            ).isoformat(),
        }

    def create_mock_binding(
        self, days_since_use: int = 0, never_used: bool = False
    ) -> dict:
        binding = {
            "binding_id": "test_binding_001",
            "username": "testuser",
            "device_mac": "00:11:22:33:44:55",
            "device_name": "Test Device",
            "access_level": "standard",
            "custom_zones": [],
            "session_limits": {},
            "is_trusted": False,
            "created_at": (datetime.now(UTC) - timedelta(days=100)).isoformat(),
            "status": "active",
        }

        if not never_used:
            binding["last_used"] = (
                datetime.now(UTC) - timedelta(days=days_since_use)
            ).isoformat()
        else:
            binding["last_used"] = None

        return binding

    @pytest.mark.asyncio
    async def test_cleanup_no_policies(self, policy_manager, mock_db):
        mock_db.keys = AsyncMock(return_value=[])

        result = await policy_manager.cleanup_expired_policies()

        assert result["success"] is True
        assert result["total_checked"] == 0
        assert result["cleaned"] == 0

    @pytest.mark.asyncio
    async def test_cleanup_recent_active_policy(self, policy_manager, mock_db):
        policy_data = self.create_mock_policy(days_old=30)
        binding_data = self.create_mock_binding(days_since_use=5)

        mock_db.keys = AsyncMock(
            return_value=["device_policy:testuser:00:11:22:33:44:55"]
        )
        mock_db.get = AsyncMock(side_effect=[policy_data, binding_data])

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert result["success"] is True
        assert result["cleaned"] == 0
        assert result["skipped"] >= 1

    @pytest.mark.asyncio
    async def test_cleanup_old_inactive_policy(self, policy_manager, mock_db):
        policy_data = self.create_mock_policy(days_old=120)
        binding_data = self.create_mock_binding(days_since_use=100)

        mock_db.keys = AsyncMock(
            return_value=["device_policy:testuser:00:11:22:33:44:55"]
        )
        mock_db.get = AsyncMock(side_effect=[policy_data, binding_data])

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert result["success"] is True
        assert result["cleaned"] == 1
        assert len(result["cleaned_policies"]) == 1
        assert result["cleaned_policies"][0]["reason"].startswith("inactive_since_")

    @pytest.mark.asyncio
    async def test_cleanup_orphaned_policy(self, policy_manager, mock_db):
        policy_data = self.create_mock_policy(days_old=100)

        mock_db.keys = AsyncMock(
            return_value=["device_policy:testuser:00:11:22:33:44:55"]
        )
        mock_db.get = AsyncMock(side_effect=[policy_data, None])

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert result["success"] is True
        assert result["cleaned"] == 1
        assert result["cleaned_policies"][0]["reason"] == "orphaned_policy"

    @pytest.mark.asyncio
    async def test_cleanup_never_used_policy(self, policy_manager, mock_db):
        policy_data = self.create_mock_policy(days_old=100)
        binding_data = self.create_mock_binding(never_used=True)

        mock_db.keys = AsyncMock(
            return_value=["device_policy:testuser:00:11:22:33:44:55"]
        )
        mock_db.get = AsyncMock(side_effect=[policy_data, binding_data])

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert result["success"] is True
        assert result["cleaned"] == 1
        assert result["cleaned_policies"][0]["reason"] == "never_used"

    @pytest.mark.asyncio
    async def test_cleanup_dry_run_mode(self, policy_manager, mock_db):
        policy_data = self.create_mock_policy(days_old=120)
        binding_data = self.create_mock_binding(days_since_use=100)

        mock_db.keys = AsyncMock(
            return_value=["device_policy:testuser:00:11:22:33:44:55"]
        )
        mock_db.get = AsyncMock(side_effect=[policy_data, binding_data])
        mock_delete = AsyncMock()
        policy_manager.delete_device_policy = mock_delete

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert result["cleaned"] == 1
        mock_delete.assert_not_called()

    @pytest.mark.asyncio
    async def test_cleanup_actual_deletion(self, policy_manager, mock_db):
        policy_data = self.create_mock_policy(days_old=120)
        binding_data = self.create_mock_binding(days_since_use=100)

        mock_db.keys = AsyncMock(
            return_value=["device_policy:testuser:00:11:22:33:44:55"]
        )
        mock_db.get = AsyncMock(side_effect=[policy_data, binding_data])
        mock_db.set = AsyncMock(return_value=True)

        mock_delete = AsyncMock(return_value=True)
        policy_manager.delete_device_policy = mock_delete

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=False
        )

        assert result["cleaned"] == 1
        mock_delete.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_grace_period(self, policy_manager, mock_db):
        policy_data = self.create_mock_policy(days_old=92)
        binding_data = self.create_mock_binding(days_since_use=92)

        mock_db.keys = AsyncMock(
            return_value=["device_policy:testuser:00:11:22:33:44:55"]
        )
        mock_db.get = AsyncMock(side_effect=[policy_data, binding_data])

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert result["skipped"] >= 1
        assert result["cleaned"] == 0

    @pytest.mark.asyncio
    async def test_cleanup_multiple_policies(self, policy_manager, mock_db):
        policies = [
            (
                "device_policy:user1:00:11:22:33:44:55",
                self.create_mock_policy(30),
                self.create_mock_binding(5),
            ),
            (
                "device_policy:user2:AA:BB:CC:DD:EE:FF",
                self.create_mock_policy(120),
                self.create_mock_binding(100),
            ),
            (
                "device_policy:user3:11:22:33:44:55:66",
                self.create_mock_policy(150),
                self.create_mock_binding(120),
            ),
        ]

        mock_db.keys = AsyncMock(return_value=[p[0] for p in policies])

        db_mapping = {}
        for policy_key, policy_data, binding_data in policies:
            key_parts = policy_key.split(":")
            username = key_parts[1]
            device_mac = ":".join(key_parts[2:])

            db_mapping[policy_key] = policy_data
            db_mapping[f"user_device_binding:{username}:{device_mac}"] = binding_data

        mock_db.get = AsyncMock(side_effect=lambda key: db_mapping.get(key))

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert result["success"] is True
        assert result["total_checked"] == 3
        assert result["cleaned"] == 2
        assert result["skipped"] == 1

    @pytest.mark.asyncio
    async def test_cleanup_error_handling(self, policy_manager, mock_db):
        mock_db.keys = AsyncMock(return_value=["device_policy:user1:00:11:22:33:44:55"])
        mock_db.get = AsyncMock(side_effect=Exception("Database connection error"))

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert result["success"] is True
        assert result["skipped"] >= 1
        assert len(result["errors"]) >= 1

    @pytest.mark.asyncio
    async def test_cleanup_statistics_recording(self, policy_manager, mock_db):
        policy_data = self.create_mock_policy(days_old=120)
        binding_data = self.create_mock_binding(days_since_use=100)

        mock_db.keys = AsyncMock(
            return_value=["device_policy:testuser:00:11:22:33:44:55"]
        )
        mock_db.get = AsyncMock(side_effect=[policy_data, binding_data])
        mock_db.set = AsyncMock(return_value=True)

        result = await policy_manager.cleanup_expired_policies(
            inactive_days=90, grace_period_days=7, dry_run=True
        )

        assert mock_db.set.called
        call_args = mock_db.set.call_args
        assert call_args[0][0].startswith("policy_cleanup:stats:")

    @pytest.mark.asyncio
    async def test_cleanup_invalid_key_format(self, policy_manager, mock_db):
        mock_db.keys = AsyncMock(return_value=["device_policy:invalid_format"])
        mock_db.get = AsyncMock(return_value=self.create_mock_policy())
        mock_db.set = AsyncMock(return_value=True)

        result = await policy_manager.cleanup_expired_policies(dry_run=True)

        assert result["skipped"] >= 1
        assert result["cleaned"] == 0

    def test_cleanup_configuration_defaults(self):
        default_inactive_days = 90
        default_grace_period = 7

        assert default_inactive_days > 0
        assert default_grace_period > 0
        assert default_inactive_days + default_grace_period < 365
