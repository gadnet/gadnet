#!/usr/bin/env python3

import json
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from api.core.database import db
from api.security.emergency_access import EmergencyAdminAccess


@pytest.mark.asyncio
class TestRCEVulnerabilityFix:

    @pytest_asyncio.fixture
    async def emergency_manager(self):
        return EmergencyAdminAccess()

    async def test_malicious_eval_payload_blocked(self, emergency_manager):
        admin_id = "test_admin"

        malicious_payloads = [
            "{'test': __import__('os').system('echo pwned')}",
            "__import__('subprocess').run(['echo', 'pwned'])",
            "globals()['__builtins__']['eval']('print(1)')",
            "1; import os; os.system('echo pwned'); 1",
        ]

        for payload in malicious_payloads:
            with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
                with patch.object(db, "delete", new_callable=AsyncMock) as mock_delete:
                    mock_get.return_value = payload

                    is_locked, reason = await emergency_manager.is_admin_locked_out(
                        admin_id
                    )

                    assert (
                        is_locked is False
                    ), f"Malicious payload was not properly rejected: {payload}"

                    mock_delete.assert_called_once()

    async def test_valid_json_data_accepted(self, emergency_manager):
        admin_id = "test_admin"

        valid_lockout = {
            "expires_at": "2099-12-31T23:59:59+00:00",
            "reason": "Test lockout",
            "locked_by": "system",
        }

        with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
            mock_get.return_value = json.dumps(valid_lockout)

            is_locked, reason = await emergency_manager.is_admin_locked_out(admin_id)

            assert is_locked is True
            assert reason == "Test lockout"

    async def test_dict_data_accepted(self, emergency_manager):
        admin_id = "test_admin"

        valid_lockout = {
            "expires_at": "2099-12-31T23:59:59+00:00",
            "reason": "Direct dict lockout",
        }

        with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
            mock_get.return_value = valid_lockout

            is_locked, reason = await emergency_manager.is_admin_locked_out(admin_id)

            assert is_locked is True
            assert reason == "Direct dict lockout"

    async def test_invalid_json_handled_safely(self, emergency_manager):
        admin_id = "test_admin"

        invalid_json_payloads = [
            "not valid json",
            "{incomplete",
            "{'single': 'quotes'}",
            "",
            "null",
            "undefined",
        ]

        for payload in invalid_json_payloads:
            with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
                with patch.object(db, "delete", new_callable=AsyncMock) as mock_delete:
                    mock_get.return_value = payload

                    is_locked, reason = await emergency_manager.is_admin_locked_out(
                        admin_id
                    )

                    assert (
                        is_locked is False
                    ), f"Invalid JSON should result in not locked: {payload}"
                    assert reason is None

    async def test_no_eval_in_codebase(self):
        import os
        import re

        emergency_access_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "router",
            "api",
            "security",
            "emergency_access.py",
        )

        with open(emergency_access_path, encoding="utf-8") as f:
            content = f.read()

        eval_pattern = re.compile(r"\beval\s*\(")
        lines = content.split("\n")

        eval_found = []
        for i, line in enumerate(lines, 1):
            stripped_line = line.strip()
            if (
                stripped_line.startswith("#")
                or stripped_line.startswith('"""')
                or stripped_line.startswith("'''")
            ):
                continue

            if eval_pattern.search(line):
                eval_found.append((i, line.strip()))

        if eval_found:
            error_msg = "CRITICAL: Found eval() usage in emergency_access.py:\n"
            for line_num, line_content in eval_found:
                error_msg += f"  Line {line_num}: {line_content}\n"
            error_msg += "This is a CRITICAL security vulnerability (RCE)!"
            pytest.fail(error_msg)

        assert (
            "json.loads" in content
        ), "Expected json.loads() to be used instead of eval()"
        assert "import json" in content, "Expected json module to be imported"

    async def test_logging_on_invalid_data(self, emergency_manager):
        admin_id = "test_admin"

        with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
            with patch.object(db, "delete", new_callable=AsyncMock):
                with patch(
                    "api.security.emergency_access.get_module_logger"
                ) as mock_get_logger:
                    mock_logger = mock_get_logger.return_value
                    mock_get.return_value = "invalid{json"

                    await emergency_manager.is_admin_locked_out(admin_id)

                    assert mock_logger.error.call_count >= 2
                    error_calls = [
                        str(call) for call in mock_logger.error.call_args_list
                    ]

                    assert any(
                        "Invalid lockout data format" in str(call)
                        for call in error_calls
                    )
                    assert any(admin_id in str(call) for call in error_calls)


@pytest.mark.asyncio
class TestSecurityBestPractices:

    async def test_expired_lockout_cleaned_up(self):
        manager = EmergencyAdminAccess()
        admin_id = "test_admin"

        expired_lockout = {
            "expires_at": "2020-01-01T00:00:00+00:00",
            "reason": "Old lockout",
        }

        with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
            with patch.object(db, "delete", new_callable=AsyncMock) as mock_delete:
                mock_get.return_value = json.dumps(expired_lockout)

                is_locked, reason = await manager.is_admin_locked_out(admin_id)

                assert is_locked is False

                mock_delete.assert_called_once()

    async def test_lockout_without_expiry_handled(self):
        manager = EmergencyAdminAccess()
        admin_id = "test_admin"

        lockout_no_expiry = {
            "reason": "Permanent lockout"
        }

        with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
            mock_get.return_value = json.dumps(lockout_no_expiry)

            is_locked, reason = await manager.is_admin_locked_out(admin_id)

            assert is_locked is True
            assert reason == "Permanent lockout"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
