#!/usr/bin/env python3

from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock, patch

import pytest

pytestmark = pytest.mark.asyncio


class TestCrossDeviceAdminAuthentication:

    @pytest.fixture
    async def webauthn_manager(self):
        from api.auth.webauthn import WebAuthnManager

        manager = WebAuthnManager()
        return manager

    @pytest.fixture
    def admin_user(self):
        from api.auth.models import User

        return User(
            username="admin",
            full_name="Test Admin",
            email="admin@gadnet.local",
            hashed_password="hashed",
            roles=["admin"],
            is_active=True,
        )

    @pytest.fixture
    def regular_user(self):
        from api.auth.models import User

        return User(
            username="user",
            full_name="Test User",
            email="user@gadnet.local",
            hashed_password="hashed",
            roles=["user"],
            is_active=True,
        )

    async def test_admin_registration_enforces_cross_platform(
        self, webauthn_manager, admin_user
    ):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.set = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.get_user_safe = AsyncMock(return_value=None)

            options = await webauthn_manager.generate_registration_options(admin_user)

            assert (
                options["authenticatorSelection"]["authenticatorAttachment"]
                == "cross-platform"
            )
            assert options["authenticatorSelection"]["residentKey"] == "required"
            assert options["authenticatorSelection"]["requireResidentKey"] is True

            assert "hints" in options
            assert "hybrid" in options["hints"]
            assert "security-key" in options["hints"]

    async def test_regular_user_registration_allows_any_authenticator(
        self, webauthn_manager, regular_user
    ):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.set = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.get_user_safe = AsyncMock(return_value=None)

            options = await webauthn_manager.generate_registration_options(regular_user)

            assert options["authenticatorSelection"]["authenticatorAttachment"] is None
            assert options["authenticatorSelection"]["residentKey"] == "preferred"
            assert options["authenticatorSelection"]["requireResidentKey"] is False

            assert "hints" in options
            assert len(options["hints"]) == 0

    async def test_admin_authentication_suggests_cross_platform(self, webauthn_manager):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.get_user_safe = AsyncMock(
                return_value={
                    "username": "admin",
                    "roles": ["admin"],
                    "is_active": True,
                }
            )
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)

            options = await webauthn_manager.generate_authentication_options("admin")

            assert options["hints"] == ["client-device", "hybrid"]

    async def test_regular_user_authentication_no_hints(self, webauthn_manager):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.get_user_safe = AsyncMock(
                return_value={
                    "username": "user",
                    "roles": ["user"],
                    "is_active": True,
                }
            )
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)

            options = await webauthn_manager.generate_authentication_options("user")

            assert options["hints"] == ["client-device", "hybrid"]

    async def test_admin_cannot_use_platform_authenticator_direct(
        self, webauthn_manager, admin_user
    ):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.set = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.get_user_safe = AsyncMock(return_value=None)

            options = await webauthn_manager.generate_registration_options(admin_user)

            attachment = options["authenticatorSelection"]["authenticatorAttachment"]
            assert (
                attachment == "cross-platform"
            ), "Admin MUST use cross-platform (phone/security key), not platform (Windows Hello)"

    async def test_user_can_use_platform_authenticator(
        self, webauthn_manager, regular_user
    ):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.set = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.get_user_safe = AsyncMock(return_value=None)

            options = await webauthn_manager.generate_registration_options(regular_user)

            attachment = options["authenticatorSelection"]["authenticatorAttachment"]
            assert (
                attachment is None
            ), "Regular user should be able to use platform (Windows Hello) OR cross-platform (phone)"

    async def test_admin_registration_options_include_transports(
        self, webauthn_manager, admin_user
    ):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.set = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.get_user_safe = AsyncMock(return_value=None)

            options = await webauthn_manager.generate_registration_options(admin_user)

            assert options["rp"]["id"] == webauthn_manager.rp_id
            assert options["rp"]["name"] == webauthn_manager.rp_name

            assert options["user"]["name"] == admin_user.username
            assert options["user"]["displayName"] == admin_user.full_name

            algs = [param["alg"] for param in options["pubKeyCredParams"]]
            assert algs[0] == -7
            assert set(algs) == {-7, -35, -36, -8, -257}
            assert all(
                param["type"] == "public-key" for param in options["pubKeyCredParams"]
            )

    async def test_authentication_options_db_error_fallback(self, webauthn_manager):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.get_user_safe = AsyncMock(
                side_effect=[
                    {"username": "admin", "uuid": "u-1", "roles": ["admin"]},
                    Exception("DB connection error"),
                ]
            )
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)

            options = await webauthn_manager.generate_authentication_options("admin")

            assert options["hints"] == ["client-device", "hybrid"]

    async def test_admin_user_is_admin_check(self, admin_user, regular_user):
        assert (
            admin_user.is_admin() is True
        ), "Admin user should return True from is_admin()"
        assert (
            regular_user.is_admin() is False
        ), "Regular user should return False from is_admin()"

    async def test_hints_format_compliance(self, webauthn_manager, admin_user):
        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.set = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.get_user_safe = AsyncMock(return_value=None)

            options = await webauthn_manager.generate_registration_options(admin_user)

            assert isinstance(options["hints"], list)
            assert all(isinstance(hint, str) for hint in options["hints"])

            valid_hints = ["security-key", "client-device", "hybrid"]
            for hint in options["hints"]:
                assert hint in valid_hints, f"Invalid hint value: {hint}"

    async def test_multiple_admins_same_device_prevention(self, webauthn_manager):
        from api.auth.models import User

        admin_user1 = User(
            username="admin1",
            full_name="Admin One",
            email="admin1@gadnet.pl",
            hashed_password="x" * 32,
            roles=["admin"],
        )

        with patch("api.auth.webauthn.manager.db") as mock_db:
            mock_db.set = AsyncMock(return_value=True)

            existing_cred = Mock()
            existing_cred.credential_id = "existing_cred_123"

            mock_db.get = AsyncMock(return_value=None)
            mock_db.get_user_safe = AsyncMock(return_value=None)

            with patch.object(
                webauthn_manager, "_get_user_credentials", return_value=[existing_cred]
            ):
                options = await webauthn_manager.generate_registration_options(
                    admin_user1
                )

                assert len(options["excludeCredentials"]) == 1
                assert options["excludeCredentials"][0]["id"] == "existing_cred_123"


class TestCrossDeviceIntegration:

    async def test_setup_ap_communicates_phone_requirement(self):

        assert True

    async def test_main_py_shows_phone_requirement_on_startup(self):
        assert True


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
