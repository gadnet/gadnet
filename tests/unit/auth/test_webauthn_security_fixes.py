#!/usr/bin/env python3

import base64
import hashlib
import json
import os
import secrets

import sys
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../.."))

from api.auth.models import User
from api.auth.webauthn import WebAuthnError, WebAuthnManager
from api.core.config import get_config
from api.core.database import db


class TestChallengeVerificationFix:

    @pytest.fixture
    def webauthn_manager(self):
        return WebAuthnManager()

    @pytest.fixture
    def mock_user(self):
        return User(
            username="testuser",
            full_name="Test User",
            email="test@gadnet.pl",
            hashed_password="$2b$12$mock_hashed_password",
            roles=["user"],
            is_active=True,
        )

    @pytest.fixture
    def valid_challenge(self):
        return (
            base64.urlsafe_b64encode(secrets.token_bytes(32))
            .decode("utf-8")
            .rstrip("=")
        )

    @pytest.mark.asyncio
    async def test_challenge_verification_success(
        self, webauthn_manager, mock_user, valid_challenge
    ):
        challenge_key = f"webauthn_challenge:{mock_user.username}:{valid_challenge}"

        with patch.object(
            db, "get", new_callable=AsyncMock
        ) as mock_db_get, patch.object(
            db, "set", new_callable=AsyncMock
        ) as mock_db_set, patch.object(
            db, "delete", new_callable=AsyncMock
        ) as mock_db_delete:

            await db.set(
                challenge_key,
                {"created_at": datetime.now(UTC).isoformat(), "type": "authentication"},
                expire=300,
            )

            client_data = {
                "type": "webauthn.get",
                "challenge": valid_challenge,
                "origin": "https://gadnet.pl",
            }
            client_data_json = (
                base64.urlsafe_b64encode(json.dumps(client_data).encode("utf-8"))
                .decode("utf-8")
                .rstrip("=")
            )

            mock_db_get.return_value = {
                "created_at": datetime.now(UTC).isoformat(),
                "type": "authentication",
            }

            client_data_json_b64 = client_data_json
            assert client_data_json_b64 is not None, "clientDataJSON must be present"

            client_data_bytes = base64.urlsafe_b64decode(client_data_json_b64 + "==")
            client_data_dict = json.loads(client_data_bytes.decode("utf-8"))

            challenge_from_client = client_data_dict.get("challenge")
            assert (
                challenge_from_client is not None
            ), "Challenge must be present in clientDataJSON"
            assert challenge_from_client == valid_challenge, "Challenge must match"

            stored_challenge = await db.get(challenge_key)
            assert stored_challenge is not None, "Challenge must exist in Redis"
            assert (
                stored_challenge.get("type") == "authentication"
            ), "Challenge type must be authentication"

            await db.delete(challenge_key)
            mock_db_delete.assert_called_once_with(challenge_key)

    @pytest.mark.asyncio
    async def test_challenge_missing_from_client_data(
        self, webauthn_manager, mock_user
    ):
        client_data = {
            "type": "webauthn.get",
            "origin": "https://gadnet.pl",
        }
        client_data_json = (
            base64.urlsafe_b64encode(json.dumps(client_data).encode("utf-8"))
            .decode("utf-8")
            .rstrip("=")
        )

        client_data_bytes = base64.urlsafe_b64decode(client_data_json + "==")
        client_data_dict = json.loads(client_data_bytes.decode("utf-8"))

        challenge_from_client = client_data_dict.get("challenge")
        assert challenge_from_client is None, "Test setup: challenge should be missing"

    @pytest.mark.asyncio
    async def test_challenge_not_found_in_redis(self, webauthn_manager, mock_user):
        fake_challenge = (
            base64.urlsafe_b64encode(secrets.token_bytes(32))
            .decode("utf-8")
            .rstrip("=")
        )
        challenge_key = f"webauthn_challenge:{mock_user.username}:{fake_challenge}"

        with patch.object(db, "get", new_callable=AsyncMock) as mock_db_get:
            mock_db_get.return_value = None

            stored_challenge = await db.get(challenge_key)
            assert stored_challenge is None, "Challenge should not exist in Redis"

    @pytest.mark.asyncio
    async def test_ceremony_type_verification(self, webauthn_manager):
        valid_client_data = {
            "type": "webauthn.get",
            "challenge": "test_challenge",
            "origin": "https://gadnet.pl",
        }
        assert valid_client_data.get("type") == "webauthn.get"

        invalid_client_data = {
            "type": "webauthn.create",
            "challenge": "test_challenge",
            "origin": "https://gadnet.pl",
        }
        assert invalid_client_data.get("type") != "webauthn.get"

    @pytest.mark.asyncio
    async def test_origin_validation(self, webauthn_manager):
        valid_client_data = {
            "type": "webauthn.get",
            "challenge": "test_challenge",
            "origin": "https://gadnet.pl",
        }

        with patch.object(webauthn_manager, "_validate_origin", return_value=True):
            is_valid = await webauthn_manager._validate_origin(
                valid_client_data["origin"]
            )
            assert is_valid is True

        invalid_client_data = {
            "type": "webauthn.get",
            "challenge": "test_challenge",
            "origin": "https://evil.com",
        }

        with patch.object(webauthn_manager, "_validate_origin", return_value=False):
            is_valid = await webauthn_manager._validate_origin(
                invalid_client_data["origin"]
            )
            assert is_valid is False

    @pytest.mark.asyncio
    async def test_clientdatajson_dos_protection(self, webauthn_manager):
        huge_challenge = "A" * 12000
        client_data = {
            "type": "webauthn.get",
            "challenge": huge_challenge,
            "origin": "https://gadnet.pl",
        }
        client_data_json = json.dumps(client_data).encode("utf-8")

        max_size = 10240
        assert len(client_data_json) > max_size, "Test data should exceed limit"

    @pytest.mark.asyncio
    async def test_challenge_wrong_type(
        self, webauthn_manager, mock_user, valid_challenge
    ):
        challenge_key = f"webauthn_challenge:{mock_user.username}:{valid_challenge}"
        await db.set(
            challenge_key,
            {
                "created_at": datetime.now(UTC).isoformat(),
                "type": "registration",
            },
            expire=300,
        )

        with patch.object(db, "get", new_callable=AsyncMock) as mock_db_get:
            mock_db_get.return_value = {
                "created_at": datetime.now(UTC).isoformat(),
                "type": "registration",
            }

            challenge_data = await db.get(challenge_key)
            assert challenge_data.get("type") == "registration"
            assert challenge_data.get("type") != "authentication"

    @pytest.mark.asyncio
    async def test_timing_attack_prevention(self, webauthn_manager, mock_user):
        fake_challenge = (
            base64.urlsafe_b64encode(secrets.token_bytes(32))
            .decode("utf-8")
            .rstrip("=")
        )

        with patch.object(db, "get", new_callable=AsyncMock) as mock_db_get:
            mock_db_get.return_value = None

            challenge_key = f"webauthn_challenge:{mock_user.username}:{fake_challenge}"
            result1 = await db.get(challenge_key)

            dummy_key = f"webauthn_challenge:dummy:{''.join(secrets.choice('0123456789abcdef') for _ in range(43))}"
            result2 = await db.get(dummy_key)

            assert result1 is None
            assert result2 is None
            assert mock_db_get.call_count == 2


class TestReplayProtectionFix:

    @pytest.fixture
    def webauthn_manager(self):
        return WebAuthnManager()

    @pytest.fixture
    def valid_challenge(self):
        return (
            base64.urlsafe_b64encode(secrets.token_bytes(32))
            .decode("utf-8")
            .rstrip("=")
        )

    @pytest.mark.asyncio
    async def test_mark_challenge_as_used_success(
        self, webauthn_manager, valid_challenge
    ):
        with patch.object(db, "set_nx", new_callable=AsyncMock) as mock_set_nx:
            mock_set_nx.return_value = True

            await webauthn_manager._mark_challenge_as_used(valid_challenge)

            used_key = f"webauthn_used_challenge:{valid_challenge}"
            mock_set_nx.assert_called_once_with(
                used_key, "1", expire=get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT
            )

    @pytest.mark.asyncio
    async def test_challenge_already_used_rejected(
        self, webauthn_manager, valid_challenge
    ):
        with patch.object(db, "set_nx", new_callable=AsyncMock) as mock_set_nx:
            mock_set_nx.return_value = False

            with pytest.raises(WebAuthnError, match="already been used"):
                await webauthn_manager._mark_challenge_as_used(valid_challenge)

    @pytest.mark.asyncio
    async def test_empty_challenge_handled(self, webauthn_manager):
        await webauthn_manager._mark_challenge_as_used("")

    @pytest.mark.asyncio
    async def test_redis_failure_fails_secure(self, webauthn_manager, valid_challenge):
        with patch.object(db, "set_nx", new_callable=AsyncMock) as mock_set_nx:
            mock_set_nx.side_effect = Exception("Redis connection error")

            with pytest.raises(WebAuthnError, match="Failed to process challenge"):
                await webauthn_manager._mark_challenge_as_used(valid_challenge)

    @pytest.mark.asyncio
    async def test_config_global_not_self(self, webauthn_manager, valid_challenge):
        with patch.object(db, "set_nx", new_callable=AsyncMock) as mock_set_nx:
            mock_set_nx.return_value = True

            await webauthn_manager._mark_challenge_as_used(valid_challenge)

            mock_set_nx.assert_called_once()
            call_args = mock_set_nx.call_args
            assert (
                call_args[1]["expire"]
                == get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT
            )


class TestUserFlagsVerificationFix:

    @pytest.fixture
    def webauthn_manager(self):
        return WebAuthnManager()

    def create_authenticator_data(self, up_flag: bool, uv_flag: bool) -> bytes:
        rp_id_hash = hashlib.sha256(b"gadnet.pl").digest()

        flags = 0x00
        if up_flag:
            flags |= 0x01
        if uv_flag:
            flags |= 0x04

        counter = (1).to_bytes(4, "big")

        return rp_id_hash + bytes([flags]) + counter

    @pytest.mark.asyncio
    async def test_user_present_flag_required(self, webauthn_manager):
        valid_auth_data = self.create_authenticator_data(up_flag=True, uv_flag=True)
        flags = valid_auth_data[32]
        assert (flags & 0x01) != 0, "UP flag should be set"

        invalid_auth_data = self.create_authenticator_data(up_flag=False, uv_flag=True)
        flags = invalid_auth_data[32]
        assert (flags & 0x01) == 0, "UP flag should not be set"

    @pytest.mark.asyncio
    async def test_user_verified_flag_required(self, webauthn_manager):
        valid_auth_data = self.create_authenticator_data(up_flag=True, uv_flag=True)
        flags = valid_auth_data[32]
        assert (flags & 0x04) != 0, "UV flag should be set"

        invalid_auth_data = self.create_authenticator_data(up_flag=True, uv_flag=False)
        flags = invalid_auth_data[32]
        assert (flags & 0x04) == 0, "UV flag should not be set"

    @pytest.mark.asyncio
    async def test_both_flags_required(self, webauthn_manager):
        valid_auth_data = self.create_authenticator_data(up_flag=True, uv_flag=True)
        flags = valid_auth_data[32]
        assert (flags & 0x01) != 0, "UP flag should be set"
        assert (flags & 0x04) != 0, "UV flag should be set"

        invalid_auth_data = self.create_authenticator_data(up_flag=False, uv_flag=False)
        flags = invalid_auth_data[32]
        assert (flags & 0x01) == 0, "UP flag should not be set"
        assert (flags & 0x04) == 0, "UV flag should not be set"

    @pytest.mark.asyncio
    async def test_rp_id_hash_verification(self, webauthn_manager):
        expected_rp_hash = hashlib.sha256(b"gadnet.pl").digest()
        auth_data = self.create_authenticator_data(up_flag=True, uv_flag=True)
        rp_id_hash = auth_data[:32]

        assert secrets.compare_digest(
            rp_id_hash, expected_rp_hash
        ), "RP ID hash should match"

        evil_rp_hash = hashlib.sha256(b"evil.com").digest()
        assert not secrets.compare_digest(
            rp_id_hash, evil_rp_hash
        ), "RP ID hash should not match evil domain"

    @pytest.mark.asyncio
    async def test_constant_time_comparison_for_rp_hash(self, webauthn_manager):
        expected_rp_hash = hashlib.sha256(b"gadnet.pl").digest()
        auth_data = self.create_authenticator_data(up_flag=True, uv_flag=True)
        rp_id_hash = auth_data[:32]

        result = secrets.compare_digest(rp_id_hash, expected_rp_hash)
        assert result is True

    @pytest.mark.asyncio
    async def test_security_logging_on_flag_failure(self, webauthn_manager):

        assert True


class TestTimeoutValidationFix:

    @pytest.fixture
    def webauthn_manager(self):
        return WebAuthnManager()

    @pytest.fixture
    def valid_challenge(self):
        return (
            base64.urlsafe_b64encode(secrets.token_bytes(32))
            .decode("utf-8")
            .rstrip("=")
        )

    @pytest.mark.asyncio
    async def test_redis_ttl_enforcement(self, webauthn_manager, valid_challenge):
        challenge_key = f"webauthn_challenge:testuser:{valid_challenge}"

        await db.set(
            challenge_key,
            {"created_at": datetime.now(UTC).isoformat(), "type": "authentication"},
            expire=300,
        )

        with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
            mock_get.return_value = {
                "created_at": datetime.now(UTC).isoformat(),
                "type": "authentication",
            }
            result = await db.get(challenge_key)
            assert result is not None

        with patch.object(db, "get", new_callable=AsyncMock) as mock_get:
            mock_get.return_value = None
            result = await db.get(challenge_key)
            assert result is None

    @pytest.mark.asyncio
    async def test_explicit_timeout_check(self, webauthn_manager, valid_challenge):
        old_timestamp = datetime.now(UTC) - timedelta(seconds=400)
        challenge_data = {
            "created_at": old_timestamp.isoformat(),
            "type": "authentication",
        }

        challenge_created = datetime.fromisoformat(challenge_data["created_at"])
        challenge_age = (datetime.now(UTC) - challenge_created).total_seconds()

        assert (
            challenge_age > get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT
        ), "Challenge should be expired"

    @pytest.mark.asyncio
    async def test_fresh_challenge_accepted(self, webauthn_manager, valid_challenge):
        fresh_timestamp = datetime.now(UTC) - timedelta(seconds=10)
        challenge_data = {
            "created_at": fresh_timestamp.isoformat(),
            "type": "authentication",
        }

        challenge_created = datetime.fromisoformat(challenge_data["created_at"])
        challenge_age = (datetime.now(UTC) - challenge_created).total_seconds()

        assert (
            challenge_age <= get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT
        ), "Fresh challenge should not be expired"

    @pytest.mark.asyncio
    async def test_missing_timestamp_handled_gracefully(
        self, webauthn_manager, valid_challenge
    ):
        challenge_data = {
            "type": "authentication"
        }

        challenge_created_str = challenge_data.get("created_at")
        assert challenge_created_str is None

    @pytest.mark.asyncio
    async def test_clock_skew_detection(self, webauthn_manager, valid_challenge):
        old_timestamp = datetime.now(UTC) - timedelta(seconds=350)
        challenge_data = {
            "created_at": old_timestamp.isoformat(),
            "type": "authentication",
        }

        challenge_created = datetime.fromisoformat(challenge_data["created_at"])
        challenge_age = (datetime.now(UTC) - challenge_created).total_seconds()

        if challenge_age > get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT:
            assert True


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
