#!/usr/bin/env python3
import pytest_asyncio

import base64
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.recovery import AdminRecoveryManager, AdminSeedPhrase
from api.core.exceptions import SecurityError


class TestAdminRecoveryManager:

    @pytest_asyncio.fixture
    def mock_db(self):
        db = AsyncMock()
        return db

    @pytest_asyncio.fixture
    def recovery_manager(self):
        return AdminRecoveryManager()

    @pytest_asyncio.fixture
    def sample_seed_data(self):
        return {
            "format": 2,
            "verifier_words": "$argon2id$v=19$m=65536,t=3,p=4$x$y",
            "verifier_hash": "$argon2id$v=19$m=65536,t=3,p=4$x$z",
            "created_at": datetime.now(UTC).isoformat(),
        }

    @pytest.mark.asyncio
    async def test_wordlist_initialization(self, recovery_manager):
        assert len(recovery_manager.word_list) == 2048
        assert isinstance(recovery_manager.word_list, list)
        assert all(isinstance(word, str) for word in recovery_manager.word_list)

    @pytest.mark.asyncio
    async def test_generate_admin_seed_phrase_new_user(self, recovery_manager, mock_db):
        username = "test_admin"

        class LeapDay(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2028, 2, 29, 10, 0, tzinfo=tz)

        with (
            patch("api.auth.recovery.manager.db", mock_db),
            patch("api.auth.recovery.manager.datetime", LeapDay),
        ):
            async def mock_get(key):
                if key == f"users:{username}":
                    return {"is_admin": True, "is_active": True}
                if key.startswith("admin_recovery:") or key.startswith(
                    "admin_seed_generation:"
                ):
                    return None
                return None

            mock_db.get.side_effect = mock_get
            mock_db.set.return_value = True
            mock_db.get_user_safe = AsyncMock(
                return_value={"roles": ["admin"], "is_active": True}
            )

            seed_words, instructions = (
                await recovery_manager.generate_admin_seed_phrase(username)
            )

            assert len(seed_words) == 12
            assert all(word in recovery_manager.word_list for word in seed_words)
            assert isinstance(instructions, str)
            assert "ADMIN ACCOUNT RECOVERY PHRASE" in instructions
            assert all(
                f"{i+1}. {word}" in instructions for i, word in enumerate(seed_words)
            )

            assert mock_db.set.call_count == 2
            call_args_list = [call[0][0] for call in mock_db.set.call_args_list]
            assert f"admin_recovery:{username}" in call_args_list
            assert f"admin_seed_generation:{username}" in call_args_list
            stored = mock_db.set.call_args_list[0]
            assert stored.args[1]["expires_at"] == "2029-02-28T10:00:00+00:00"
            assert stored.kwargs["expire"] == 365 * 86400

    @pytest.mark.asyncio
    async def test_generate_admin_seed_phrase_existing_user(
        self, recovery_manager, mock_db, sample_seed_data
    ):
        username = "existing_admin"

        with patch("api.auth.recovery.manager.db", mock_db):
            async def mock_get(key):
                if key == f"users:{username}":
                    return {"is_admin": True, "is_active": True}
                if key.startswith("admin_recovery:"):
                    return sample_seed_data
                return None

            mock_db.get.side_effect = mock_get

            with pytest.raises(SecurityError) as excinfo:
                await recovery_manager.generate_admin_seed_phrase(username)

            assert "already has recovery seed phrase" in str(excinfo.value)

    @pytest.mark.asyncio
    async def test_validate_recovery_seed_valid(self, recovery_manager, mock_db):
        username = "test_admin"
        test_words = [
            "abandon",
            "ability",
            "able",
            "about",
            "above",
            "absent",
            "absorb",
            "abstract",
            "absurd",
            "abuse",
            "access",
            "accident",
        ]

        record = await recovery_manager._build_seed_record(
            username,
            " ".join(test_words),
            datetime.now(UTC),
            datetime.now(UTC).replace(year=datetime.now(UTC).year + 1),
        )

        with patch("api.auth.recovery.manager.db", mock_db):
            mock_db.get_user_safe.return_value = {"is_admin": True, "is_active": True}

            async def mock_get(key):
                if key.startswith("admin_recovery:"):
                    return record
                if key.startswith("recovery_validation:"):
                    return 0
                return None

            mock_db.get.side_effect = mock_get
            mock_db.set.return_value = True

            with patch("asyncio.sleep", new=AsyncMock()):
                is_valid = await recovery_manager.validate_recovery_seed(
                    username, test_words
                )
            assert is_valid is True

    @pytest.mark.asyncio
    async def test_validate_recovery_seed_invalid_length(self, recovery_manager):
        username = "test_admin"
        invalid_words = [
            "only",
            "eleven",
            "words",
            "here",
            "not",
            "twelve",
            "words",
            "total",
            "count",
            "wrong",
            "size",
        ]

        is_valid = await recovery_manager.validate_recovery_seed(
            username, invalid_words
        )
        assert is_valid is False

    @pytest.mark.asyncio
    async def test_validate_recovery_seed_no_existing_seed(
        self, recovery_manager, mock_db
    ):
        username = "nonexistent_admin"
        test_words = ["word"] * 12

        with patch("api.auth.recovery.manager.db", mock_db):
            mock_db.get.return_value = None
            mock_db.get_user_safe.return_value = None

            is_valid = await recovery_manager.validate_recovery_seed(
                username, test_words
            )
            assert is_valid is False

    @pytest.mark.asyncio
    async def test_process_admin_recovery_success(self, recovery_manager, mock_db):
        username = "test_admin"
        test_words = ["word"] * 12

        with patch("api.auth.recovery.manager.db", mock_db):
            async def mock_get(key):
                if key == f"users:{username}":
                    return {"is_admin": True, "is_active": True}
                if key.startswith("recovery_process:"):
                    return None
                return None

            mock_db.get_user_safe.return_value = {"is_admin": True, "is_active": True}
            mock_db.get.side_effect = mock_get
            mock_db.set.return_value = True

            with patch.object(
                recovery_manager, "validate_recovery_seed", return_value=True
            ):
                with patch.object(
                    recovery_manager,
                    "_clear_admin_webauthn_credentials",
                    new_callable=AsyncMock,
                ) as mock_clear_creds:
                    with patch.object(
                        recovery_manager,
                        "_invalidate_admin_sessions",
                        new_callable=AsyncMock,
                    ) as mock_clear_sessions:
                        with patch.object(
                            recovery_manager,
                            "_clear_admin_device_fingerprints",
                            new_callable=AsyncMock,
                        ) as mock_clear_devices:
                            with patch.object(
                                recovery_manager,
                                "_invalidate_used_seed",
                                new_callable=AsyncMock,
                            ) as mock_invalidate_seed:
                                with patch.object(
                                    recovery_manager,
                                    "_log_recovery_event",
                                    new_callable=AsyncMock,
                                ) as mock_log:

                                    result = (
                                        await recovery_manager.process_admin_recovery(
                                            username, test_words
                                        )
                                    )

                                    progress, completed = [
                                        call.args[1]
                                        for call in mock_db.set.await_args_list
                                        if call.args[0]
                                        == f"recovery_transaction:{username}"
                                    ]
                                    assert progress["status"] == "in_progress"
                                    assert completed["status"] == "completed"
                                    assert (
                                        completed["started_at"]
                                        == progress["started_at"]
                                    )
                                    assert result is True
                                    mock_clear_creds.assert_called_once_with(username)
                                    mock_clear_sessions.assert_called_once_with(
                                        username
                                    )
                                    mock_clear_devices.assert_called_once_with(username)
                                    mock_invalidate_seed.assert_called_once_with(
                                        username
                                    )
                                    assert mock_log.call_count >= 1
                                    call_args_list = [
                                        call[0] for call in mock_log.call_args_list
                                    ]
                                    assert any(
                                        username in args
                                        and "admin_recovery_successful" in args
                                        for args in call_args_list
                                    )

    @pytest.mark.asyncio
    async def test_process_admin_recovery_invalid_seed(self, recovery_manager, mock_db):
        username = "test_admin"
        test_words = ["invalid"] * 12

        with patch("api.auth.recovery.manager.db", mock_db):
            async def mock_get(key):
                if key == f"users:{username}":
                    return {"is_admin": True, "is_active": True}
                return None

            mock_db.get_user_safe.return_value = {"is_admin": True, "is_active": True}
            mock_db.get.side_effect = mock_get

            with patch.object(
                recovery_manager, "validate_recovery_seed", return_value=False
            ):
                result = await recovery_manager.process_admin_recovery(
                    username, test_words
                )
                assert result is False

    @pytest.mark.asyncio
    async def test_clear_admin_webauthn_credentials(self, recovery_manager, mock_db):
        username = "test_admin"

        mock_db.keys.return_value = [
            "webauthn_credential:cred1",
            "webauthn_credential:cred2",
            "webauthn_credential:cred3",
        ]

        mock_db.get.side_effect = [
            {"username": "test_admin", "credential_id": "cred1"},
            {"username": "other_admin", "credential_id": "cred2"},
            {"username": "test_admin", "credential_id": "cred3"},
        ]

        with patch("api.auth.recovery.manager.db", mock_db):
            await recovery_manager._clear_admin_webauthn_credentials(username)

            expected_deletes = [
                "webauthn_credential:cred1",
                "webauthn_credential:cred3",
            ]
            assert mock_db.delete.call_count == 2
            for call_args in mock_db.delete.call_args_list:
                assert call_args[0][0] in expected_deletes

    @pytest.mark.asyncio
    async def test_clear_admin_sessions(self, recovery_manager, mock_db):
        username = "test_admin"

        mock_db.keys.return_value = ["session:sess1", "session:sess2", "session:sess3"]

        mock_db.get.side_effect = [
            {"username": "test_admin", "session_id": "sess1"},
            {"username": "other_admin", "session_id": "sess2"},
            {"username": "test_admin", "session_id": "sess3"},
        ]

        with patch("api.auth.recovery.manager.db", mock_db):
            await recovery_manager._invalidate_admin_sessions(username)

            expected_deletes = ["session:sess1", "session:sess3"]
            assert mock_db.delete.call_count == 2
            for call_args in mock_db.delete.call_args_list:
                assert call_args[0][0] in expected_deletes

    @pytest.mark.asyncio
    async def test_clear_admin_device_fingerprints(self, recovery_manager, mock_db):
        username = "test_admin"

        with patch("api.auth.recovery.manager.db", mock_db):
            await recovery_manager._clear_admin_device_fingerprints(username)

            mock_db.delete.assert_called_once_with(f"device_fingerprints:{username}")

    @pytest.mark.asyncio
    async def test_invalidate_used_seed(self, recovery_manager, mock_db):
        username = "test_admin"

        with patch("api.auth.recovery.manager.db", mock_db):
            await recovery_manager._invalidate_used_seed(username)

            mock_db.delete.assert_called_once_with(f"admin_recovery:{username}")

    @pytest.mark.asyncio
    async def test_log_recovery_event(self, recovery_manager, mock_db):
        username = "test_admin"
        event_type = "admin_recovery_successful"
        details = "Test recovery"

        with patch("api.auth.recovery.manager.db", mock_db):
            await recovery_manager._log_recovery_event(username, event_type, details)

            mock_db.set.assert_called_once()
            call_args = mock_db.set.call_args

            key = call_args[0][0]
            assert key.startswith("audit_log:")
            assert key.endswith(f":{username}")

            audit_data = call_args[0][1]
            assert audit_data["event_type"] == event_type
            assert audit_data["username"] == username
            assert audit_data["details"] == details
            assert audit_data["severity"] == "critical"

    def test_legacy_record_decrypts_for_migration_only(self, recovery_manager):
        import secrets

        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        username = "test_admin"
        original_seed = "abandon ability able about above absent absorb abstract absurd abuse access accident"
        salt = secrets.token_bytes(32)
        key = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000
        ).derive(username.encode())
        iv = secrets.token_bytes(16)
        data = original_seed.encode()
        pad = 16 - len(data) % 16
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ct = enc.update(data + bytes([pad]) * pad) + enc.finalize()

        decrypted = recovery_manager._legacy_decrypt_seed(
            username,
            base64.b64encode(iv + ct).decode(),
            base64.b64encode(salt).decode(),
        )
        assert decrypted == original_seed

        tampered = bytearray(iv + ct)
        tampered[-1] ^= 0xFF
        with pytest.raises(ValueError):
            recovery_manager._legacy_decrypt_seed(
                username,
                base64.b64encode(bytes(tampered)).decode(),
                base64.b64encode(salt).decode(),
            )

    def test_client_prehash_is_deterministic_and_user_bound(self, recovery_manager):
        seed = "abandon ability able about above absent absorb abstract absurd abuse access accident"
        h1 = recovery_manager._client_seed_prehash(seed, "admin1")
        h2 = recovery_manager._client_seed_prehash(seed, "admin1")
        h3 = recovery_manager._client_seed_prehash(seed, "admin2")
        assert h1 == h2 and len(h1) == 64
        assert h1 != h3

    @pytest.mark.asyncio
    async def test_security_isolation_between_admins(self, recovery_manager, mock_db):
        target_admin = "admin1"
        other_admin = "admin2"

        mock_db.keys.side_effect = [
            ["webauthn_credential:1", "webauthn_credential:2"],
            ["session:1", "session:2"],
        ]

        get_call_count = [0]

        async def mock_get(key):
            if key == f"users:{target_admin}":
                return {"is_admin": True, "is_active": True}
            if key.startswith("recovery_process:"):
                return None
            get_call_count[0] += 1
            if get_call_count[0] == 1:
                return {"username": target_admin, "id": "1"}
            if get_call_count[0] == 2:
                return {"username": other_admin, "id": "2"}
            if get_call_count[0] == 3:
                return {"username": target_admin, "id": "1"}
            if get_call_count[0] == 4:
                return {"username": other_admin, "id": "2"}
            return None

        mock_db.get_user_safe.return_value = {"is_admin": True, "is_active": True}
        mock_db.get.side_effect = mock_get
        mock_db.set.return_value = True

        with patch("api.auth.recovery.manager.db", mock_db):
            with patch.object(
                recovery_manager, "validate_recovery_seed", return_value=True
            ):
                with patch.object(
                    recovery_manager, "_log_recovery_event", new_callable=AsyncMock
                ):
                    with patch.object(
                        recovery_manager,
                        "_clear_admin_trusted_devices",
                        new_callable=AsyncMock,
                    ):
                        with patch.object(
                            recovery_manager,
                            "_invalidate_used_seed",
                            new_callable=AsyncMock,
                        ):

                            result = await recovery_manager.process_admin_recovery(
                                target_admin, ["word"] * 12
                            )

                            assert result is True

                            delete_calls = [
                                call[0][0] for call in mock_db.delete.call_args_list
                            ]

                            admin_specific_deletes = [
                                call
                                for call in delete_calls
                                if "webauthn_credential:1" in call
                                or "session:1" in call
                                or f"device_fingerprints:{target_admin}" in call
                                or f"admin_recovery:{target_admin}" in call
                            ]

                            other_admin_deletes = [
                                call
                                for call in delete_calls
                                if "webauthn_credential:2" in call
                                or "session:2" in call
                                or f"device_fingerprints:{other_admin}" in call
                            ]

                            assert len(admin_specific_deletes) > 0
                            assert len(other_admin_deletes) == 0


class TestAdminSeedPhraseModel:

    def test_admin_seed_phrase_creation(self):
        seed_data = AdminSeedPhrase(
            username="test_admin",
            seed_words=["word"] * 12,
            verifier_words="$argon2id$v=19$m=65536,t=3,p=4$x$y",
            verifier_hash="$argon2id$v=19$m=65536,t=3,p=4$x$z",
        )

        assert seed_data.username == "test_admin"
        assert len(seed_data.seed_words) == 12
        assert seed_data.verifier_words.startswith("$argon2id$")
        assert seed_data.verifier_hash.startswith("$argon2id$")
        assert isinstance(seed_data.created_at, datetime)

    def test_admin_seed_phrase_validation_short_username(self):
        with pytest.raises(ValueError):
            AdminSeedPhrase(
                username="ab",
                seed_words=["word"] * 12,
                verifier_words="$argon2id$x",
                verifier_hash="$argon2id$y",
            )

    def test_admin_seed_phrase_validation_wrong_word_count(self):
        with pytest.raises(ValueError):
            AdminSeedPhrase(
                username="test_admin",
                seed_words=["word"] * 11,
                verifier_words="$argon2id$x",
                verifier_hash="$argon2id$y",
            )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
