#!/usr/bin/env python3

from unittest.mock import MagicMock, patch

import pytest


class TestRedisEncryptionEnforcement:

    def test_production_rejects_disabled_encryption(self):
        from api.core.config import AppConfig

        config = MagicMock()
        config.is_production = True
        config.debug_mode = False
        config.security.ENCRYPT_REDIS_DATA = False
        config.security.ENHANCED_WEBAUTHN_ENABLED = True
        config.security.STRICT_VALIDATION_ENABLED = True
        config.security.CRYPTO_SIGNATURE_VERIFICATION = True
        config.security.ANTI_REPLAY_PROTECTION = True
        config.security.ENHANCED_AUDIT_LOGGING = True
        config.security.SESSION_BINDING_ENABLED = True
        config.security.CSRF_PROTECTION_ENABLED = True

        with pytest.raises(RuntimeError, match="ENCRYPT_REDIS_DATA"):
            AppConfig._validate_runtime_security(config)

    def test_startup_health_check_blocks_production(self):
        from api.startup.startup_helpers import verify_redis_encryption_status

        mock_config = MagicMock()
        mock_config.security.ENCRYPT_REDIS_DATA = False

        with (
            patch("api.startup.startup_helpers.IS_PRODUCTION", True),
            patch("api.core.config.get_config", return_value=mock_config),
        ):
            with pytest.raises(RuntimeError, match="ENCRYPT_REDIS_DATA"):
                verify_redis_encryption_status()

    def test_development_allows_disabled_encryption(self):
        from api.startup.startup_helpers import verify_redis_encryption_status

        mock_config = MagicMock()
        mock_config.security.ENCRYPT_REDIS_DATA = False

        with (
            patch("api.startup.startup_helpers.IS_PRODUCTION", False),
            patch("api.core.config.get_config", return_value=mock_config),
        ):
            result = verify_redis_encryption_status()
            assert result is True
