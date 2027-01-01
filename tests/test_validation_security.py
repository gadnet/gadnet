#!/usr/bin/env python3
import pytest_asyncio

import time
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import Request


class TestRequestValidator:

    @pytest_asyncio.fixture
    def mock_config(self):
        config = MagicMock()
        config.security.STRICT_VALIDATION_ENABLED = True
        config.security.REQUEST_INTEGRITY_CHECK = True
        config.security.ENCRYPT_REDIS_DATA = True
        config.security.get = MagicMock(
            side_effect=lambda key, default=None: {
                "CSRF_TOKEN_MAX_AGE": 3600,
                "RATE_LIMIT_THRESHOLD": 100,
            }.get(key, default)
        )
        config.pwa.RP_ID = "localhost"
        return config

    @pytest_asyncio.fixture
    def mock_request(self):
        from unittest.mock import AsyncMock

        request = MagicMock(spec=Request)
        request.client.host = "192.168.1.100"
        request.url.path = "/api/test"
        request.method = "POST"
        request.headers = {
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "content-type": "application/json",
            "content-length": "100",
        }
        request.body = AsyncMock(return_value=b"")
        return request

    @pytest_asyncio.fixture
    def mock_db(self):
        with patch(
            "api.infrastructure.validation.validators.request_validator.db"
        ) as mock:
            mock.get = AsyncMock(return_value=None)
            mock.set = AsyncMock(return_value=True)
            mock.delete = AsyncMock(return_value=True)
            yield mock

    @pytest.mark.asyncio
    async def test_malicious_pattern_detection(self, mock_config):
        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ):
            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            xss_data = {"comment": "<script>alert('xss')</script>"}
            threats = await validator.detect_malicious_patterns(xss_data)
            assert len(threats) > 0
            assert any("script" in threat.lower() for threat in threats)

            sql_data = {"query": "1=1; DROP TABLE users;"}
            threats = await validator.detect_malicious_patterns(sql_data)
            assert len(threats) > 0
            assert any("drop table" in threat.lower() for threat in threats)

            cmd_data = {"input": "; rm -rf /"}
            threats = await validator.detect_malicious_patterns(cmd_data)
            assert len(threats) > 0
            assert any("command injection" in threat.lower() for threat in threats)

    @pytest.mark.asyncio
    async def test_input_sanitization(self, mock_config):
        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ):
            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            malicious_data = {
                "username": "user<script>alert(1)</script>",
                "comment": "Hello & goodbye",
                "url": "javascript:alert('xss')",
            }

            result = await validator.validate_user_input_sanitization(malicious_data)

            assert result["sanitized_data"] == malicious_data
            threats = " ".join(result["threats"]).lower()
            assert "<script" in threats
            assert "javascript:" in threats
            assert result["risk_score"] >= 30
            assert any(
                k in t.lower()
                for t in result["threats"]
                for k in ("injection", "script", "eval", "exec")
            )

            clean = await validator.validate_user_input_sanitization(
                {"comment": "Hello & goodbye"}
            )
            assert clean["valid"] is True
            assert clean["threats"] == []

            from api.infrastructure.validation.validation_utils import (
                ValidationUtils,
            )

            sanitized = ValidationUtils.sanitize_user_input(malicious_data)
            assert sanitized["username"] != malicious_data["username"]
            for ch in "<>()":
                assert ch not in sanitized["username"]
            assert "javascript:" not in sanitized["url"]
            assert "&" not in sanitized["comment"]
            assert "Hello" in sanitized["comment"]

    @pytest.mark.asyncio
    async def test_csrf_token_validation_success(
        self, mock_config, mock_request, mock_db
    ):
        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ):
            import hashlib

            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            csrf_token = "valid_csrf_token_32_chars_long_abc"
            token_hash = hashlib.sha256(csrf_token.encode()).hexdigest()

            mock_db.get.return_value = {
                "ip": "192.168.1.100",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "created_at": time.time(),
                "token_hash": token_hash,
            }

            mock_request.headers["X-CSRF-Token"] = csrf_token

            result = await validator.validate_csrf_protection(mock_request)

            assert result is True

    @pytest.mark.asyncio
    async def test_csrf_token_validation_failure(
        self, mock_config, mock_request, mock_db
    ):
        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ):
            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            result = await validator.validate_csrf_protection(mock_request)
            assert result is False

            from unittest.mock import AsyncMock

            mock_db.get = AsyncMock(return_value=None)
            mock_request.headers["X-CSRF-Token"] = "invalid_token"
            result = await validator.validate_csrf_protection(mock_request)
            assert result is False

            mock_db.get = AsyncMock(
                return_value={
                    "ip": "192.168.1.200",
                    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                }
            )
            mock_request.headers["X-CSRF-Token"] = "valid_token_but_wrong_ip"
            result = await validator.validate_csrf_protection(mock_request)
            assert result is False

    @pytest.mark.asyncio
    async def test_webauthn_request_validation(self, mock_config):
        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ):
            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            from pydantic import ValidationError

            from api.auth.schemas import SecureWebAuthnRequest

            valid_request = {
                "id": "valid_credential_id_16_chars",
                "rawId": "valid_credential_id_16_chars",
                "type": "public-key",
                "response": {
                    "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoidGVzdCIsIm9yaWdpbiI6Imh0dHBzOi8vbG9jYWxob3N0Ojg0NDMifQ==",
                    "authenticatorData": "test_authenticator_data",
                    "signature": "test_signature",
                },
            }

            parsed = SecureWebAuthnRequest(**valid_request)
            assert parsed.raw_id == valid_request["rawId"]

            invalid_request = {
                "id": "credential_id",
                "response": {"clientDataJSON": "invalid_data"},
            }
            with pytest.raises(ValidationError):
                SecureWebAuthnRequest(**invalid_request)

            with pytest.raises(ValidationError):
                SecureWebAuthnRequest(
                    **{**valid_request, "response": {"signature": "x"}}
                )

            with pytest.raises(ValidationError):
                SecureWebAuthnRequest(**{**valid_request, "type": "password"})

    @pytest.mark.asyncio
    async def test_comprehensive_api_validation(
        self, mock_config, mock_request, mock_db
    ):
        mock_security = MagicMock()
        mock_security.check_rate_limit = AsyncMock(
            return_value=(False, {"remaining": 10})
        )

        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ), patch(
            "api.infrastructure.validation.validators.request_validator._get_security_manager",
            return_value=mock_security,
        ):

            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            mock_request.body = AsyncMock(return_value=b'{"test": "data"}')

            result = await validator.validate_api_request(
                mock_request, ["test"], require_csrf=False
            )

            assert set(result) == {"valid", "errors", "warnings", "threats", "metadata"}
            assert result["valid"] is True, result
            assert result["errors"] == []
            assert result["threats"] == []

            result = await validator.validate_api_request(
                mock_request, ["missing"], require_csrf=False
            )
            assert result["valid"] is False
            assert "Missing required fields: missing" in result["errors"]

            result = await validator.validate_api_request(mock_request, ["test"])
            assert result["valid"] is False
            assert "Missing CSRF token" in result["errors"]

            mock_request.body = AsyncMock(
                return_value=(
                    b'{"test": "<script>alert(1)</script> javascript: '
                    b'onerror=x && cat /etc/passwd"}'
                )
            )
            result = await validator.validate_api_request(
                mock_request, ["test"], require_csrf=False
            )
            assert result["valid"] is False
            assert result["threats"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("method", "allowed"),
        [("HEAD", True), ("OPTIONS", True), ("TRACE", False), ("CONNECT", False)],
    )
    async def test_http_method_whitelist(self, method, allowed):
        from api.infrastructure.validation.validators import RequestValidator

        request = Request({"type": "http", "method": method, "headers": []})
        result = await RequestValidator().validate_api_request(request)

        assert result["valid"] is allowed
        assert result["errors"] == (
            [] if allowed else [f"Invalid HTTP method: {method}"]
        )

    @pytest.mark.asyncio
    async def test_advanced_threat_detection(self, mock_config, mock_request, mock_db):
        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ):
            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            assert await validator.detect_malicious_patterns({"test": "data"}) == []

            payloads = {
                "xss": "<img src=x onerror=alert(1)>",
                "sql": "' or '1'='1' union select password from users",
                "path": "../../etc/passwd",
                "cmd": "x; rm -rf / && cat /etc/shadow",
                "ldap": "*)(uid=*",
                "nosql": '{"$where": "sleep(1000)"}',
                "double": "%252e%252e%252f",
            }
            found = {
                name: await validator.detect_malicious_patterns({"q": text})
                for name, text in payloads.items()
            }
            assert any("XSS" in t for t in found["xss"])
            assert any("SQL injection" in t for t in found["sql"])
            assert "Path traversal attempt detected" in found["path"]
            assert any("Command injection" in t for t in found["cmd"])
            assert "ldap_injection" in found["ldap"]
            assert "nosql_injection" in found["nosql"]
            assert "double_encoding_attack" in found["double"]
            for threats in found.values():
                assert isinstance(threats, list)
                assert all(isinstance(t, str) and t for t in threats)

    @pytest.mark.asyncio
    async def test_user_agent_analysis(self, mock_config, mock_db):
        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ):
            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            from api.infrastructure.validation.validation_utils import (
                ValidationError,
                ValidationUtils,
            )

            suspicious_agents = [
                "sqlmap/1.4.7",
                "python-requests/2.25.1",
                "curl/7.68.0",
                "Wget/1.21",
                "Burp Suite",
            ]
            context = {"client_ip": "192.168.1.100"}

            for ua in suspicious_agents:
                info = {"user_agent": ua, "platform": "Win32"}
                fingerprint = ValidationUtils.validate_device_fingerprint(info, context)
                assert fingerprint
                assert info.get("suspicious_flag") is True, ua

            legitimate_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
            info = {"user_agent": legitimate_ua, "platform": "Win32"}
            ValidationUtils.validate_device_fingerprint(info, context)
            assert "suspicious_flag" not in info

            with pytest.raises(ValidationError):
                ValidationUtils.validate_device_fingerprint(
                    {"user_agent": "Mozilla\r\nX-Injected: 1", "platform": "Win32"},
                    context,
                )

            request = MagicMock(spec=Request)
            request.method = "GET"
            request.headers = {
                "user-agent": "<script>alert(1)</script> javascript: onerror=x"
            }
            result = await validator.validate_api_request(request, require_csrf=False)
            assert result["valid"] is False
            assert any("user-agent" in t for t in result["threats"])

    @pytest.mark.asyncio
    async def test_payload_structure_analysis(self, mock_config):
        with patch(
            "api.infrastructure.validation.validators.request_validator.get_config",
            return_value=mock_config,
        ):
            from api.infrastructure.validation.validators import RequestValidator

            validator = RequestValidator()

            from api.infrastructure.validation.validation_utils import (
                ValidationUtils,
            )

            deep_payload = {
                "level1": {"level2": {"level3": {"level4": {"level5": {}}}}}
            }
            for i in range(10):
                deep_payload = {"nested": deep_payload}
            assert ValidationUtils.validate_json_data(deep_payload) is False

            assert (
                ValidationUtils.validate_json_data({str(i): i for i in range(101)})
                is False
            )
            assert (
                ValidationUtils.validate_json_data({"items": list(range(101))}) is False
            )

            long_value = ValidationUtils.validate_input_string("x" * 15000)
            assert len(long_value) <= 256

            normal_payload = {"username": "test", "data": {"nested": "value"}}
            assert ValidationUtils.validate_json_data(normal_payload) is True


class TestSecurityMonitor:

    @pytest_asyncio.fixture
    def mock_config(self):
        config = MagicMock()
        config.security.ENCRYPT_REDIS_DATA = True
        return config

    @pytest_asyncio.fixture
    def mock_db(self):
        with patch("api.security.monitor.db") as mock:
            mock.get.return_value = []
            mock.set.return_value = True
            mock.delete.return_value = True
            mock.keys.return_value = []
            yield mock

    @pytest_asyncio.fixture
    def mock_security_logger(self):
        with patch("api.security.monitor.security_logger") as mock:
            mock.log_security_threat = MagicMock()
            yield mock

    @pytest.mark.asyncio
    async def test_security_monitor_initialization(self, mock_config, mock_db):
        with patch("api.core.config.get_config", return_value=mock_config):
            from api.security.monitor import RealTimeSecurityMonitor

            monitor = RealTimeSecurityMonitor()
            await monitor.start_monitoring()

            assert monitor.monitoring_active is True
            assert monitor.monitoring_task is not None

            await monitor.stop_monitoring()
            assert monitor.monitoring_active is False

    @pytest.mark.asyncio
    async def test_threat_classification(self, mock_config):
        with patch("api.core.config.get_config", return_value=mock_config):
            from api.security.monitor import RealTimeSecurityMonitor, ThreatType

            monitor = RealTimeSecurityMonitor()

            threat_type = monitor._classify_threat_type(
                "SQL injection detected in query"
            )
            assert threat_type == ThreatType.SQL_INJECTION

            threat_type = monitor._classify_threat_type(
                "Suspicious script pattern detected"
            )
            assert threat_type == ThreatType.XSS

            threat_type = monitor._classify_threat_type(
                "Path traversal attempt with ../"
            )
            assert threat_type == ThreatType.PATH_TRAVERSAL

            threat_type = monitor._classify_threat_type("Rate limit exceeded")
            assert threat_type == ThreatType.RATE_LIMIT_ABUSE

    @pytest.mark.asyncio
    async def test_threat_level_determination(self, mock_config):
        with patch("api.core.config.get_config", return_value=mock_config):
            from api.security.monitor import RealTimeSecurityMonitor, ThreatLevel

            monitor = RealTimeSecurityMonitor()

            level = monitor._determine_threat_level(
                "SQL injection detected", {"security_score": 10}
            )
            assert level == ThreatLevel.CRITICAL

            level = monitor._determine_threat_level(
                "Command injection attempt", {"security_score": 5}
            )
            assert level == ThreatLevel.CRITICAL

            level = monitor._determine_threat_level(
                "XSS attempt detected", {"security_score": 40}
            )
            assert level == ThreatLevel.HIGH

            level = monitor._determine_threat_level(
                "CSRF token missing", {"security_score": 25}
            )
            assert level == ThreatLevel.HIGH

            level = monitor._determine_threat_level(
                "Brute force attempt", {"security_score": 70}
            )
            assert level == ThreatLevel.MEDIUM

            level = monitor._determine_threat_level(
                "Rate limit exceeded", {"security_score": 50}
            )
            assert level == ThreatLevel.MEDIUM

            level = monitor._determine_threat_level(
                "Minor validation issue", {"security_score": 90}
            )
            assert level == ThreatLevel.LOW

    @pytest.mark.asyncio
    async def test_request_analysis(self, mock_config, mock_db, mock_security_logger):
        with patch("api.core.config.get_config", return_value=mock_config):
            from api.security.monitor import RealTimeSecurityMonitor

            monitor = RealTimeSecurityMonitor()

            validation_result = {
                "threats": ["SQL injection detected", "XSS attempt"],
                "security_score": 30,
                "advanced_threats": [],
            }

            headers = {
                "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            }

            threats = await monitor.analyze_request(
                "192.168.1.100",
                "/api/users",
                "POST",
                headers,
                validation_result,
                "testuser",
            )

            assert len(threats) >= 2
            for threat in threats:
                assert threat.source_ip == "192.168.1.100"
                assert threat.target_endpoint == "/api/users"

    @pytest.mark.asyncio
    async def test_behavioral_analysis(self, mock_config):
        mock_monitor_db = MagicMock()
        mock_monitor_db.zadd = AsyncMock(return_value=1)
        mock_monitor_db.zremrangebyscore = AsyncMock(return_value=0)
        mock_monitor_db.zcard = AsyncMock(return_value=2500)
        mock_monitor_db.expire = AsyncMock(return_value=True)
        mock_monitor_db.get = AsyncMock(return_value=None)
        mock_monitor_db.set = AsyncMock(return_value=True)

        with patch("api.core.config.get_config", return_value=mock_config), patch(
            "api.security.monitor.db", mock_monitor_db
        ):
            from api.security.monitor import RealTimeSecurityMonitor

            monitor = RealTimeSecurityMonitor()

            threats = await monitor._analyze_behavioral_patterns(
                "192.168.1.100", "/api/login", {"user-agent": "test"}, "user1"
            )

            assert len(threats) > 0
            frequency_threats = [
                t for t in threats if t.threat_type.value == "rate_limit_abuse"
            ]
            assert len(frequency_threats) > 0
            assert frequency_threats[0].details["request_count"] == 2500
            assert mock_monitor_db.zcard.await_args.args == (
                "request_history_z:192.168.1.100",
            )

            mock_monitor_db.zcard = AsyncMock(return_value=1500)
            threats = await monitor._analyze_behavioral_patterns(
                "192.168.1.100", "/api/login", {"user-agent": "test"}, "user1"
            )
            assert not [t for t in threats if t.threat_type.value == "rate_limit_abuse"]

    @pytest.mark.asyncio
    async def test_session_anomaly_detection(self, mock_config):
        mock_monitor_db = MagicMock()
        mock_monitor_db.get = AsyncMock(
            return_value={
                "last_ip": "192.168.1.200",
                "last_ip_change": time.time() - 60,
            }
        )
        mock_monitor_db.set = AsyncMock(return_value=True)

        with patch("api.core.config.get_config", return_value=mock_config), patch(
            "api.security.monitor.db", mock_monitor_db
        ):
            from api.security.monitor import RealTimeSecurityMonitor

            monitor = RealTimeSecurityMonitor()

            threat = await monitor._check_session_anomalies("user1", "192.168.1.100")

            assert threat is not None
            assert threat.threat_type.value == "session_hijack"
            assert threat.details["previous_ip"] == "192.168.1.200"
            assert threat.details["current_ip"] == "192.168.1.100"

    @pytest.mark.asyncio
    async def test_auto_blocking(self, mock_config, mock_security_logger):
        mock_monitor_db = MagicMock()
        mock_monitor_db.get = AsyncMock(return_value=0)
        mock_monitor_db.set = AsyncMock(return_value=True)

        with patch("api.core.config.get_config", return_value=mock_config), patch(
            "api.security.monitor.db", mock_monitor_db
        ):
            from api.security.monitor import (
                RealTimeSecurityMonitor,
                SecurityThreat,
                ThreatLevel,
                ThreatType,
            )

            monitor = RealTimeSecurityMonitor()

            threat = SecurityThreat(
                threat_id="test_threat_001",
                threat_type=ThreatType.SQL_INJECTION,
                threat_level=ThreatLevel.CRITICAL,
                source_ip="192.168.1.100",
                target_endpoint="/api/users",
                user_agent="test",
                timestamp=datetime.now(UTC).isoformat(),
                details={"test": "data"},
                confidence_score=0.9,
            )

            await monitor._process_threat(threat)

            assert "192.168.1.100" in monitor.blocked_ips
            assert threat.auto_blocked is True
            mock_monitor_db.set.assert_called()

    @pytest.mark.asyncio
    async def test_security_metrics_calculation(self, mock_config, mock_db):
        with patch("api.core.config.get_config", return_value=mock_config):
            from api.security.monitor import RealTimeSecurityMonitor

            monitor = RealTimeSecurityMonitor()

            from api.security.monitor import (
                SecurityThreat,
                ThreatLevel,
                ThreatType,
            )

            monitor.active_threats = {
                "threat1": SecurityThreat(
                    threat_id="threat1",
                    threat_type=ThreatType.SQL_INJECTION,
                    threat_level=ThreatLevel.CRITICAL,
                    source_ip="192.168.1.100",
                    target_endpoint="/api/test",
                    user_agent="test",
                    timestamp=datetime.now(UTC).isoformat(),
                    details={},
                    confidence_score=0.8,
                ),
                "threat2": SecurityThreat(
                    threat_id="threat2",
                    threat_type=ThreatType.XSS,
                    threat_level=ThreatLevel.HIGH,
                    source_ip="192.168.1.101",
                    target_endpoint="/api/test",
                    user_agent="test",
                    timestamp=datetime.now(UTC).isoformat(),
                    details={},
                    confidence_score=0.7,
                ),
            }

            avg_score = await monitor._calculate_average_threat_score()
            assert 0.7 <= avg_score <= 0.8

    @pytest.mark.asyncio
    async def test_alert_threshold_checking(self, mock_config):
        mock_monitor_db = MagicMock()
        mock_monitor_db.get = AsyncMock(return_value=2)
        mock_monitor_db.set = AsyncMock(return_value=True)

        with patch("api.core.config.get_config", return_value=mock_config), patch(
            "api.security.monitor.db", mock_monitor_db
        ):
            from api.security.monitor import RealTimeSecurityMonitor, ThreatLevel

            monitor = RealTimeSecurityMonitor()

            monitor.alert_thresholds[ThreatLevel.CRITICAL] = (
                1
            )

            await monitor._check_alert_thresholds(ThreatLevel.CRITICAL)

            alert_calls = [
                call
                for call in mock_monitor_db.set.call_args_list
                if "security_alert:" in str(call)
            ]
            assert len(alert_calls) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
