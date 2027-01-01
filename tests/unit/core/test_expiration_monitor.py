from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class _FakeDb:

    def __init__(self, store: dict[str, str] | None = None) -> None:
        self.store: dict[str, str] = dict(store or {})

    async def get(self, key, default=None):
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True):
        self.store[key] = value
        return True

    async def scan_iter(self, match="*", count=100):
        prefix = match.rstrip("*")
        for key in list(self.store):
            if key.startswith(prefix):
                yield key


@pytest.fixture
def monitor():
    with patch("api.certificates.expiration_monitor.get_config") as cfg:
        cfg.return_value.security.SERVER_CERT_PATH = "/nonexistent/server.pem"
        cfg.return_value.security.CA_CERT_PATH = None
        cfg.return_value.security.CERT_ALERT_THRESHOLDS = None
        cfg.return_value.security.CERT_ALERT_THRESHOLDS_BY_TYPE = {}
        cfg.return_value.security.ROOT_CA_WARNING_DAYS = 90
        cfg.return_value.security.INTERMEDIATE_CA_WARNING_DAYS = 60
        with patch(
            "api.certificates.expiration_monitor.CertificateExpirationMonitor."
            "_add_internal_ca_certificates"
        ):
            from api.certificates.expiration_monitor import (
                CertificateExpirationMonitor,
            )

            yield CertificateExpirationMonitor()


def test_ca_thresholds_include_system_conf_warning_days(monitor):
    with patch("api.certificates.expiration_monitor.get_config") as cfg:
        cfg.return_value.security.ROOT_CA_WARNING_DAYS = 90
        cfg.return_value.security.INTERMEDIATE_CA_WARNING_DAYS = 60
        root = monitor._thresholds_for("root_ca")
        inter = monitor._thresholds_for("intermediate_ca")
    assert root[0] == 90 and root == sorted(root, reverse=True)
    assert inter[0] == 60
    assert monitor._thresholds_for("server") == [14, 7, 3, 1]


@pytest.mark.asyncio
async def test_custom_certificates_alert_once_within_threshold(monitor):
    now = datetime.now(UTC)
    db = _FakeDb(
        {
            "cert:custom:111": json.dumps(
                {
                    "serial_number": "111",
                    "common_name": "nas.example.com",
                    "expiry_date": (now + timedelta(days=5)).isoformat(),
                }
            ),
            "cert:custom:222": json.dumps(
                {
                    "serial_number": "222",
                    "common_name": "far.example.com",
                    "expiry_date": (now + timedelta(days=60)).isoformat(),
                }
            ),
            "cert:custom:333": "not json at all",
        }
    )
    with (
        patch("api.certificates.expiration_monitor.db", db),
        patch.object(monitor, "_send_alert", AsyncMock()) as send,
    ):
        assert await monitor.check_custom_certificates() == 1
        kwargs = send.call_args.kwargs
        assert "nas.example.com" in kwargs["cert_name"]
        assert kwargs["days_until_expiry"] in (4, 5)
        assert kwargs["action"] == "reissue_via_custom_domains_form"
        assert await monitor.check_custom_certificates() == 0
        assert send.await_count == 1


@pytest.mark.asyncio
async def test_expired_custom_certificate_alerts_high(monitor):
    now = datetime.now(UTC)
    db = _FakeDb(
        {
            "cert:custom:9": json.dumps(
                {
                    "serial_number": "9",
                    "common_name": "old.example.com",
                    "expiry_date": (now - timedelta(days=3)).isoformat(),
                }
            )
        }
    )
    with (
        patch("api.certificates.expiration_monitor.db", db),
        patch.object(monitor, "_send_alert", AsyncMock()) as send,
    ):
        assert await monitor.check_custom_certificates() == 1
        assert send.call_args.kwargs["severity"] == "high"
        assert send.call_args.kwargs["days_until_expiry"] < 0


@pytest.mark.asyncio
async def test_run_check_once_covers_files_and_custom(monitor):
    with (
        patch.object(monitor, "_check_all_certificates", AsyncMock()) as files,
        patch.object(monitor, "check_custom_certificates", AsyncMock()) as custom,
    ):
        await monitor.run_check_once()
    files.assert_awaited_once()
    custom.assert_awaited_once()


@pytest.mark.asyncio
async def test_scheduler_job_delegates_to_monitor_and_local_autorenew():
    import inspect

    from api.scheduling import scheduler as sched

    monitor = MagicMock()
    monitor.run_check_once = AsyncMock()
    issuer = MagicMock()
    issuer.auto_renew_due = AsyncMock(
        return_value={"renewed": [], "flagged_needs_renew": [], "failed": []}
    )
    with (
        patch("api.certificates.expiration_monitor.cert_expiration_monitor", monitor),
        patch(
            "api.certificates.local_issuer.get_local_cert_issuer",
            return_value=issuer,
        ),
    ):
        await sched.check_certificate_expiration()
    monitor.run_check_once.assert_awaited_once()
    issuer.auto_renew_due.assert_awaited_once_with(actor="scheduler")

    src = inspect.getsource(sched.check_certificate_expiration)
    assert "days_until_expiry < 365" not in src
    assert "days_until_expiry < 180" not in src
