#!/usr/bin/env python3

import asyncio
import os
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509

from ..core.config import get_config
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from .manager import CertificateManager

EXPIRATION_THRESHOLDS: dict[str, list[int]] = {
    "acme": [30, 7, 3, 1],
    "internal": [14, 7, 3, 1],
    "ca": [60, 30, 14, 7, 3, 1],
    "default": [30, 7, 3, 1],
}

_CERT_TYPE_TO_THRESHOLD_KEY: dict[str, str] = {
    "server": "internal",
    "internal": "internal",
    "local": "internal",
    "acme": "acme",
    "letsencrypt": "acme",
    "public": "acme",
    "ca": "ca",
    "root_ca": "ca",
    "intermediate_ca": "ca",
}


class CertificateExpirationMonitor:

    def __init__(self):
        self.cert_manager = CertificateManager()

        _sec = get_config().security
        self.alert_thresholds_by_type: dict[str, list[int]] = {
            **EXPIRATION_THRESHOLDS,
            **getattr(_sec, "CERT_ALERT_THRESHOLDS_BY_TYPE", {}),
        }
        legacy_flat = getattr(_sec, "CERT_ALERT_THRESHOLDS", None)
        if legacy_flat:
            for tier in self.alert_thresholds_by_type:
                self.alert_thresholds_by_type[tier] = list(legacy_flat)

        self.alert_thresholds = self.alert_thresholds_by_type.get(
            "default", EXPIRATION_THRESHOLDS["default"]
        )

        self.check_interval = getattr(_sec, "CERT_MONITOR_INTERVAL", 86400)

        self.monitored_certificates = [
            {
                "name": "Server SSL Certificate",
                "path": get_config().security.SERVER_CERT_PATH,
                "type": "server",
                "priority": "critical",
            }
        ]

        ca_cert_path = getattr(get_config().security, "CA_CERT_PATH", None)
        if ca_cert_path:
            self.monitored_certificates.append(
                {
                    "name": "CA Certificate",
                    "path": ca_cert_path,
                    "type": "ca",
                    "priority": "high",
                }
            )

        self._add_internal_ca_certificates()

        self.monitoring_task = None
        self.is_running = False

        get_module_logger(__name__).info("Certificate expiration monitor initialized")

    def _add_internal_ca_certificates(self):
        try:
            from .internal_ca import get_internal_ca_manager

            ca_manager = get_internal_ca_manager()

            root_ca_path = str(ca_manager.root_ca_cert)
            intermediate_ca_path = str(ca_manager.intermediate_ca_cert)

            self.monitored_certificates.append(
                {
                    "name": "Root CA",
                    "path": root_ca_path,
                    "type": "root_ca",
                    "priority": "critical",
                }
            )

            self.monitored_certificates.append(
                {
                    "name": "Intermediate CA",
                    "path": intermediate_ca_path,
                    "type": "intermediate_ca",
                    "priority": "critical",
                }
            )

            get_module_logger(__name__).info(
                "Added Root CA and Intermediate CA to expiration monitoring"
            )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not add internal CA certificates to monitoring: {e}"
            )

    async def start(self):
        if self.is_running:
            get_module_logger(__name__).warning(
                "Certificate expiration monitor already running"
            )
            return

        self.is_running = True
        self.monitoring_task = asyncio.create_task(self._monitoring_loop())
        get_module_logger(__name__).info("✅ Certificate expiration monitoring started")

    async def stop(self):
        self.is_running = False

        if self.monitoring_task:
            self.monitoring_task.cancel()
            try:
                await self.monitoring_task
            except asyncio.CancelledError:
                get_module_logger(__name__).info(
                    "Certificate monitoring task cancelled"
                )

        get_module_logger(__name__).info("Certificate expiration monitoring stopped")

    async def _monitoring_loop(self):
        while self.is_running:
            try:
                await self._check_all_certificates()
                await asyncio.sleep(self.check_interval)

            except asyncio.CancelledError:
                break
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Certificate monitoring loop error: {e}", exc_info=True
                )
                await asyncio.sleep(300)

    async def _check_all_certificates(self):
        get_module_logger(__name__).debug("Running certificate expiration check")

        for cert_config in self.monitored_certificates:
            try:
                await self._check_certificate(cert_config)
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error checking certificate {cert_config['name']}: {e}",
                    exc_info=True,
                )

    def _thresholds_for(self, cert_type: str | None) -> list[int]:
        key = _CERT_TYPE_TO_THRESHOLD_KEY.get(cert_type or "", "default")
        schedule = list(
            self.alert_thresholds_by_type.get(
                key, self.alert_thresholds_by_type.get("default", [30, 7, 3, 1])
            )
        )
        lead_attr = {
            "root_ca": "ROOT_CA_WARNING_DAYS",
            "intermediate_ca": "INTERMEDIATE_CA_WARNING_DAYS",
        }.get(cert_type or "")
        if lead_attr:
            lead = getattr(get_config().security, lead_attr, None)
            if isinstance(lead, int) and lead > 0:
                schedule.append(lead)
        return sorted(set(schedule), reverse=True)

    async def run_check_once(self) -> None:
        await self._check_all_certificates()
        await self.check_custom_certificates()

    async def check_custom_certificates(self) -> int:
        import json

        sent = 0
        now = datetime.now(UTC)
        thresholds = self._thresholds_for("internal")
        try:
            keys = [k async for k in db.scan_iter("cert:custom:*")]
        except (AttributeError, TypeError):
            keys = list(await db.keys("cert:custom:*"))
        except Exception as e:
            get_module_logger(__name__).error(f"Custom-cert scan failed: {e}")
            return 0

        for key in keys:
            try:
                raw = await db.get(key)
                if raw is None:
                    continue
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                record = json.loads(raw) if isinstance(raw, str) else raw
                expiry = datetime.fromisoformat(
                    str(record["expiry_date"]).replace("Z", "+00:00")
                )
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=UTC)
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Skipping unreadable custom-cert record {key}: {e}"
                )
                continue

            serial = record.get("serial_number") or key.rsplit(":", 1)[-1]
            cert_name = (
                f"Custom certificate {record.get('common_name', '?')} (#{serial})"
            )
            days_until_expiry = (expiry - now).days
            if days_until_expiry < 0:
                alert_key = f"cert_alert:custom:{serial}:expired"
                if await self._should_send_alert(alert_key):
                    await self._send_alert(
                        cert_name=cert_name,
                        severity="high",
                        message=(
                            f"Certificate has EXPIRED {abs(days_until_expiry)} days ago"
                        ),
                        days_until_expiry=days_until_expiry,
                        action="reissue_via_custom_domains_form",
                    )
                    await self._mark_alert_sent(alert_key, 1)
                    sent += 1
                continue
            for threshold in thresholds:
                if days_until_expiry <= threshold:
                    alert_key = f"cert_alert:custom:{serial}:{threshold}"
                    if await self._should_send_alert(alert_key):
                        await self._send_alert(
                            cert_name=cert_name,
                            severity=self._get_severity_for_days(days_until_expiry),
                            message=f"Certificate expires in {days_until_expiry} days",
                            days_until_expiry=days_until_expiry,
                            action="reissue_via_custom_domains_form",
                        )
                        await self._mark_alert_sent(alert_key, threshold)
                        sent += 1
                    break
        return sent

    async def _check_certificate(self, cert_config: dict[str, str]):
        cert_path = cert_config["path"]
        cert_name = cert_config["name"]
        cert_type = cert_config.get("type")

        if not os.path.exists(cert_path):
            get_module_logger(__name__).warning(
                f"Certificate not found: {cert_name} at {cert_path}"
            )
            await self._send_alert(
                cert_name=cert_name,
                severity="high",
                message=f"Certificate file not found: {cert_path}",
                days_until_expiry=None,
                action="check_configuration",
            )
            return

        try:
            with open(cert_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())

            now = datetime.now(UTC)
            not_valid_after = cert.not_valid_after_utc
            days_until_expiry = (not_valid_after - now).days

            get_module_logger(__name__).debug(
                f"{cert_name} ({cert_type}): {days_until_expiry} days until expiration"
            )

            if days_until_expiry < 0:
                await self._send_alert(
                    cert_name=cert_name,
                    severity="critical",
                    message=f"Certificate has EXPIRED {abs(days_until_expiry)} days ago!",
                    days_until_expiry=days_until_expiry,
                    action="renew_immediately",
                )
                return

            thresholds = self._thresholds_for(cert_type)

            for threshold in thresholds:
                if days_until_expiry <= threshold:
                    alert_key = f"cert_alert:{cert_name}:{threshold}"
                    if await self._should_send_alert(alert_key):
                        severity = self._get_severity_for_days(days_until_expiry)

                        await self._send_alert(
                            cert_name=cert_name,
                            severity=severity,
                            message=f"Certificate expires in {days_until_expiry} days",
                            days_until_expiry=days_until_expiry,
                            action="plan_renewal",
                        )

                        await self._mark_alert_sent(alert_key, threshold)

                    break

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error parsing certificate {cert_name}: {e}"
            )
            await self._send_alert(
                cert_name=cert_name,
                severity="medium",
                message=f"Error reading certificate: {e!s}",
                days_until_expiry=None,
                action="check_certificate_file",
            )

    async def _should_send_alert(self, alert_key: str) -> bool:
        try:
            last_sent = await db.get(f"last_alert:{alert_key}")
            if not last_sent:
                return True

            last_sent_time = datetime.fromisoformat(last_sent)
            if datetime.now(UTC) - last_sent_time < timedelta(hours=24):
                return False

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error checking alert status: {e}")
            return True

    async def _mark_alert_sent(self, alert_key: str, threshold_days: int):
        try:
            await db.set(
                f"last_alert:{alert_key}",
                datetime.now(UTC).isoformat(),
                expire=86400 * (threshold_days + 1),
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Error marking alert as sent: {e}")

    async def _send_alert(
        self,
        cert_name: str,
        severity: str,
        message: str,
        days_until_expiry: int | None,
        action: str,
    ):
        try:
            from ..security.alerting import security_alerting

            alert_data = {
                "certificate_name": cert_name,
                "message": message,
                "days_until_expiry": days_until_expiry,
                "recommended_action": action,
                "severity": severity,
                "timestamp": datetime.now(UTC).isoformat(),
            }

            await security_alerting.send_security_alert(
                title=f"Certificate Expiration Alert: {cert_name}",
                message=self._format_notification_message(
                    cert_name, message, days_until_expiry, action
                ),
                severity=severity,
                threat_type="certificate_expiration",
                details=alert_data,
                alert_id="credential_expiring",
            )

            get_module_logger(__name__).warning(
                f"Certificate alert sent: {cert_name} - {message}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to send certificate alert: {e}", exc_info=True
            )

    def _format_notification_message(
        self,
        cert_name: str,
        message: str,
        days_until_expiry: int | None,
        action: str,
    ) -> str:
        if days_until_expiry is None:
            urgency = "⚠️ IMMEDIATE ACTION REQUIRED"
        elif days_until_expiry < 0:
            urgency = "🚨 EXPIRED - CRITICAL"
        elif days_until_expiry <= 3:
            urgency = "🔴 URGENT"
        elif days_until_expiry <= 7:
            urgency = "🟠 HIGH PRIORITY"
        elif days_until_expiry <= 14:
            urgency = "🟡 MODERATE"
        else:
            urgency = "🟢 INFORMATIONAL"

        return f"""
{urgency}

Certificate: {cert_name}
Status: {message}

Recommended Action: {action.replace('_', ' ').title()}

Details:
- Days until expiry: {days_until_expiry if days_until_expiry is not None else 'N/A'}
- Timestamp: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}

Please renew the certificate before expiration to prevent service disruption.
        """.strip()

    def _get_severity_for_days(self, days: int) -> str:
        if days < 0 or days <= 1:
            return "critical"
        if days <= 3 or days <= 7:
            return "high"
        if days <= 14:
            return "medium"
        return "low"

    async def get_certificate_status(self) -> list[dict[str, Any]]:
        status_list = []

        for cert_config in self.monitored_certificates:
            try:
                cert_path = cert_config["path"]
                cert_name = cert_config["name"]

                if not os.path.exists(cert_path):
                    status_list.append(
                        {
                            "name": cert_name,
                            "status": "missing",
                            "days_until_expiry": None,
                            "expires_at": None,
                            "severity": "high",
                        }
                    )
                    continue

                with open(cert_path, "rb") as f:
                    cert = x509.load_pem_x509_certificate(f.read())

                now = datetime.now(UTC)
                not_valid_after = cert.not_valid_after_utc
                days_until_expiry = (not_valid_after - now).days

                status = "expired" if days_until_expiry < 0 else "valid"
                severity = self._get_severity_for_days(days_until_expiry)

                status_list.append(
                    {
                        "name": cert_name,
                        "status": status,
                        "days_until_expiry": days_until_expiry,
                        "expires_at": not_valid_after.isoformat(),
                        "severity": severity,
                        "type": cert_config["type"],
                    }
                )

            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error getting status for {cert_config['name']}: {e}"
                )
                status_list.append(
                    {"name": cert_config["name"], "status": "error", "error": str(e)}
                )

        return status_list


cert_expiration_monitor = CertificateExpirationMonitor()
