#!/usr/bin/env python3

import asyncio
import hashlib
import hmac
import json
import os
import re
import smtplib
import ssl
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Literal
from urllib.parse import urlsplit

import aiohttp

from ...core.config import get_config
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from ...utils.pii import mask_ip_subnet
from ..security.url_validator import PinnedURL, make_pinned_aiohttp_connector


def _mask_webhook_url(url: str) -> str:
    if not url:
        return "<empty>"
    try:
        parts = urlsplit(url)
        if not parts.scheme or not parts.hostname:
            return "<masked>"
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        port = f":{parts.port}" if parts.port is not None else ""
        return f"{parts.scheme}://{host}{port}/***"
    except Exception:
        return "<masked>"


async def _post_pinned_webhook(
    pinned: PinnedURL,
    payload: dict[str, Any],
    *,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> bool:
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    request_headers = {"Content-Type": "application/json", **(headers or {})}
    connector = make_pinned_aiohttp_connector(pinned)
    async with aiohttp.ClientSession(
        connector=connector, timeout=aiohttp.ClientTimeout(total=timeout)
    ) as session:
        async with session.post(
            pinned.url, data=body, headers=request_headers, allow_redirects=False
        ) as response:
            return 200 <= response.status < 300


def _html_escape(value: Any) -> str:
    import html

    return html.escape("" if value is None else str(value), quote=True)


def _header_safe(value: str) -> str:
    return " ".join(str(value).splitlines()).replace("\r", " ").replace("\n", " ")


_LAST_CONSENT_STATE: bool | None = None


def external_integrations_consent_flag() -> bool:
    return os.getenv("ZT_EXTERNAL_INTEGRATIONS_CONSENTED", "false").lower() == "true"


def _external_integrations_consented() -> bool:
    global _LAST_CONSENT_STATE
    current = external_integrations_consent_flag()
    if _LAST_CONSENT_STATE is None or current != _LAST_CONSENT_STATE:
        try:
            from ..logging.audit_logger import audit_logger

            prior = _LAST_CONSENT_STATE
            _LAST_CONSENT_STATE = current

            async def _emit() -> None:
                try:
                    await audit_logger.log_security_event(
                        event_type="user_consent_changed",
                        details={
                            "scope": "ZT_EXTERNAL_INTEGRATIONS_CONSENTED",
                            "prior": prior,
                            "current": current,
                            "finding": "MED-FN-01",
                            "regulation": "GDPR Art. 7(1) demonstrate consent",
                        },
                        severity="medium",
                    )
                except Exception:
                    pass

            try:
                loop = asyncio.get_running_loop()
                loop.create_task(_emit())
            except RuntimeError:
                pass
        except Exception:
            _LAST_CONSENT_STATE = current
    return current


def _pii_outbound_consented() -> bool:
    return os.getenv("ZT_NOTIFICATIONS_PII_OUT", "false").lower() == "true"


def _pseudonymize_pii(value: str | None) -> str | None:
    if not value:
        return None
    salt = os.getenv("ZT_FILE_STORAGE_SALT", "") or ""
    if not salt:
        return "PII_REDACTED"
    digest = hmac.new(
        salt.encode("utf-8"), value.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return digest[:32]


def _apply_outbound_pii_policy(
    user_id: str | None, client_ip: str | None
) -> tuple[str | None, str | None]:
    if _pii_outbound_consented():
        return user_id, client_ip
    return _pseudonymize_pii(user_id), mask_ip_subnet(client_ip)


_SENSITIVE_DETAIL_KEYS = frozenset(
    {
        "user_id",
        "username",
        "email",
        "client_ip",
        "source_ip",
        "ip",
        "ip_address",
        "dst_ip",
        "mac",
        "mac_address",
        "source_mac",
        "device_mac",
        "password",
        "token",
        "secret",
        "api_key",
    }
)


def _redact_outbound_text(text: str) -> str:
    if not text or _pii_outbound_consented():
        return text
    from ...utils.pii import redact_secrets_inline

    redacted = redact_secrets_inline(str(text))
    redacted = re.sub(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        lambda m: mask_ip_subnet(m.group(0)) or m.group(0),
        redacted,
    )
    return redacted


def _redact_outbound_details(value: Any) -> Any:
    if _pii_outbound_consented():
        return value
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            kl = str(k).lower()
            if kl in {"password", "token", "secret", "api_key"}:
                out[k] = "[REDACTED]"
            elif kl in {
                "client_ip",
                "source_ip",
                "ip",
                "ip_address",
                "dst_ip",
            } and isinstance(v, str):
                out[k] = mask_ip_subnet(v)
            elif kl in {"user_id", "username", "email"} and isinstance(v, str):
                out[k] = _pseudonymize_pii(v)
            elif kl in _SENSITIVE_DETAIL_KEYS and isinstance(v, str):
                out[k] = _redact_outbound_text(v)
            else:
                out[k] = _redact_outbound_details(v)
        return out
    if isinstance(value, list):
        return [_redact_outbound_details(item) for item in value]
    if isinstance(value, str):
        return _redact_outbound_text(value)
    return value


@dataclass
class NotificationEvent:

    event_id: str
    event_type: Literal["security", "error", "warning", "info"]
    severity: Literal["critical", "high", "medium", "low"]
    title: str
    message: str
    source: str
    details: dict[str, Any]
    timestamp: str
    user_id: str | None = None
    client_ip: str | None = None


_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def meets_severity_floor(
    severity: str, min_severity: Any, *, default_floor: int = 2
) -> bool:
    sev = _SEVERITY_RANK.get(str(severity or "").strip().lower(), 0)
    floor = _SEVERITY_RANK.get(str(min_severity or "").strip().lower(), default_floor)
    return sev >= floor


class NotificationChannel(ABC):

    @abstractmethod
    async def send_notification(self, event: NotificationEvent) -> bool:
        pass

    @abstractmethod
    def is_enabled(self) -> bool:
        pass

    @abstractmethod
    def supports_severity(self, severity: str) -> bool:
        pass


class EmailNotificationChannel(NotificationChannel):

    def __init__(self):
        self.smtp_server = getattr(get_config().notifications, "SMTP_SERVER", None)
        self.smtp_port = getattr(get_config().notifications, "SMTP_PORT", 587)
        self.smtp_username = getattr(get_config().notifications, "SMTP_USERNAME", None)
        self.smtp_password = getattr(get_config().notifications, "SMTP_PASSWORD", None)
        self.smtp_use_tls = getattr(get_config().notifications, "SMTP_USE_TLS", True)
        self.smtp_timeout = int(getattr(get_config().notifications, "SMTP_TIMEOUT", 10))
        self.from_email = getattr(
            get_config().notifications, "FROM_EMAIL", "admin@gadnet.pl"
        )
        self.admin_emails = getattr(get_config().notifications, "ADMIN_EMAILS", [])

    def is_enabled(self) -> bool:
        return bool(
            self.smtp_server
            and self.smtp_username
            and self.smtp_password
            and self.admin_emails
        )

    def supports_severity(self, severity: str) -> bool:
        min_severity = getattr(
            get_config().notifications, "EMAIL_MIN_SEVERITY", "medium"
        )
        return meets_severity_floor(severity, min_severity)

    async def send_notification(self, event: NotificationEvent) -> bool:
        try:
            if not self.is_enabled() or not self.supports_severity(event.severity):
                return False

            msg = MIMEMultipart()
            msg["From"] = self.from_email
            msg["To"] = ", ".join(self.admin_emails)
            msg["Subject"] = _header_safe(
                f"[gadnet.pl {event.severity.upper()}] {_redact_outbound_text(event.title)}"
            )

            body = self._create_email_body(event)
            msg.attach(MIMEText(body, "html"))

            await self._send_email_async(msg)

            get_module_logger(__name__).info(
                f"Email notification sent for event {event.event_id}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to send email notification: {e}")
            return False

    def _create_email_body(self, event: NotificationEvent) -> str:
        severity_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#28a745",
        }

        color = severity_colors.get(event.severity, "#6c757d")

        out_user_id, out_client_ip = _apply_outbound_pii_policy(
            event.user_id, event.client_ip
        )

        esc = _html_escape
        severity_label = esc(str(event.severity).upper())
        user_line = (
            f"<p><strong>User ID:</strong> {esc(out_user_id)}</p>"
            if out_user_id
            else ""
        )
        ip_line = (
            f"<p><strong>Client IP:</strong> {esc(out_client_ip)}</p>"
            if out_client_ip
            else ""
        )
        details_text = esc(
            json.dumps(_redact_outbound_details(event.details), indent=2, default=str)
        )
        safe_title = esc(_redact_outbound_text(event.title))
        safe_message = esc(_redact_outbound_text(event.message))

        return f"""
        <html>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
            <div style="background-color: {color}; color: white; padding: 20px; margin-bottom: 20px;">
                <h1 style="margin: 0;">gadnet.pl Security Alert</h1>
                <p style="margin: 5px 0 0 0;">Severity: {severity_label}</p>
            </div>

            <div style="padding: 20px;">
                <h2>{safe_title}</h2>
                <p><strong>Message:</strong> {safe_message}</p>
                <p><strong>Source:</strong> {esc(event.source)}</p>
                <p><strong>Timestamp:</strong> {esc(event.timestamp)}</p>

                {user_line}
                {ip_line}

                <h3>Event Details:</h3>
                <pre style="background-color: #f8f9fa; padding: 15px; border-radius: 5px; overflow-x: auto;">
{details_text}
                </pre>
            </div>

            <div style="background-color: #f8f9fa; padding: 15px; margin-top: 20px; text-align: center; color: #6c757d;">
                <p>This is an automated security notification from gadnet.pl Zero Trust Router</p>
                <p>Event ID: {esc(event.event_id)}</p>
            </div>
        </body>
        </html>
        """

    async def _send_email_async(self, msg: MIMEMultipart):
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self._send_email_sync, msg)

    @staticmethod
    def _smtp_tls_context() -> ssl.SSLContext:
        from ...certificates.ssl_manager import apply_strict_tls_options

        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        apply_strict_tls_options(ctx)
        return ctx

    def _send_email_sync(self, msg: MIMEMultipart):
        with smtplib.SMTP(
            self.smtp_server, self.smtp_port, timeout=self.smtp_timeout
        ) as server:
            if self.smtp_use_tls:
                server.starttls(context=self._smtp_tls_context())

            server.login(self.smtp_username, self.smtp_password)
            server.send_message(msg)


class WebhookNotificationChannel(NotificationChannel):

    def __init__(self):
        self.webhook_urls = getattr(get_config().notifications, "WEBHOOK_URLS", [])
        self.webhook_secret = getattr(
            get_config().notifications, "WEBHOOK_SECRET", None
        )
        self.timeout = getattr(get_config().notifications, "WEBHOOK_TIMEOUT", 10)

    def is_enabled(self) -> bool:
        if not _external_integrations_consented():
            return False
        return bool(self.webhook_urls)

    def supports_severity(self, severity: str) -> bool:
        min_severity = getattr(
            get_config().notifications, "WEBHOOK_MIN_SEVERITY", "medium"
        )
        return meets_severity_floor(severity, min_severity)

    async def send_notification(self, event: NotificationEvent) -> bool:
        try:
            if not self.is_enabled() or not self.supports_severity(event.severity):
                return False

            payload = self._create_webhook_payload(event)

            tasks = [self._send_webhook(url, payload) for url in self.webhook_urls]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            success_count = sum(1 for result in results if result is True)

            get_module_logger(__name__).info(
                f"Webhook notification sent to {success_count}/{len(self.webhook_urls)} endpoints for event {event.event_id}"
            )
            return success_count > 0

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to send webhook notification: {e}"
            )
            return False

    def _create_webhook_payload(self, event: NotificationEvent) -> dict[str, Any]:
        out_user_id, out_client_ip = _apply_outbound_pii_policy(
            event.user_id, event.client_ip
        )
        return {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "severity": event.severity,
            "title": _redact_outbound_text(event.title),
            "message": _redact_outbound_text(event.message),
            "source": event.source,
            "timestamp": event.timestamp,
            "user_id": out_user_id,
            "client_ip": out_client_ip,
            "details": _redact_outbound_details(event.details),
            "system": "gadnet.pl",
        }

    async def _send_webhook(self, url: str, payload: dict[str, Any]) -> bool:
        try:
            from ..security.url_validator import validate_and_pin

            allowed_domains = getattr(
                get_config().notifications, "WEBHOOK_ALLOWED_DOMAINS", None
            )
            parsed = urlsplit(url)
            if parsed.scheme != "https" or (
                allowed_domains and parsed.hostname not in allowed_domains
            ):
                return False
            pinned = await asyncio.to_thread(validate_and_pin, url)
            if pinned is None:
                return False

            headers = {
                "Content-Type": "application/json",
                "User-Agent": "gadnet.pl-notifications/1.0",
            }

            if self.webhook_secret:
                import hashlib
                import hmac

                payload_json = json.dumps(payload, sort_keys=True)
                signature = hmac.new(
                    self.webhook_secret.encode(), payload_json.encode(), hashlib.sha256
                ).hexdigest()
                headers["X-Signature"] = f"sha256={signature}"

            return await _post_pinned_webhook(
                pinned, payload, timeout=self.timeout, headers=headers
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Webhook send failed for {_mask_webhook_url(url)}: {type(e).__name__}"
            )
            return False


class SlackNotificationChannel(NotificationChannel):

    def __init__(self):
        self.webhook_url = getattr(
            get_config().notifications, "SLACK_WEBHOOK_URL", None
        )
        self.channel = getattr(
            get_config().notifications, "SLACK_CHANNEL", "#security-alerts"
        )

    def is_enabled(self) -> bool:
        return _external_integrations_consented() and bool(self.webhook_url)

    def supports_severity(self, severity: str) -> bool:
        min_severity = getattr(get_config().notifications, "SLACK_MIN_SEVERITY", "high")
        return meets_severity_floor(severity, min_severity, default_floor=3)

    async def send_notification(self, event: NotificationEvent) -> bool:
        try:
            if not self.is_enabled() or not self.supports_severity(event.severity):
                return False

            from ..security.url_validator import validate_and_pin

            pinned = None
            if urlsplit(self.webhook_url).scheme == "https":
                pinned = await asyncio.to_thread(validate_and_pin, self.webhook_url)
            if pinned is None:
                get_module_logger(__name__).error(
                    f"SEC-MED-03: Slack webhook URL rejected by SSRF guard: "
                    f"{_mask_webhook_url(self.webhook_url)}"
                )
                try:
                    from ..logging.audit_logger import audit_logger

                    await audit_logger.log_security_event(
                        event_type="webhook_url_rejected",
                        details={
                            "channel": "slack",
                            "url_masked": _mask_webhook_url(self.webhook_url),
                            "finding": "SEC-MED-03",
                        },
                        severity="medium",
                    )
                except Exception:
                    pass
                return False

            payload = self._create_slack_payload(event)

            from ...core.constants import WEBHOOK_TIMEOUT_SECONDS

            if not await _post_pinned_webhook(
                pinned, payload, timeout=WEBHOOK_TIMEOUT_SECONDS
            ):
                return False
            get_module_logger(__name__).info(
                f"Slack notification sent for event {event.event_id}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to send Slack notification: {type(e).__name__}"
            )
            return False

    def _create_slack_payload(self, event: NotificationEvent) -> dict[str, Any]:
        severity_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#28a745",
        }

        severity_emojis = {
            "critical": ":rotating_light:",
            "high": ":warning:",
            "medium": ":zap:",
            "low": ":information_source:",
        }

        return {
            "channel": self.channel,
            "username": "gadnet.pl Security",
            "icon_emoji": ":shield:",
            "attachments": [
                {
                    "color": severity_colors.get(event.severity, "#6c757d"),
                    "title": f"{severity_emojis.get(event.severity, ':mega:')} {_redact_outbound_text(event.title)}",
                    "text": _redact_outbound_text(event.message),
                    "fields": [
                        {
                            "title": "Severity",
                            "value": event.severity.upper(),
                            "short": True,
                        },
                        {"title": "Source", "value": event.source, "short": True},
                        {"title": "Timestamp", "value": event.timestamp, "short": True},
                        {"title": "Event ID", "value": event.event_id, "short": True},
                    ],
                    "footer": "gadnet.pl Zero Trust Router",
                    "ts": int(
                        datetime.fromisoformat(
                            event.timestamp.replace("Z", "+00:00")
                        ).timestamp()
                    ),
                }
            ],
        }


class WebPushNotificationChannel(NotificationChannel):

    def is_enabled(self) -> bool:
        from api.core.config import _get_system_value

        raw = _get_system_value("WEBPUSH_NOTIFICATION_CHANNEL_ENABLED", "true")
        return str(raw).strip().lower() in ("true", "1", "yes", "on")

    def supports_severity(self, severity: str) -> bool:
        from api.core.config import _get_system_value

        min_severity = _get_system_value("WEBPUSH_MIN_SEVERITY", "medium")
        return meets_severity_floor(severity, min_severity)

    async def send_notification(self, event: NotificationEvent) -> bool:
        try:
            if not self.is_enabled():
                return False
            alert_id = (event.details or {}).get("alert_id")
            if alert_id is None and not self.supports_severity(event.severity):
                return False

            from api.core.database import db

            from .dispatch import notify_admins

            targeted = await notify_admins(
                db,
                notification_type=event.event_type,
                title=event.title,
                body=event.message,
                severity=event.severity,
                alert_id=alert_id,
            )
            return targeted > 0
        except Exception as e:
            get_module_logger(__name__).error(f"Web Push notification failed: {e}")
            return False


def _with_alert_id(
    details: dict[str, Any] | None, alert_id: str | None
) -> dict[str, Any] | None:
    if not alert_id:
        return details
    return {**(details or {}), "alert_id": alert_id}


class NotificationManager:

    def __init__(self):
        self.channels: list[NotificationChannel] = []
        self._initialize_channels()

    def _initialize_channels(self):
        self.channels = [
            WebPushNotificationChannel(),
            EmailNotificationChannel(),
            WebhookNotificationChannel(),
            SlackNotificationChannel(),
        ]

    def channel_configuration(self) -> dict[str, str]:
        states: dict[str, str] = {}
        for channel in self.channels:
            if isinstance(channel, WebPushNotificationChannel):
                states["web_push"] = "enabled" if channel.is_enabled() else "disabled"
            elif isinstance(channel, EmailNotificationChannel):
                states["email"] = (
                    "configured" if channel.is_enabled() else "not_configured"
                )
            elif isinstance(channel, SlackNotificationChannel):
                state = "not_configured"
                if channel.webhook_url:
                    state = (
                        "configured"
                        if external_integrations_consent_flag()
                        else "consent_required"
                    )
                states["slack"] = state
            elif isinstance(channel, WebhookNotificationChannel):
                state = "not_configured"
                if channel.webhook_urls:
                    state = (
                        "configured"
                        if external_integrations_consent_flag()
                        else "consent_required"
                    )
                states["webhook"] = state
        return states

    async def send_notification(
        self,
        event_type: Literal["security", "error", "warning", "info"],
        severity: Literal["critical", "high", "medium", "low"],
        title: str,
        message: str,
        source: str,
        details: dict[str, Any] | None = None,
        user_id: str | None = None,
        client_ip: str | None = None,
    ) -> bool:
        try:
            severity = str(severity or "").strip().lower()

            event = NotificationEvent(
                event_id=self._generate_event_id(),
                event_type=event_type,
                severity=severity,
                title=title,
                message=message,
                source=source,
                details=details or {},
                timestamp=datetime.now(UTC).isoformat(),
                user_id=user_id,
                client_ip=client_ip,
            )

            await self._log_notification_event(event)

            tasks = []
            for channel in self.channels:
                if channel.is_enabled() and channel.supports_severity(severity):
                    tasks.append(channel.send_notification(event))

            if not tasks:
                get_module_logger(__name__).warning(
                    f"No notification channels available for severity {severity}"
                )
                return False

            results = await asyncio.gather(*tasks, return_exceptions=True)

            success_count = sum(1 for result in results if result is True)

            get_module_logger(__name__).info(
                f"Notification sent through {success_count}/{len(tasks)} channels for event {event.event_id}"
            )
            return success_count > 0

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to send notification: {e}")
            return False

    async def send_security_alert(
        self,
        title: str,
        message: str,
        severity: Literal["critical", "high", "medium", "low"],
        source: str,
        details: dict[str, Any] | None = None,
        user_id: str | None = None,
        client_ip: str | None = None,
        alert_id: str | None = None,
    ) -> bool:
        return await self.send_notification(
            event_type="security_alert",
            severity=severity,
            title=title,
            message=message,
            source=source,
            details=_with_alert_id(details, alert_id),
            user_id=user_id,
            client_ip=client_ip,
        )

    async def send_error_alert(
        self,
        title: str,
        message: str,
        severity: Literal["critical", "high", "medium", "low"],
        source: str,
        details: dict[str, Any] | None = None,
        alert_id: str | None = None,
    ) -> bool:
        return await self.send_notification(
            event_type="error_alert",
            severity=severity,
            title=title,
            message=message,
            source=source,
            details=_with_alert_id(details, alert_id),
        )

    def _generate_event_id(self) -> str:
        import uuid

        return str(uuid.uuid4())

    async def _log_notification_event(self, event: NotificationEvent):
        try:
            event_key = f"notification_event:{event.event_id}"
            event_data = {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "severity": event.severity,
                "title": event.title,
                "message": event.message,
                "source": event.source,
                "timestamp": event.timestamp,
                "user_id_token": _pseudonymize_pii(event.user_id),
                "client_ip_token": _pseudonymize_pii(event.client_ip),
                "details": event.details,
            }

            await db.set(event_key, event_data, expire=2592000)

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to log notification event: {e}")

    async def send_admin_security_alert(
        self,
        title: str,
        message: str,
        data: dict[str, Any],
        severity: str = "medium",
        alert_id: str | None = None,
    ) -> bool:
        try:
            admin_users = await self._get_admin_users()

            if not admin_users:
                get_module_logger(__name__).warning(
                    "No admin users found for security alert - nobody to notify"
                )
                return False

            return await self.send_security_alert(
                title=title,
                message=message,
                severity=severity,
                source="rate_limiter",
                details=data,
                alert_id=alert_id,
                user_id=None,
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to send admin security alert: {e}"
            )
            return False

    async def _get_admin_users(self) -> list[dict[str, Any]]:
        from .dispatch import active_admin_records

        try:
            return await active_admin_records(db)
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting admin users: {e}")
            return []


notification_manager = NotificationManager()

notification_system = notification_manager
