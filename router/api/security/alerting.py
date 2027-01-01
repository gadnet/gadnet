#!/usr/bin/env python3

import hashlib
import hmac
import json
import os
import time
from datetime import UTC, datetime
from enum import Enum
from typing import Any

import aiohttp

from ..core.database import db
from ..core.db_utils.constants import TTL_AUDIT_LOG
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.notifications.notification_system import (
    external_integrations_consent_flag,
    notification_system,
)
from ..infrastructure.security.url_validator import (
    PinnedURL,
    make_pinned_aiohttp_connector,
    validate_and_pin,
)
from ..utils.pii import mask_ip_subnet


class AlertPlatform(Enum):

    SLACK = "slack"
    DISCORD = "discord"
    TEAMS = "teams"
    WEBHOOK = "webhook"
    SYSLOG = "syslog"
    ELASTICSEARCH = "elasticsearch"
    PAGERDUTY = "pagerduty"


class SecurityAlertingSystem:

    def __init__(self):
        self.enabled = os.getenv("ZT_SECURITY_ALERTING", "true").lower() == "true"

        self.platforms = {
            AlertPlatform.SLACK: {
                "enabled": os.getenv("ZT_SLACK_ENABLED", "false").lower() == "true",
                "webhook_url": os.getenv("ZT_SLACK_WEBHOOK"),
                "channel": os.getenv("ZT_SLACK_CHANNEL", "#security"),
                "min_severity": os.getenv("ZT_SLACK_MIN_SEVERITY", "high"),
            },
            AlertPlatform.DISCORD: {
                "enabled": os.getenv("ZT_DISCORD_ENABLED", "false").lower() == "true",
                "webhook_url": os.getenv("ZT_DISCORD_WEBHOOK"),
                "min_severity": os.getenv("ZT_DISCORD_MIN_SEVERITY", "high"),
            },
            AlertPlatform.TEAMS: {
                "enabled": os.getenv("ZT_TEAMS_ENABLED", "false").lower() == "true",
                "webhook_url": os.getenv("ZT_TEAMS_WEBHOOK"),
                "min_severity": os.getenv("ZT_TEAMS_MIN_SEVERITY", "high"),
            },
            AlertPlatform.WEBHOOK: {
                "enabled": os.getenv("ZT_WEBHOOK_ENABLED", "false").lower() == "true",
                "url": os.getenv("ZT_WEBHOOK_URL"),
                "secret": os.getenv("ZT_WEBHOOK_SECRET"),
                "min_severity": os.getenv("ZT_WEBHOOK_MIN_SEVERITY", "medium"),
            },
            AlertPlatform.ELASTICSEARCH: {
                "enabled": os.getenv("ZT_ELASTIC_ENABLED", "false").lower() == "true",
                "url": os.getenv("ZT_ELASTIC_URL"),
                "index": os.getenv("ZT_ELASTIC_INDEX", "gadnet-security"),
                "api_key": os.getenv("ZT_ELASTIC_API_KEY"),
            },
        }

        self.alert_cache = {}
        self.alert_rate_limit = 60

        self.active_incidents = {}

        get_module_logger(__name__).info(
            f"Security alerting system initialized (enabled: {self.enabled})"
        )

        self._warn_non_eea_destinations()

    _EEA_TLDS: frozenset[str] = frozenset(
        {
            "at",
            "be",
            "bg",
            "hr",
            "cy",
            "cz",
            "dk",
            "ee",
            "fi",
            "fr",
            "de",
            "gr",
            "hu",
            "ie",
            "it",
            "lv",
            "lt",
            "lu",
            "mt",
            "nl",
            "pl",
            "pt",
            "ro",
            "sk",
            "si",
            "es",
            "se",
            "is",
            "li",
            "no",
            "eu",
        }
    )

    def _warn_non_eea_destinations(self) -> None:
        from urllib.parse import urlparse

        external_urls: list[tuple[str, str | None]] = [
            ("slack", self.platforms[AlertPlatform.SLACK].get("webhook_url")),
            ("discord", self.platforms[AlertPlatform.DISCORD].get("webhook_url")),
            ("teams", self.platforms[AlertPlatform.TEAMS].get("webhook_url")),
            ("webhook", self.platforms[AlertPlatform.WEBHOOK].get("url")),
            ("elasticsearch", self.platforms[AlertPlatform.ELASTICSEARCH].get("url")),
        ]
        pending: list[dict[str, str]] = []
        for name, url in external_urls:
            if not url:
                continue
            try:
                host = (urlparse(url).hostname or "").lower()
            except Exception:
                continue
            if not host or host.replace(".", "").isdigit() or ":" in host:
                get_module_logger(__name__).warning(
                    "GDPR Art. 44 hint: integration %s targets a literal IP "
                    "(%s); confirm the receiving party is inside the EEA or "
                    "covered by SCC/adequacy decision.",
                    name,
                    host,
                )
                pending.append({"platform": name, "host": host, "reason": "ip_literal"})
                continue
            tld = host.rsplit(".", 1)[-1]
            if tld not in self._EEA_TLDS:
                get_module_logger(__name__).warning(
                    "GDPR Art. 44 hint: integration %s targets a non-EEA TLD "
                    "(.%s on host %s); ensure SCC or adequacy decision covers "
                    "the recipient before enabling production traffic.",
                    name,
                    tld,
                    host,
                )
                pending.append(
                    {"platform": name, "host": host, "tld": tld, "reason": "non_eea"}
                )

        if pending:
            try:
                import asyncio

                from ..infrastructure.logging.audit_logger import audit_logger

                async def _emit() -> None:
                    try:
                        await audit_logger.log_security_event(
                            event_type="cross_border_pending_confirmation",
                            severity="medium",
                            details={
                                "destinations": pending,
                                "remediation": (
                                    "Admin must confirm via UI that SCC / "
                                    "adequacy decision (GDPR Art. 46) covers "
                                    "each listed recipient before traffic is "
                                    "permitted. Set XBORDER_DESTINATION_CONFIRMED=true "
                                    "in system.conf after confirmation."
                                ),
                            },
                        )
                    except Exception as audit_err:
                        get_module_logger(__name__).debug(
                            "cross_border_pending_confirmation audit emission failed: %s",
                            audit_err,
                        )

                try:
                    loop = asyncio.get_running_loop()
                    loop.create_task(_emit())
                except RuntimeError:
                    asyncio.run(_emit())
            except Exception:
                pass

    async def send_security_alert(
        self,
        title: str,
        message: str,
        severity: str,
        threat_type: str | None = None,
        source_ip: str | None = None,
        user_id: str | None = None,
        details: dict | None = None,
        correlation_id: str | None = None,
        alert_id: str | None = None,
    ) -> dict[str, Any]:
        if not self.enabled:
            return {"enabled": False}

        severity = str(severity or "").strip().lower()

        try:
            alert_data = {
                "alert_id": f"alert_{int(time.time() * 1000)}",
                "title": title,
                "message": message,
                "severity": severity,
                "threat_type": threat_type,
                "source_ip": source_ip,
                "user_id": user_id,
                "details": (
                    {**(details or {}), "alert_id": alert_id}
                    if alert_id
                    else details or {}
                ),
                "correlation_id": correlation_id,
                "timestamp": datetime.now(UTC).isoformat(),
            }

            if await self._is_duplicate_alert(alert_data):
                get_module_logger(__name__).debug(
                    f"Duplicate alert suppressed: {title}"
                )
                return {"status": "duplicate_suppressed"}

            if severity == "critical":
                await self._track_incident(alert_data)

            results = {}
            for platform, platform_cfg in self.platforms.items():
                if platform_cfg.get("enabled") and self._should_alert(
                    severity, platform_cfg.get("min_severity", "low")
                ):
                    try:
                        result = await self._send_to_platform(platform, alert_data)
                        results[platform.value] = result
                    except Exception as e:
                        get_module_logger(__name__).error(
                            f"Failed to send alert to {platform.value}: {e}"
                        )
                        results[platform.value] = {"success": False, "error": str(e)}

            await self._store_alert(alert_data)

            await self._send_notification_system_alert(alert_data)

            return {
                "alert_id": alert_data["alert_id"],
                "platforms": results,
                "incident_created": severity == "critical",
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Security alert error: {e}")
            return {"error": str(e)}

    def platform_configuration(self) -> dict[str, str]:
        consent = external_integrations_consent_flag()
        states = {}
        for platform, settings in self.platforms.items():
            if not self.enabled or not settings.get("enabled"):
                state = "disabled"
            elif not consent:
                state = "consent_required"
            elif not self._platform_url(platform):
                state = "not_configured"
            else:
                state = "configured"
            states[platform.value] = state
        return states

    def _consent_guard(self) -> dict[str, Any] | None:
        if not external_integrations_consent_flag():
            get_module_logger(__name__).debug(
                "External alerting suppressed: "
                "ZT_EXTERNAL_INTEGRATIONS_CONSENTED not set (audit 08 F7.21)"
            )
            return {
                "success": False,
                "error": "External integrations not consented",
            }
        return None

    def _ssrf_guard(
        self, url: str | None
    ) -> tuple[dict[str, Any] | None, PinnedURL | None]:
        if (guard := self._consent_guard()) is not None:
            return guard, None
        if not url:
            return (
                {"success": False, "error": "Webhook URL not configured"},
                None,
            )
        pinned = validate_and_pin(url)
        if pinned is None:
            get_module_logger(__name__).warning(
                f"SECURITY: SSRF guard blocked alerting webhook URL '{url}' "
                f"(resolves to non-public / non-HTTP destination)"
            )
            return (
                {"success": False, "error": "SSRF guard: URL is not public"},
                None,
            )
        return None, pinned

    def _platform_url(self, platform: AlertPlatform) -> str | None:
        cfg = self.platforms.get(platform, {})
        return cfg.get("webhook_url") or cfg.get("url")

    def _destination_in_eea(self, url: str | None) -> bool | None:
        if not url:
            return None
        from urllib.parse import urlparse

        try:
            host = (urlparse(url).hostname or "").lower()
        except Exception:
            return None
        if not host or host.replace(".", "").isdigit() or ":" in host:
            return None
        tld = host.rsplit(".", 1)[-1]
        return tld in self._EEA_TLDS

    async def _xborder_gate(
        self, platform: AlertPlatform, alert_data: dict[str, Any]
    ) -> dict[str, Any] | None:
        from ..core.config import _get_system_value

        url = self._platform_url(platform)
        in_eea = self._destination_in_eea(url)
        if in_eea is True:
            return None
        confirmed = _get_system_value(
            "XBORDER_DESTINATION_CONFIRMED", False, value_type=bool
        )
        if confirmed:
            return None
        try:
            from ..infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="cross_border_blocked",
                details={
                    "platform": platform.value,
                    "destination_host_class": (
                        "non-eea-tld" if in_eea is False else "ip-literal-or-unknown"
                    ),
                    "remediation": (
                        "Set XBORDER_DESTINATION_CONFIRMED=true in system.conf "
                        "after verifying SCC / adequacy decision covers the "
                        "recipient (GDPR Art. 44-49)."
                    ),
                    "finding": "HIGH-XBORDER-01",
                },
                severity="high",
            )
        except Exception as audit_err:
            get_module_logger(__name__).warning(
                f"cross_border_blocked audit emission failed: {audit_err}"
            )
        return {
            "success": False,
            "error": "cross-border destination not confirmed",
            "platform": platform.value,
        }

    async def _send_to_platform(
        self, platform: AlertPlatform, alert_data: dict[str, Any]
    ) -> dict[str, Any]:
        gate_refusal = await self._xborder_gate(platform, alert_data)
        if gate_refusal is not None:
            return gate_refusal
        from ..infrastructure.notifications.notification_system import (
            _apply_outbound_pii_policy,
        )

        outbound = dict(alert_data)
        masked_user, masked_ip = _apply_outbound_pii_policy(
            outbound.get("user_id"), outbound.get("source_ip")
        )
        outbound["user_id"] = masked_user
        outbound["source_ip"] = masked_ip
        alert_data = outbound

        try:
            if platform == AlertPlatform.SLACK:
                return await self._send_slack_alert(alert_data)
            if platform == AlertPlatform.DISCORD:
                return await self._send_discord_alert(alert_data)
            if platform == AlertPlatform.TEAMS:
                return await self._send_teams_alert(alert_data)
            if platform == AlertPlatform.PAGERDUTY:
                return await self._send_pagerduty_alert(alert_data)
            if platform == AlertPlatform.WEBHOOK:
                return await self._send_webhook_alert(alert_data)
            if platform == AlertPlatform.ELASTICSEARCH:
                return await self._send_elastic_document(alert_data)
            return {"success": False, "error": "Platform not implemented"}

        except Exception as e:
            get_module_logger(__name__).error(
                f"Platform alert error ({platform.value}): {e}"
            )
            return {"success": False, "error": str(e)}

    async def _send_slack_alert(self, alert_data: dict[str, Any]) -> dict[str, Any]:
        try:
            webhook_url = self.platforms[AlertPlatform.SLACK]["webhook_url"]
            guard_err, pinned = self._ssrf_guard(webhook_url)
            if guard_err is not None:
                return guard_err
            assert pinned is not None

            severity_colors = {
                "critical": "#dc3545",
                "high": "#fd7e14",
                "medium": "#ffc107",
                "low": "#28a745",
            }

            slack_payload = {
                "channel": self.platforms[AlertPlatform.SLACK]["channel"],
                "username": "gadnet.pl Security",
                "icon_emoji": ":shield:",
                "attachments": [
                    {
                        "color": severity_colors.get(alert_data["severity"], "#6c757d"),
                        "title": f"🚨 {alert_data['title']}",
                        "text": alert_data["message"],
                        "fields": [
                            {
                                "title": "Severity",
                                "value": alert_data["severity"].upper(),
                                "short": True,
                            },
                            {
                                "title": "Threat Type",
                                "value": alert_data.get("threat_type", "Unknown"),
                                "short": True,
                            },
                            {
                                "title": "Source IP",
                                "value": alert_data.get("source_ip", "N/A"),
                                "short": True,
                            },
                            {
                                "title": "Alert ID",
                                "value": alert_data["alert_id"],
                                "short": True,
                            },
                        ],
                        "footer": "gadnet.pl Zero Trust Router",
                        "ts": int(time.time()),
                    }
                ],
            }

            connector = make_pinned_aiohttp_connector(pinned)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.post(webhook_url, json=slack_payload) as response:
                    if response.status == 200:
                        return {"success": True}
                    return {"success": False, "status": response.status}

        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _send_discord_alert(self, alert_data: dict[str, Any]) -> dict[str, Any]:
        try:
            webhook_url = self.platforms[AlertPlatform.DISCORD]["webhook_url"]
            guard_err, pinned = self._ssrf_guard(webhook_url)
            if guard_err is not None:
                return guard_err
            assert pinned is not None

            severity_colors = {
                "critical": 0xDC3545,
                "high": 0xFD7E14,
                "medium": 0xFFC107,
                "low": 0x28A745,
            }

            discord_payload = {
                "username": "gadnet.pl Security",
                "avatar_url": "https://example.com/security-icon.png",
                "embeds": [
                    {
                        "title": f"🚨 {alert_data['title']}",
                        "description": alert_data["message"],
                        "color": severity_colors.get(alert_data["severity"], 0x6C757D),
                        "fields": [
                            {
                                "name": "Severity",
                                "value": alert_data["severity"].upper(),
                                "inline": True,
                            },
                            {
                                "name": "Threat Type",
                                "value": alert_data.get("threat_type", "Unknown"),
                                "inline": True,
                            },
                            {
                                "name": "Source IP",
                                "value": alert_data.get("source_ip", "N/A"),
                                "inline": True,
                            },
                            {
                                "name": "Alert ID",
                                "value": alert_data["alert_id"],
                                "inline": False,
                            },
                        ],
                        "timestamp": alert_data["timestamp"],
                        "footer": {"text": "gadnet.pl Zero Trust Router"},
                    }
                ],
            }

            connector = make_pinned_aiohttp_connector(pinned)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.post(webhook_url, json=discord_payload) as response:
                    if response.status in [200, 204]:
                        return {"success": True}
                    return {"success": False, "status": response.status}

        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _send_teams_alert(self, alert_data: dict[str, Any]) -> dict[str, Any]:
        try:
            webhook_url = self.platforms[AlertPlatform.TEAMS]["webhook_url"]
            guard_err, pinned = self._ssrf_guard(webhook_url)
            if guard_err is not None:
                return guard_err
            assert pinned is not None

            severity_colors = {
                "critical": "attention",
                "high": "warning",
                "medium": "accent",
                "low": "good",
            }

            teams_payload = {
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "themeColor": severity_colors.get(alert_data["severity"], "default"),
                "summary": alert_data["title"],
                "sections": [
                    {
                        "activityTitle": f"🚨 {alert_data['title']}",
                        "activitySubtitle": "gadnet.pl Security Alert",
                        "activityImage": "https://example.com/security-icon.png",
                        "facts": [
                            {
                                "name": "Severity",
                                "value": alert_data["severity"].upper(),
                            },
                            {
                                "name": "Threat Type",
                                "value": alert_data.get("threat_type", "Unknown"),
                            },
                            {
                                "name": "Source IP",
                                "value": alert_data.get("source_ip", "N/A"),
                            },
                            {"name": "Alert ID", "value": alert_data["alert_id"]},
                            {"name": "Time", "value": alert_data["timestamp"]},
                        ],
                        "markdown": True,
                        "text": alert_data["message"],
                    }
                ],
            }

            connector = make_pinned_aiohttp_connector(pinned)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.post(webhook_url, json=teams_payload) as response:
                    if response.status == 200:
                        return {"success": True}
                    return {"success": False, "status": response.status}

        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _send_webhook_alert(self, alert_data: dict[str, Any]) -> dict[str, Any]:
        try:
            webhook_url = self.platforms[AlertPlatform.WEBHOOK]["url"]
            webhook_secret = self.platforms[AlertPlatform.WEBHOOK]["secret"]

            guard_err, pinned = self._ssrf_guard(webhook_url)
            if guard_err is not None:
                return guard_err
            assert pinned is not None

            payload = json.dumps(alert_data)
            headers = {
                "Content-Type": "application/json",
                "X-Alert-ID": alert_data["alert_id"],
                "X-Alert-Severity": alert_data["severity"],
            }

            if webhook_secret:
                signature = hmac.new(
                    webhook_secret.encode(), payload.encode(), hashlib.sha256
                ).hexdigest()
                headers["X-Signature"] = signature

            connector = make_pinned_aiohttp_connector(pinned)
            async with aiohttp.ClientSession(
                connector=connector
            ) as session, session.post(
                webhook_url, data=payload, headers=headers
            ) as response:
                if response.status in [200, 201, 202]:
                    return {"success": True}
                return {"success": False, "status": response.status}

        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _send_pagerduty_alert(self, alert_data: dict[str, Any]) -> dict[str, Any]:
        try:
            if (guard_err := self._consent_guard()) is not None:
                return guard_err
            integration_key = self.platforms[AlertPlatform.PAGERDUTY].get(
                "integration_key"
            )
            if not integration_key:
                return {"success": False, "error": "Integration key not configured"}

            severity_map = {
                "critical": "critical",
                "high": "error",
                "medium": "warning",
                "low": "info",
            }

            pagerduty_payload = {
                "routing_key": integration_key,
                "event_action": "trigger",
                "dedup_key": alert_data["alert_id"],
                "payload": {
                    "summary": alert_data["title"],
                    "severity": severity_map.get(alert_data["severity"], "error"),
                    "source": "gadnet.pl",
                    "component": "zero-trust-router",
                    "group": "security",
                    "class": alert_data.get("threat_type", "security_event"),
                    "custom_details": {
                        "message": alert_data["message"],
                        "source_ip": alert_data.get("source_ip", "N/A"),
                        "user": alert_data.get("user", "N/A"),
                        "details": alert_data.get("details", {}),
                        "alert_id": alert_data["alert_id"],
                    },
                },
                "client": "gadnet.pl Zero Trust Router",
                "client_url": alert_data.get("dashboard_url", ""),
            }

            links = []
            if alert_data.get("dashboard_url"):
                links.append(
                    {"href": alert_data["dashboard_url"], "text": "View in Dashboard"}
                )
            if links:
                pagerduty_payload["links"] = links

            async with aiohttp.ClientSession() as session, session.post(
                "https://events.pagerduty.com/v2/enqueue",
                json=pagerduty_payload,
                headers={"Content-Type": "application/json"},
            ) as response:
                if response.status == 202:
                    response_data = await response.json()
                    return {
                        "success": True,
                        "dedup_key": response_data.get("dedup_key"),
                    }
                error_text = await response.text()
                return {
                    "success": False,
                    "status": response.status,
                    "error": error_text,
                }

        except Exception as e:
            get_module_logger(__name__).error(f"PagerDuty alert failed: {e}")
            return {"success": False, "error": str(e)}

    async def _send_elastic_document(
        self, alert_data: dict[str, Any]
    ) -> dict[str, Any]:
        try:
            es_url = self.platforms[AlertPlatform.ELASTICSEARCH].get("url")
            es_index = self.platforms[AlertPlatform.ELASTICSEARCH].get(
                "index", "gadnet-security-alerts"
            )
            es_username = self.platforms[AlertPlatform.ELASTICSEARCH].get("username")
            es_password = self.platforms[AlertPlatform.ELASTICSEARCH].get("password")

            guard_err, pinned = self._ssrf_guard(es_url)
            if guard_err is not None:
                return guard_err
            assert pinned is not None

            raw_source_ip = alert_data.get("source_ip")
            pii_out_consented = (
                os.getenv("ZT_NOTIFICATIONS_PII_OUT", "false").lower() == "true"
            )
            shipped_source_ip = (
                raw_source_ip if pii_out_consented else mask_ip_subnet(raw_source_ip)
            )

            es_document = {
                "@timestamp": alert_data["timestamp"],
                "alert_id": alert_data["alert_id"],
                "severity": alert_data["severity"],
                "title": alert_data["title"],
                "message": alert_data["message"],
                "threat_type": alert_data.get("threat_type", "unknown"),
                "source": {
                    "ip": shipped_source_ip,
                    "user": alert_data.get("user"),
                },
                "system": {
                    "hostname": alert_data.get("hostname", "gadnet-router"),
                    "component": "zero-trust-router",
                },
                "details": alert_data.get("details", {}),
                "tags": ["security", "zero-trust", alert_data["severity"]],
            }

            if shipped_source_ip:
                es_document["source"]["ip_address"] = shipped_source_ip

            auth = None
            if es_username and es_password:
                auth = aiohttp.BasicAuth(es_username, es_password)

            index_url = f"{es_url}/{es_index}/_doc"

            connector = make_pinned_aiohttp_connector(pinned)
            async with aiohttp.ClientSession(
                auth=auth, connector=connector
            ) as session, session.post(
                index_url,
                json=es_document,
                headers={"Content-Type": "application/json"},
            ) as response:
                if response.status in [200, 201]:
                    response_data = await response.json()
                    return {
                        "success": True,
                        "index": es_index,
                        "document_id": response_data.get("_id"),
                    }
                error_text = await response.text()
                return {
                    "success": False,
                    "status": response.status,
                    "error": error_text,
                }

        except Exception as e:
            get_module_logger(__name__).error(f"Elasticsearch indexing failed: {e}")
            return {"success": False, "error": str(e)}

    async def _is_duplicate_alert(self, alert_data: dict[str, Any]) -> bool:
        try:
            alert_hash = hashlib.md5(
                f"{alert_data['title']}:{alert_data['severity']}:{alert_data.get('source_ip', '')}".encode(),
                usedforsecurity=False,
            ).hexdigest()

            last_sent = self.alert_cache.get(alert_hash)
            if last_sent and (time.time() - last_sent) < self.alert_rate_limit:
                return True

            self.alert_cache[alert_hash] = time.time()
            return False

        except Exception:
            return False

    async def _track_incident(self, alert_data: dict[str, Any]):
        try:
            incident_id = f"incident_{int(time.time() * 1000)}"

            incident = {
                "incident_id": incident_id,
                "created_at": alert_data["timestamp"],
                "initial_alert": alert_data,
                "status": "open",
                "severity": alert_data["severity"],
                "related_alerts": [alert_data["alert_id"]],
            }

            self.active_incidents[incident_id] = incident

            await db.set(
                f"security_incident:{incident_id}",
                incident,
                expire=86400 * 30,
            )

            get_module_logger(__name__).info(
                f"Security incident created: {incident_id}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to track incident: {e}")

    async def _store_alert(self, alert_data: dict[str, Any]):
        try:
            await db.set(
                f"security_alert:{alert_data['alert_id']}",
                alert_data,
                expire=TTL_AUDIT_LOG,
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to store alert: {e}")

    async def _send_notification_system_alert(self, alert_data: dict[str, Any]):
        try:
            await notification_system.send_notification(
                event_type="alert_dispatched",
                severity=alert_data["severity"],
                title=alert_data["title"],
                message=alert_data["message"],
                source="security_alerting",
                details=alert_data["details"],
                user_id=alert_data.get("user_id"),
                client_ip=alert_data.get("source_ip"),
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to send notification system alert: {e}"
            )

    def _should_alert(self, severity: str, min_severity: str) -> bool:
        severity_levels = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        return severity_levels.get(severity, 0) >= severity_levels.get(min_severity, 2)


security_alerting = SecurityAlertingSystem()
