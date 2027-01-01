#!/usr/bin/env python3

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from ...core.database import db
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.notifications.notification_system import notification_system


class WiFiSecurityMonitor:

    def __init__(self):
        self.monitoring_enabled = True

        self._tasks: list[asyncio.Task] = []

        self.FAILED_AUTH_THRESHOLD = 5
        self.FAILED_AUTH_WINDOW = 300
        self.MAC_SPOOFING_THRESHOLD = 3
        self.CONFIG_CHANGE_ALERT_DELAY = 60

        self.metrics_key_prefix = "wifi_security:metrics"
        self.alerts_key_prefix = "wifi_security:alerts"
        self.events_key_prefix = "wifi_security:events"

        import secrets
        from pathlib import Path

        from ...core.config import _get_system_value

        salt_file = Path(_get_system_value("PII_SALT_PATH", "/var/lib/gadnet/pii_salt"))
        try:
            if salt_file.exists():
                self.pii_salt = salt_file.read_text().strip()
                if len(self.pii_salt) < 32:
                    raise ValueError("Salt too short, regenerating")
            else:
                self.pii_salt = secrets.token_hex(32)
                salt_file.parent.mkdir(parents=True, exist_ok=True)
                salt_file.write_text(self.pii_salt)
                import os

                os.chmod(salt_file, 0o640)
                get_module_logger(__name__).info("Generated new PII hashing salt")
        except Exception as e:
            try:
                if isinstance(e, PermissionError) and salt_file.exists():
                    raise e
                from ...infrastructure.system.privileged import priv_write

                current = getattr(self, "pii_salt", "") or ""
                self.pii_salt = current if len(current) >= 32 else secrets.token_hex(32)
                priv_write(salt_file, self.pii_salt, mode="640", owner="gadnet:gadnet")
                get_module_logger(__name__).info(
                    "Persisted PII hashing salt via privileged wrapper "
                    "(direct write failed: %s)",
                    e,
                )
            except Exception as priv_err:
                get_module_logger(__name__).warning(
                    f"Could not persist PII salt: {e} "
                    f"(privileged retry: {priv_err}). Using instance salt — "
                    f"PII hashes will not survive this restart."
                )
                self.pii_salt = secrets.token_hex(32)

        get_module_logger(__name__).info(
            "WiFi Security Monitor initialized with GDPR-compliant PII hashing"
        )

    async def initialize(self) -> None:
        try:
            get_module_logger(__name__).info("Starting WiFi Security Monitor...")

            self._tasks = [
                asyncio.create_task(
                    self._monitor_failed_auth_patterns(),
                    name="wifi_sec_failed_auth",
                ),
                asyncio.create_task(
                    self._monitor_rate_limit_violations(),
                    name="wifi_sec_ratelimit",
                ),
                asyncio.create_task(
                    self._cleanup_old_metrics(),
                    name="wifi_sec_cleanup",
                ),
            ]

            get_module_logger(__name__).info("✅ WiFi Security Monitor started")

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to initialize WiFi Security Monitor: {e}"
            )

    def _hash_pii(self, pii_data: str) -> str:
        import hashlib

        if not pii_data:
            return "unknown"

        normalized = pii_data.lower().replace(":", "").replace("-", "").replace(".", "")

        salted_data = f"{self.pii_salt}{normalized}".encode()
        hash_digest = hashlib.sha256(salted_data).hexdigest()

        return hash_digest[:12]

    async def record_auth_attempt(
        self,
        mac_address: str,
        success: bool,
        reason: str | None = None,
        ip_address: str | None = None,
    ) -> None:
        try:
            timestamp = datetime.now(UTC).isoformat()

            event_key = f"{self.events_key_prefix}:auth:{mac_address}:{int(datetime.now(UTC).timestamp())}"
            event_data = {
                "mac_address": mac_address,
                "success": success,
                "reason": reason,
                "ip_address": ip_address,
                "timestamp": timestamp,
            }

            await db.set(event_key, event_data, expire=86400)

            if not success:
                failed_key = f"{self.metrics_key_prefix}:failed_auth:{mac_address}"
                failed_count = await db.incr(failed_key)
                await db.expire(failed_key, self.FAILED_AUTH_WINDOW)

                if failed_count >= self.FAILED_AUTH_THRESHOLD:
                    await self._alert_failed_auth_threshold(
                        mac_address, failed_count, ip_address
                    )

            if ip_address:
                await self._check_mac_spoofing(mac_address, ip_address)

        except Exception as e:
            get_module_logger(__name__).error(f"Error recording auth attempt: {e}")

    async def _alert_failed_auth_threshold(
        self, mac_address: str, failed_count: int, ip_address: str | None
    ) -> None:
        try:
            alert_key = f"{self.alerts_key_prefix}:failed_auth:{mac_address}"
            existing_alert = await db.get(alert_key)

            if existing_alert:
                return

            mac_hash = self._hash_pii(mac_address)
            ip_hash = self._hash_pii(ip_address) if ip_address else "unknown"

            await audit_logger.log_security_event(
                event_type="wifi_failed_auth_threshold_exceeded",
                details={
                    "mac_address_hash": mac_hash,
                    "ip_address_hash": ip_hash,
                    "failed_count": failed_count,
                    "threshold": self.FAILED_AUTH_THRESHOLD,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "note": "PII hashed for GDPR compliance",
                },
                severity="high",
            )

            await notification_system.send_security_alert(
                alert_id="wifi_attack",
                title="WiFi: Multiple Failed Authentication Attempts",
                message=f"Device (hash: {mac_hash}) has failed authentication {failed_count} times in the last 5 minutes.\n"
                f"IP hash: {ip_hash}\n"
                f"This may indicate an attack or misconfigured device.\n"
                f"Note: Full MAC/IP not logged for GDPR compliance",
                severity="high",
                source="wifi_security_monitor",
                details={
                    "mac_address_hash": mac_hash,
                    "ip_address_hash": ip_hash,
                    "failed_count": failed_count,
                    "gdpr_compliant": True,
                },
            )

            await db.set(
                alert_key, {"sent_at": datetime.now(UTC).isoformat()}, expire=3600
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error sending failed auth alert: {e}")

    async def record_client_cannot_authenticate(
        self,
        mac_address: str,
        assoc_count: int,
        interface: str | None = None,
    ) -> None:
        try:
            alert_key = f"{self.alerts_key_prefix}:cannot_auth:{mac_address}"
            if await db.get(alert_key):
                return

            mac_hash = self._hash_pii(mac_address)

            await audit_logger.log_security_event(
                event_type="wifi_ap_client_cannot_authenticate",
                details={
                    "mac_address_hash": mac_hash,
                    "assoc_count": assoc_count,
                    "interface": interface,
                    "likely_cause": (
                        "AP advertises a security mode the radio cannot serve "
                        "(e.g. WPA3-SAE on a FullMAC AP); clients associate then "
                        "disassociate with no key handshake"
                    ),
                    "timestamp": datetime.now(UTC).isoformat(),
                    "note": "PII hashed for GDPR compliance",
                },
                severity="medium",
            )

            await notification_system.send_security_alert(
                alert_id="wifi_attack",
                title="WiFi: Clients associate but cannot authenticate",
                message=(
                    f"Device (hash: {mac_hash}) associated {assoc_count} times "
                    "without ever completing the WPA handshake.\n"
                    "This usually means the WiFi security mode is not supported by "
                    "the router's radio (e.g. WPA3 on the built-in adapter).\n"
                    "Check WiFi settings / WIFI_WPA3_SAE_AP_ENABLED."
                ),
                severity="medium",
                source="wifi_security_monitor",
                details={
                    "mac_address_hash": mac_hash,
                    "assoc_count": assoc_count,
                    "interface": interface,
                    "gdpr_compliant": True,
                },
            )

            await db.set(
                alert_key, {"sent_at": datetime.now(UTC).isoformat()}, expire=3600
            )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error sending cannot-authenticate alert: {e}"
            )

    async def _check_mac_spoofing(self, mac_address: str, ip_address: str) -> None:
        try:
            mac_hash = self._hash_pii(mac_address)
            ip_history_key = f"{self.metrics_key_prefix}:ip_history:{mac_hash}"
            ip_history = await db.get(ip_history_key) or []

            ip_hash = self._hash_pii(ip_address)

            existing_ip_hashes = [entry.get("ip_hash") for entry in ip_history]
            if ip_hash not in existing_ip_hashes:
                ip_history.append(
                    {
                        "ip_hash": ip_hash,
                        "timestamp": datetime.now(UTC).isoformat(),
                    }
                )

                ip_history = ip_history[-10:]

                await db.set(ip_history_key, ip_history, expire=86400)

            recent_ips = [
                entry
                for entry in ip_history
                if datetime.fromisoformat(entry["timestamp"])
                > datetime.now(UTC) - timedelta(hours=1)
            ]

            unique_recent_ips = len(set(entry.get("ip_hash") for entry in recent_ips))

            if unique_recent_ips >= self.MAC_SPOOFING_THRESHOLD:
                await self._alert_potential_mac_spoofing(mac_address, recent_ips)

        except Exception as e:
            get_module_logger(__name__).error(f"Error checking MAC spoofing: {e}")

    async def _alert_potential_mac_spoofing(
        self, mac_address: str, ip_history: list[dict]
    ) -> None:
        try:
            alert_key = f"{self.alerts_key_prefix}:mac_spoofing:{mac_address}"
            existing_alert = await db.get(alert_key)

            if existing_alert:
                return

            ip_hashes = [
                self._hash_pii(entry["ip"]) if entry.get("ip") else entry.get("ip_hash")
                for entry in ip_history
            ]
            ip_hashes = [str(h) for h in ip_hashes if h]
            ips = ip_hashes

            mac_hash = self._hash_pii(mac_address)

            await audit_logger.log_security_event(
                event_type="wifi_potential_mac_spoofing",
                details={
                    "mac_address_hash": mac_hash,
                    "ip_address_hashes": ip_hashes,
                    "count": len(ips),
                    "timestamp": datetime.now(UTC).isoformat(),
                    "note": "PII hashed for GDPR compliance",
                },
                severity="high",
            )

            await notification_system.send_security_alert(
                alert_id="wifi_attack",
                title="WiFi: Potential MAC Spoofing Detected",
                message=f"Device (hash: {mac_hash}) has used {len(ips)} different IP addresses in the last hour.\n"
                f"IP hashes: {', '.join(ip_hashes)}\n"
                f"This may indicate MAC address spoofing or DHCP issues.\n"
                f"Note: Full MAC/IPs not logged for GDPR compliance",
                severity="high",
                source="wifi_security_monitor",
                details={
                    "mac_address_hash": mac_hash,
                    "ip_address_hashes": ip_hashes,
                    "gdpr_compliant": True,
                },
            )

            await db.set(
                alert_key, {"sent_at": datetime.now(UTC).isoformat()}, expire=7200
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error alerting MAC spoofing: {e}")

    async def get_security_metrics(self, hours: int = 24) -> dict[str, Any]:
        try:
            _ = datetime.now(UTC) - timedelta(
                hours=hours
            )

            total_failed_auth = await db.count_keys(
                f"{self.metrics_key_prefix}:failed_auth:*", user_context=None
            )

            blocked_count = await db.count_keys(
                "captive_portal:blocked:*", user_context=None
            )

            config_changes = (
                await db.get(f"{self.metrics_key_prefix}:config_changes:count") or 0
            )

            rate_limit_violations = await db.count_keys(
                f"{self.metrics_key_prefix}:rate_limit_violations:*", user_context=None
            )

            active_sessions = await db.smembers("active_sessions")
            active_count = len(active_sessions) if active_sessions else 0

            pending_count = await db.count_keys(
                "captive_portal:pending:*", user_context=None
            )

            metrics = {
                "time_period_hours": hours,
                "failed_auth_attempts": total_failed_auth,
                "blocked_devices": blocked_count,
                "config_changes": config_changes,
                "rate_limit_violations": rate_limit_violations,
                "active_sessions": active_count,
                "pending_devices": pending_count,
                "timestamp": datetime.now(UTC).isoformat(),
            }

            return metrics

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting security metrics: {e}")
            return {}

    async def get_recent_security_events(self, limit: int = 50) -> list[dict[str, Any]]:
        try:
            events: list[dict[str, Any]] = []

            async def _collect(pattern: str, event_type: str) -> None:
                keys = await db.keys(pattern, user_context=None)
                if not keys:
                    return
                sliced = sorted(keys, reverse=True)[:limit]
                for event in await db.mget(sliced):
                    if event:
                        event["event_type"] = event_type
                        events.append(event)

            await _collect(f"{self.events_key_prefix}:auth:*", "authentication")
            await _collect(f"{self.events_key_prefix}:config_change:*", "config_change")
            await _collect(
                f"{self.events_key_prefix}:rate_limit:*", "rate_limit_violation"
            )

            events.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

            return events[:limit]

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting recent events: {e}")
            return []

    async def _monitor_failed_auth_patterns(self) -> None:
        try:
            while self.monitoring_enabled:
                await asyncio.sleep(60)

        except asyncio.CancelledError:
            get_module_logger(__name__).info("Failed auth pattern monitoring stopped")
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error in failed auth pattern monitoring: {e}"
            )

    async def _monitor_rate_limit_violations(self) -> None:
        try:
            while self.monitoring_enabled:
                await asyncio.sleep(300)

        except asyncio.CancelledError:
            get_module_logger(__name__).info("Rate limit monitoring stopped")
        except Exception as e:
            get_module_logger(__name__).error(f"Error in rate limit monitoring: {e}")

    async def _cleanup_old_metrics(self) -> None:
        try:
            while self.monitoring_enabled:
                await asyncio.sleep(3600)

                _ = datetime.now(UTC) - timedelta(
                    days=7
                )

        except asyncio.CancelledError:
            get_module_logger(__name__).info("Metrics cleanup stopped")
        except Exception as e:
            get_module_logger(__name__).error(f"Error in metrics cleanup: {e}")

    async def shutdown(self) -> None:
        try:
            get_module_logger(__name__).info("Shutting down WiFi Security Monitor...")
            self.monitoring_enabled = False
            for task in self._tasks:
                task.cancel()
            if self._tasks:
                await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks = []
            get_module_logger(__name__).info("✅ WiFi Security Monitor stopped")
        except Exception as e:
            get_module_logger(__name__).error(f"Error shutting down monitor: {e}")


wifi_security_monitor = WiFiSecurityMonitor()
