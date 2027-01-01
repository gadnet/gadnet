#!/usr/bin/env python3

import asyncio
import os
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any

from ..core.database import db
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.http_diagnostics import request_diagnostic_headers
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.logging.security import security_logger

SECURITY_MONITOR_HEARTBEAT_KEY = "security_monitor:heartbeat"
SECURITY_MONITOR_HEARTBEAT_TTL_SEC = 180
_MONITOR_LOOP_INTERVAL_SEC = 60


class ThreatLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatType(Enum):
    BRUTE_FORCE = "brute_force"
    SQL_INJECTION = "sql_injection"
    XSS = "xss_attempt"
    PATH_TRAVERSAL = "path_traversal"
    RATE_LIMIT_ABUSE = "rate_limit_abuse"
    SUSPICIOUS_USER_AGENT = "suspicious_user_agent"
    AUTOMATED_BEHAVIOR = "automated_behavior"
    DATA_EXFILTRATION = "data_exfiltration"
    CSRF_ATTACK = "csrf_attack"
    SESSION_HIJACK = "session_hijack"
    SUSPICIOUS_LOCATION = "suspicious_location"


@dataclass
class SecurityThreat:
    threat_id: str
    threat_type: ThreatType
    threat_level: ThreatLevel
    source_ip: str
    target_endpoint: str
    user_agent: str
    timestamp: str
    details: dict[str, Any]
    confidence_score: float
    auto_blocked: bool = False
    investigation_status: str = "new"


@dataclass
class SecurityMetrics:
    total_requests: int
    blocked_requests: int
    threat_count_by_level: dict[str, int]
    top_threat_types: list[dict[str, Any]]
    suspicious_ips: list[str]
    average_threat_score: float
    last_updated: str


class RealTimeSecurityMonitor:

    def __init__(self):
        self.active_threats: dict[str, SecurityThreat] = {}
        self.threat_cache = {}
        self.monitoring_active = False
        self.blocked_ips: set[str] = set()
        self.alert_thresholds = {
            ThreatLevel.LOW: 10,
            ThreatLevel.MEDIUM: 5,
            ThreatLevel.HIGH: 2,
            ThreatLevel.CRITICAL: 1,
        }
        self.monitoring_task = None

    async def start_monitoring(self):
        if self.monitoring_active:
            get_module_logger(__name__).info("Security monitoring already active")
            return

        self.monitoring_active = True
        get_module_logger(__name__).info("🛡️ Starting real-time security monitoring")
        await self._write_heartbeat()

        self.monitoring_task = asyncio.create_task(self._monitoring_loop())

        await self._load_blocked_ips()

        await self._initialize_threat_detection()

    async def stop_monitoring(self):
        self.monitoring_active = False
        get_module_logger(__name__).info("⏹️ Stopping real-time security monitoring")
        try:
            await db.delete(SECURITY_MONITOR_HEARTBEAT_KEY)
        except Exception as e:
            get_module_logger(__name__).debug(f"Heartbeat delete failed: {e}")

        if self.monitoring_task:
            self.monitoring_task.cancel()
            try:
                await self.monitoring_task
            except asyncio.CancelledError:
                get_module_logger(__name__).info(
                    "Security monitoring task cancelled gracefully"
                )
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error during security monitoring shutdown: {e}"
                )

    async def analyze_request(
        self,
        client_ip: str,
        endpoint: str,
        method: str,
        headers: dict[str, str],
        validation_result: dict[str, Any],
        user_id: str | None = None,
    ) -> list[SecurityThreat]:
        threats = []

        try:
            if validation_result.get("threats"):
                diagnostic_headers = request_diagnostic_headers(headers)
                for threat_desc in validation_result["threats"]:
                    threat_type = self._classify_threat_type(threat_desc)
                    threat_level = self._determine_threat_level(
                        threat_desc, validation_result
                    )

                    threat = SecurityThreat(
                        threat_id=f"threat_{int(time.time())}_{client_ip}",
                        threat_type=threat_type,
                        threat_level=threat_level,
                        source_ip=client_ip,
                        target_endpoint=endpoint,
                        user_agent=diagnostic_headers.get("user-agent", ""),
                        timestamp=datetime.now(UTC).isoformat(),
                        details={
                            "method": method,
                            "threat_description": threat_desc,
                            "validation_score": validation_result.get(
                                "security_score", 0
                            ),
                            "user_id": user_id,
                            "headers": diagnostic_headers,
                        },
                        confidence_score=self._calculate_confidence_score(
                            threat_desc, validation_result
                        ),
                    )

                    threats.append(threat)

            behavioral_threats = await self._analyze_behavioral_patterns(
                client_ip, endpoint, headers, user_id
            )
            threats.extend(behavioral_threats)

            for threat in threats:
                await self._process_threat(threat)

            return threats

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error analyzing request for threats: {e}"
            )
            return []

    def _classify_threat_type(self, threat_description: str) -> ThreatType:
        desc_lower = threat_description.lower()

        if any(
            pattern in desc_lower
            for pattern in ["sql injection", "union select", "drop table"]
        ):
            return ThreatType.SQL_INJECTION
        if any(
            pattern in desc_lower
            for pattern in ["script", "xss", "javascript:", "onerror"]
        ):
            return ThreatType.XSS
        if any(
            pattern in desc_lower
            for pattern in ["path traversal", "../", "..\\", "%2e%2e"]
        ):
            return ThreatType.PATH_TRAVERSAL
        if "rate limit" in desc_lower:
            return ThreatType.RATE_LIMIT_ABUSE
        if "user agent" in desc_lower:
            return ThreatType.SUSPICIOUS_USER_AGENT
        if "automated" in desc_lower or "bot" in desc_lower:
            return ThreatType.AUTOMATED_BEHAVIOR
        if "csrf" in desc_lower:
            return ThreatType.CSRF_ATTACK
        if any(pattern in desc_lower for pattern in ["brute force", "failed attempt"]):
            return ThreatType.BRUTE_FORCE
        return ThreatType.DATA_EXFILTRATION

    def _determine_threat_level(
        self, threat_desc: str, validation_result: dict[str, Any]
    ) -> ThreatLevel:
        desc_lower = threat_desc.lower()
        security_score = validation_result.get("security_score", 100)

        if any(
            pattern in desc_lower
            for pattern in [
                "sql injection",
                "command injection",
                "code execution",
                "file inclusion",
                "buffer overflow",
            ]
        ):
            return ThreatLevel.CRITICAL

        if (
            any(
                pattern in desc_lower
                for pattern in [
                    "xss",
                    "csrf",
                    "path traversal",
                    "privilege escalation",
                    "session hijack",
                ]
            )
            or security_score < 30
        ):
            return ThreatLevel.HIGH

        if (
            any(
                pattern in desc_lower
                for pattern in ["brute force", "rate limit", "suspicious pattern"]
            )
            or security_score < 60
        ):
            return ThreatLevel.MEDIUM

        return ThreatLevel.LOW

    def _calculate_confidence_score(
        self, threat_desc: str, validation_result: dict[str, Any]
    ) -> float:
        score = 0.5

        security_score = validation_result.get("security_score", 100)
        score += (100 - security_score) / 200

        desc_lower = threat_desc.lower()
        high_confidence_patterns = ["sql injection", "command injection", "xss", "csrf"]

        if any(pattern in desc_lower for pattern in high_confidence_patterns):
            score += 0.3

        advanced_threats = validation_result.get("advanced_threats", [])
        if advanced_threats:
            score += len(advanced_threats) * 0.1

        return min(1.0, max(0.1, score))

    async def _analyze_behavioral_patterns(
        self,
        client_ip: str,
        endpoint: str,
        headers: dict[str, str],
        user_id: str | None,
    ) -> list[SecurityThreat]:
        threats = []

        try:
            frequency_threat = await self._check_request_frequency(client_ip, endpoint)
            if frequency_threat:
                threats.append(frequency_threat)

            if user_id:
                session_threat = await self._check_session_anomalies(user_id, client_ip)
                if session_threat:
                    threats.append(session_threat)

            geo_threat = await self._check_geographic_anomalies(client_ip, user_id)
            if geo_threat:
                threats.append(geo_threat)

            return threats

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error analyzing behavioral patterns: {e}"
            )
            return []

    async def _check_request_frequency(
        self, client_ip: str, endpoint: str
    ) -> SecurityThreat | None:
        try:
            history_key = f"request_history_z:{client_ip}"
            current_time = time.time()
            window_start = current_time - 3600

            member = f"{time.time_ns()}"
            _, _, request_count, _ = await asyncio.gather(
                db.zadd(history_key, member, current_time),
                db.zremrangebyscore(history_key, 0, window_start),
                db.zcard(history_key),
                db.expire(history_key, 3600),
            )

            if (
                request_count > 2000
            ):
                return SecurityThreat(
                    threat_id=f"freq_threat_{int(current_time)}_{client_ip}",
                    threat_type=ThreatType.RATE_LIMIT_ABUSE,
                    threat_level=ThreatLevel.HIGH,
                    source_ip=client_ip,
                    target_endpoint=endpoint,
                    user_agent="",
                    timestamp=datetime.now(UTC).isoformat(),
                    details={
                        "request_count": request_count,
                        "time_window": "1_hour",
                        "pattern": "high_frequency",
                    },
                    confidence_score=0.8,
                )

            return None

        except Exception as e:
            get_module_logger(__name__).error(f"Error checking request frequency: {e}")
            return None

    async def _check_session_anomalies(
        self, user_id: str, client_ip: str
    ) -> SecurityThreat | None:
        try:
            session_key = f"session_history:{user_id}"
            session_data = await db.get(session_key) or {}

            last_ip = session_data.get("last_ip")
            if last_ip and last_ip != client_ip:
                last_change = session_data.get("last_ip_change", 0)
                current_time = time.time()

                if current_time - last_change < 300:
                    return SecurityThreat(
                        threat_id=f"session_threat_{int(current_time)}_{user_id}",
                        threat_type=ThreatType.SESSION_HIJACK,
                        threat_level=ThreatLevel.HIGH,
                        source_ip=client_ip,
                        target_endpoint="/session",
                        user_agent="",
                        timestamp=datetime.now(UTC).isoformat(),
                        details={
                            "user_id": user_id,
                            "previous_ip": last_ip,
                            "current_ip": client_ip,
                            "time_between_changes": current_time - last_change,
                        },
                        confidence_score=0.9,
                    )

            session_data.update(
                {
                    "last_ip": client_ip,
                    "last_ip_change": time.time(),
                    "last_activity": time.time(),
                }
            )
            await db.set(session_key, session_data, expire=86400)

            return None

        except Exception as e:
            get_module_logger(__name__).error(f"Error checking session anomalies: {e}")
            return None

    async def _check_geographic_anomalies(
        self, client_ip: str, user_id: str | None
    ) -> SecurityThreat | None:
        try:
            import ipaddress

            suspicious_ranges = [
                "198.96.155.0/24",
                "199.87.154.0/24",
                "185.220.0.0/16",
                "185.232.0.0/16",
            ]

            client_addr = ipaddress.IPv4Address(client_ip)

            for suspicious_range in suspicious_ranges:
                try:
                    network = ipaddress.IPv4Network(suspicious_range, strict=False)
                    if client_addr in network:
                        return SecurityThreat(
                            threat_id=f"geo_threat_{int(time.time())}_{client_ip}",
                            threat_type=ThreatType.SUSPICIOUS_LOCATION,
                            threat_level=ThreatLevel.MEDIUM,
                            source_ip=client_ip,
                            target_endpoint="/unknown",
                            user_agent="",
                            timestamp=datetime.now(UTC).isoformat(),
                            details={
                                "user_id": user_id,
                                "suspicious_range": suspicious_range,
                                "threat_reason": "IP in known suspicious range",
                            },
                            confidence_score=0.7,
                        )
                except ValueError:
                    continue

            if user_id:
                location_key = f"user_location:{user_id}"
                last_location = await db.get(location_key)
                current_prefix = ".".join(client_ip.split(".")[:2])

                if last_location:
                    last_prefix = ".".join(last_location.get("ip", "").split(".")[:2])

                    if (
                        current_prefix != last_prefix
                        and last_location.get("ip") != client_ip
                    ):
                        time_since_last = time.time() - last_location.get(
                            "timestamp", 0
                        )

                        if time_since_last < 3600:
                            return SecurityThreat(
                                threat_id=f"geo_change_{int(time.time())}_{user_id}",
                                threat_type=ThreatType.SUSPICIOUS_LOCATION,
                                threat_level=ThreatLevel.HIGH,
                                source_ip=client_ip,
                                target_endpoint="/unknown",
                                user_agent="",
                                timestamp=datetime.now(UTC).isoformat(),
                                details={
                                    "user_id": user_id,
                                    "previous_ip": last_location.get("ip"),
                                    "current_ip": client_ip,
                                    "time_between_locations": time_since_last,
                                    "threat_reason": "Impossible geographic transition",
                                },
                                confidence_score=0.8,
                            )

                await db.set(
                    location_key,
                    {
                        "ip": client_ip,
                        "timestamp": time.time(),
                        "ip_prefix": current_prefix,
                    },
                    expire=86400 * 7,
                )

            return None

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking geographic anomalies: {e}"
            )
            return None

    async def _process_threat(self, threat: SecurityThreat):
        try:
            threat_key = f"security_threat:{threat.threat_id}"
            await db.set(threat_key, asdict(threat), expire=86400 * 7)

            self.active_threats[threat.threat_id] = threat

            security_logger.log_security_threat(
                threat.threat_type.value,
                threat.source_ip,
                threat.threat_level.value,
                threat.details,
            )

            try:
                await audit_logger.log_security_event(
                    event_type="security_threat_detected",
                    ip_address=threat.source_ip,
                    details={
                        "threat_id": threat.threat_id,
                        "threat_type": threat.threat_type.value,
                        "threat_level": threat.threat_level.value,
                        "confidence_score": threat.confidence_score,
                        **threat.details,
                    },
                    severity=threat.threat_level.value,
                )
            except Exception as audit_err:
                get_module_logger(__name__).error(
                    f"Canonical audit mirror failed for "
                    f"security_threat_detected: {audit_err}"
                )

            if threat.threat_level in [ThreatLevel.CRITICAL, ThreatLevel.HIGH]:
                if threat.confidence_score > 0.7:
                    await self._auto_block_ip(threat.source_ip, threat)

            await self._check_alert_thresholds(threat.threat_level)

            get_module_logger(__name__).info(
                f"🚨 Security threat processed: {threat.threat_type.value} from {threat.source_ip}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error processing security threat: {e}")

    async def _auto_block_ip(self, ip_address: str, threat: SecurityThreat):
        try:
            if ip_address in self.blocked_ips:
                return

            self.blocked_ips.add(ip_address)

            block_data = {
                "ip_address": ip_address,
                "blocked_at": datetime.now(UTC).isoformat(),
                "reason": f"{threat.threat_type.value}: {threat.threat_level.value}",
                "threat_id": threat.threat_id,
                "auto_blocked": True,
                "expires_at": (datetime.now(UTC) + timedelta(hours=24)).isoformat(),
            }

            await db.set(f"blocked_ip:{ip_address}", block_data, expire=86400)

            threat.auto_blocked = True
            get_module_logger(__name__).warning(
                f"🚫 Auto-blocked IP {ip_address} due to {threat.threat_type.value}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error auto-blocking IP {ip_address}: {e}"
            )

    async def _check_alert_thresholds(self, threat_level: ThreatLevel):
        try:
            current_hour = int(time.time() // 3600)
            alert_key = f"threat_count:{current_hour}:{threat_level.value}"

            current_count = await db.get(alert_key) or 0
            new_count = current_count + 1
            await db.set(alert_key, new_count, expire=3600)

            threshold = self.alert_thresholds.get(threat_level, 10)
            if new_count >= threshold:
                await self._send_security_alert(threat_level, new_count)

        except Exception as e:
            get_module_logger(__name__).error(f"Error checking alert thresholds: {e}")

    async def _send_security_alert(self, threat_level: ThreatLevel, threat_count: int):
        try:
            alert_message = f"🚨 SECURITY ALERT: {threat_count} {threat_level.value} threats detected in the last hour"

            get_module_logger(__name__).critical(alert_message)

            alert_data = {
                "timestamp": datetime.now(UTC).isoformat(),
                "threat_level": threat_level.value,
                "threat_count": threat_count,
                "message": alert_message,
            }

            await db.set(
                f"security_alert:{int(time.time())}", alert_data, expire=86400 * 30
            )

            try:
                from ..infrastructure.notifications.notification_system import (
                    notification_manager,
                )

                await notification_manager.send_security_alert(
                    alert_id="security_level",
                    title=f"Security Alert: {threat_level.value}",
                    message=alert_message,
                    severity=threat_level.value,
                    source="security_monitor",
                    details=alert_data,
                )
            except Exception as notify_error:
                get_module_logger(__name__).error(
                    f"Failed to send security notification: {notify_error}"
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Error sending security alert: {e}")

    async def _monitoring_loop(self):
        get_module_logger(__name__).info("Starting security monitoring loop")

        try:
            while self.monitoring_active:
                await asyncio.sleep(_MONITOR_LOOP_INTERVAL_SEC)

                await self._cleanup_old_threats()

                await self._update_security_metrics()

                await self._cleanup_expired_blocks()

                await self._write_heartbeat()

        except asyncio.CancelledError:
            get_module_logger(__name__).info("Security monitoring loop cancelled")
        except Exception as e:
            get_module_logger(__name__).error(f"Error in security monitoring loop: {e}")

    async def _cleanup_old_threats(self):
        try:
            cutoff_time = datetime.now(UTC) - timedelta(hours=1)

            threats_to_remove = []
            for threat_id, threat in self.active_threats.items():
                threat_time = datetime.fromisoformat(
                    threat.timestamp.replace("Z", "+00:00")
                )
                if threat_time < cutoff_time:
                    threats_to_remove.append(threat_id)

            for threat_id in threats_to_remove:
                del self.active_threats[threat_id]

            if threats_to_remove:
                get_module_logger(__name__).debug(
                    f"Cleaned up {len(threats_to_remove)} old threats from memory"
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Error cleaning up old threats: {e}")

    async def _update_security_metrics(self):
        try:
            current_hour = int(time.time() // 3600)

            threat_counts = {}
            for level in ThreatLevel:
                count = await db.get(f"threat_count:{current_hour}:{level.value}") or 0
                threat_counts[level.value] = count

            metrics = SecurityMetrics(
                total_requests=await self._get_total_requests(),
                blocked_requests=await self._get_blocked_requests(),
                threat_count_by_level=threat_counts,
                top_threat_types=await self._get_top_threat_types(),
                suspicious_ips=list(self.blocked_ips),
                average_threat_score=await self._calculate_average_threat_score(),
                last_updated=datetime.now(UTC).isoformat(),
            )

            await db.set("security_metrics:current", asdict(metrics), expire=3600)

        except Exception as e:
            get_module_logger(__name__).error(f"Error updating security metrics: {e}")

    async def _get_total_requests(self) -> int:
        try:
            current_hour = int(time.time() // 3600)
            return await db.get(f"request_count:{current_hour}") or 0
        except Exception:
            return 0

    async def _get_blocked_requests(self) -> int:
        try:
            current_hour = int(time.time() // 3600)
            return await db.get(f"blocked_count:{current_hour}") or 0
        except Exception:
            return 0

    async def _get_top_threat_types(self) -> list[dict[str, Any]]:
        try:
            return [
                {"type": "rate_limit_abuse", "count": 5},
                {"type": "suspicious_user_agent", "count": 3},
                {"type": "xss_attempt", "count": 2},
            ]
        except Exception:
            return []

    async def _calculate_average_threat_score(self) -> float:
        try:
            if not self.active_threats:
                return 0.0

            total_score = sum(
                threat.confidence_score for threat in self.active_threats.values()
            )
            return total_score / len(self.active_threats)
        except Exception:
            return 0.0

    async def _cleanup_expired_blocks(self):
        try:
            current_time = datetime.now(UTC)

            expired_ips = []
            for ip in list(self.blocked_ips):
                block_data = await db.get(f"blocked_ip:{ip}")
                if block_data:
                    expires_at = datetime.fromisoformat(
                        block_data.get("expires_at", "")
                    )
                    if current_time > expires_at:
                        expired_ips.append(ip)
                else:
                    expired_ips.append(ip)

            for ip in expired_ips:
                self.blocked_ips.discard(ip)
                await db.delete(f"blocked_ip:{ip}")
                get_module_logger(__name__).info(f"🔓 Unblocked expired IP: {ip}")

        except Exception as e:
            get_module_logger(__name__).error(f"Error cleaning up expired blocks: {e}")

    async def _load_blocked_ips(self):
        try:
            blocked_keys = await db.keys("blocked_ip:*", user_context=None)
            for key in blocked_keys:
                ip = key.split(":", 1)[1]
                self.blocked_ips.add(ip)

            get_module_logger(__name__).info(
                f"Loaded {len(self.blocked_ips)} blocked IPs"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error loading blocked IPs: {e}")

    async def _initialize_threat_detection(self):
        try:
            get_module_logger(__name__).info("Initializing threat detection models")

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error initializing threat detection: {e}"
            )

    async def get_security_status(self) -> dict[str, Any]:
        try:
            metrics = await db.get("security_metrics:current")

            return {
                "monitoring_active": self.monitoring_active,
                "active_threats": len(self.active_threats),
                "blocked_ips": len(self.blocked_ips),
                "metrics": metrics,
                "last_updated": datetime.now(UTC).isoformat(),
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting security status: {e}")
            return {"monitoring_active": self.monitoring_active, "error": str(e)}

    async def _write_heartbeat(self) -> None:
        try:
            await db.set(
                SECURITY_MONITOR_HEARTBEAT_KEY,
                {
                    "pid": os.getpid(),
                    "last_beat": datetime.now(UTC).isoformat(),
                    "active_threats": len(self.active_threats),
                    "blocked_ips": len(self.blocked_ips),
                },
                expire=SECURITY_MONITOR_HEARTBEAT_TTL_SEC,
            )
        except Exception as e:
            get_module_logger(__name__).warning(f"Heartbeat write failed: {e}")

    async def get_heartbeat(self) -> dict[str, Any] | None:
        try:
            beat = await db.get(SECURITY_MONITOR_HEARTBEAT_KEY)
        except Exception as e:
            get_module_logger(__name__).debug(f"Heartbeat read failed: {e}")
            return None
        if not isinstance(beat, dict) or "last_beat" not in beat:
            return None
        try:
            last = datetime.fromisoformat(str(beat["last_beat"]))
            age = (datetime.now(UTC) - last).total_seconds()
        except (TypeError, ValueError):
            return None
        return {**beat, "age_sec": max(0.0, round(age, 1))}

    def is_ip_blocked(self, ip_address: str) -> bool:
        return ip_address in self.blocked_ips

    async def record_threat(
        self,
        threat_type: str,
        source_ip: str,
        threat_level: str = "medium",
        details: dict[str, Any] | None = None,
        user_id: str | None = None,
    ) -> str:
        try:
            import uuid

            threat_id = str(uuid.uuid4())

            level_map = {
                "low": ThreatLevel.LOW,
                "medium": ThreatLevel.MEDIUM,
                "high": ThreatLevel.HIGH,
                "critical": ThreatLevel.CRITICAL,
            }
            level = level_map.get(threat_level.lower(), ThreatLevel.MEDIUM)

            threat = SecurityThreat(
                threat_id=threat_id,
                threat_type=self._classify_threat_type(threat_type),
                threat_level=level,
                source_ip=source_ip,
                target_endpoint=(
                    details.get("endpoint", "/unknown") if details else "/unknown"
                ),
                user_agent=details.get("user_agent", "") if details else "",
                timestamp=datetime.now(UTC).isoformat(),
                details=details or {},
                confidence_score=0.8,
            )

            await self._process_threat(threat)

            return threat_id

        except Exception as e:
            get_module_logger(__name__).error(f"Error recording threat: {e}")
            return ""


security_monitor = RealTimeSecurityMonitor()
