#!/usr/bin/env python3

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum

from ..core.database import db
from ..core.db_utils.constants import TTL_DEVICE_BINDING
from ..core.db_utils.persist_throttle import PersistThrottle
from ..infrastructure.logging.logger_factory import get_module_logger

CONFIDENCE_EXACT_MATCH = 1.0
CONFIDENCE_HIGH = 0.8
CONFIDENCE_MEDIUM = 0.6
CONFIDENCE_LOW = 0.4
CONFIDENCE_MISMATCH = 0.2

STEPUP_AUTH_THRESHOLD = 0.5

MAX_FINGERPRINTS_PER_CERT = 5

PREFIX_FINGERPRINT = "device_fp"
PREFIX_HISTORY = "device_fp_history"

_FP_PERSIST_INTERVAL_DEFAULT_SEC = 300
_fp_persist_throttle = PersistThrottle()


def _fp_persist_interval_sec() -> int:
    try:
        from ..core.config import _get_system_value

        return int(
            _get_system_value(
                "DEVICE_FP_PERSIST_INTERVAL_SEC",
                str(_FP_PERSIST_INTERVAL_DEFAULT_SEC),
            )
        )
    except Exception:  # noqa: BLE001
        return _FP_PERSIST_INTERVAL_DEFAULT_SEC


HEADER_DISPLAY_HINT = "x-gadnet-display"
HEADER_TIMEZONE_HINT = "x-gadnet-tz"

FP_SCHEMA_LEGACY = 1
FP_SCHEMA_CLIENT_HINTS = 2

_LEGACY_DISPLAY_SENTINEL = "unknown"
_LEGACY_TIMEZONE_SENTINEL = 0

_TZ_OFFSET_MIN = -720
_TZ_OFFSET_MAX = 840


def _display_value(display_class: "DisplayClass | str | None") -> str | None:
    if display_class is None:
        return None
    value = (
        display_class.value
        if isinstance(display_class, DisplayClass)
        else str(display_class)
    )
    return None if value in ("", _LEGACY_DISPLAY_SENTINEL) else value


def _fp_client_hints_enabled() -> bool:
    try:
        from ..core.config import _get_system_value

        return str(
            _get_system_value("DEVICE_FP_CLIENT_HINTS_ENABLED", "true")
        ).strip().lower() in ("true", "1", "yes")
    except Exception:  # noqa: BLE001
        return True


class DisplayClass(str, Enum):

    SMALL = "small"
    MEDIUM = "medium"
    LARGE = "large"
    XLARGE = "xlarge"
    UNKNOWN = "unknown"


class FingerprintVerifyResult(str, Enum):

    MATCH = "match"
    PARTIAL_MATCH = "partial_match"
    MISMATCH = "mismatch"
    NEW_DEVICE = "new_device"
    ERROR = "error"


@dataclass
class FingerprintFactors:

    ua_family: str = "unknown"

    display_class: "DisplayClass | str | None" = None

    timezone_offset: int | None = None

    lang_primary: str = "unknown"

    encoding_hash: str | None = None

    tls_fingerprint: str | None = None

    tls_fingerprint_ja4: str | None = None

    @classmethod
    def from_request_headers(cls, headers: dict) -> "FingerprintFactors":
        ua = headers.get("user-agent", "")
        ua_family = cls._extract_ua_family(ua)

        accept_lang = headers.get("accept-language", "")
        lang_primary = cls._extract_primary_language(accept_lang)

        accept_encoding = headers.get("accept-encoding", "")
        encoding_hash = None
        if accept_encoding:
            encoding_hash = hashlib.sha256(accept_encoding.encode()).hexdigest()[:16]

        display_class = None
        timezone_offset = None
        if _fp_client_hints_enabled():
            display_class = cls._parse_display_hint(headers.get(HEADER_DISPLAY_HINT))
            timezone_offset = cls._parse_timezone_hint(
                headers.get(HEADER_TIMEZONE_HINT)
            )

        return cls(
            ua_family=ua_family,
            display_class=display_class,
            timezone_offset=timezone_offset,
            lang_primary=lang_primary,
            encoding_hash=encoding_hash,
        )

    @staticmethod
    def _parse_display_hint(raw: str | None) -> "DisplayClass | None":
        if not raw:
            return None
        try:
            value = DisplayClass(raw.strip().lower())
        except ValueError:
            return None
        return None if value is DisplayClass.UNKNOWN else value

    @staticmethod
    def _parse_timezone_hint(raw: str | None) -> int | None:
        if not raw:
            return None
        try:
            offset = int(raw.strip())
        except (TypeError, ValueError):
            return None
        if not _TZ_OFFSET_MIN <= offset <= _TZ_OFFSET_MAX:
            return None
        return offset

    @staticmethod
    def _extract_ua_family(user_agent: str) -> str:
        if not user_agent:
            return "unknown"

        ua_lower = user_agent.lower()

        browser = "unknown"
        if "edg/" in ua_lower or "edge/" in ua_lower:
            browser = "Edge"
        elif "chrome" in ua_lower and "chromium" not in ua_lower:
            browser = "Chrome"
        elif "firefox" in ua_lower:
            browser = "Firefox"
        elif "safari" in ua_lower and "chrome" not in ua_lower:
            browser = "Safari"
        elif "opera" in ua_lower or "opr/" in ua_lower:
            browser = "Opera"

        os_name = "unknown"
        if "windows" in ua_lower:
            os_name = "Windows"
        elif "macintosh" in ua_lower or "mac os" in ua_lower:
            os_name = "macOS"
        elif "iphone" in ua_lower or "ipad" in ua_lower:
            os_name = "iOS"
        elif "android" in ua_lower:
            os_name = "Android"
        elif "linux" in ua_lower:
            os_name = "Linux"

        return f"{browser}/{os_name}"

    @staticmethod
    def _extract_primary_language(accept_language: str) -> str:
        if not accept_language:
            return "unknown"

        match = re.match(r"^([a-zA-Z]{2})", accept_language)
        if match:
            return match.group(1).lower()

        return "unknown"


@dataclass
class DeviceFingerprint:

    fingerprint_hash: str

    device_uuid: str

    ua_family_hash: str
    display_class: str | None
    timezone_offset: int | None
    lang_primary: str
    encoding_hash: str | None = None

    first_seen: datetime = field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = field(default_factory=lambda: datetime.now(UTC))
    hit_count: int = 1

    confidence_score: float = 1.0

    schema_version: int = FP_SCHEMA_LEGACY

    def to_dict(self) -> dict:
        return {
            "fingerprint_hash": self.fingerprint_hash,
            "device_uuid": self.device_uuid,
            "ua_family_hash": self.ua_family_hash,
            "display_class": self.display_class,
            "timezone_offset": self.timezone_offset,
            "lang_primary": self.lang_primary,
            "encoding_hash": self.encoding_hash,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "hit_count": self.hit_count,
            "confidence_score": self.confidence_score,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "DeviceFingerprint":
        schema_version = int(data.get("schema_version") or FP_SCHEMA_LEGACY)

        display_class = data.get("display_class")
        timezone_offset = data.get("timezone_offset")
        if schema_version < FP_SCHEMA_CLIENT_HINTS:
            if display_class in (None, "", DisplayClass.UNKNOWN.value):
                display_class = None
            timezone_offset = None

        return cls(
            fingerprint_hash=data["fingerprint_hash"],
            device_uuid=data.get("device_uuid")
            or data.get("cert_serial", ""),
            ua_family_hash=data.get("ua_family_hash", ""),
            display_class=display_class,
            timezone_offset=timezone_offset,
            lang_primary=data.get("lang_primary", "unknown"),
            encoding_hash=data.get("encoding_hash"),
            first_seen=datetime.fromisoformat(data["first_seen"]),
            last_seen=datetime.fromisoformat(data["last_seen"]),
            hit_count=data.get("hit_count", 1),
            confidence_score=data.get("confidence_score", 1.0),
            schema_version=schema_version,
        )


@dataclass
class FingerprintChange:

    old_fingerprint_hash: str | None
    new_fingerprint_hash: str
    changed_factors: list[str]
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    client_ip: str | None = None
    action_taken: str = "none"

    def to_dict(self) -> dict:
        return {
            "old_fingerprint_hash": self.old_fingerprint_hash,
            "new_fingerprint_hash": self.new_fingerprint_hash,
            "changed_factors": self.changed_factors,
            "timestamp": self.timestamp.isoformat(),
            "client_ip": self.client_ip,
            "action_taken": self.action_taken,
        }


class DeviceFingerprintManager:

    def __init__(self):
        self._logger = get_module_logger(__name__)

    def _generate_fingerprint_hash(self, factors: FingerprintFactors) -> str:
        ua_hash = hashlib.sha256(factors.ua_family.encode()).hexdigest()[:16]

        display = _display_value(factors.display_class) or _LEGACY_DISPLAY_SENTINEL
        timezone = (
            factors.timezone_offset
            if factors.timezone_offset is not None
            else _LEGACY_TIMEZONE_SENTINEL
        )

        combined = f"{ua_hash}:" f"{display}:" f"{timezone}:" f"{factors.lang_primary}"

        if factors.encoding_hash:
            combined += f":{factors.encoding_hash}"

        return hashlib.sha256(combined.encode()).hexdigest()[:32]

    async def register_fingerprint(
        self,
        device_uuid: str,
        factors: FingerprintFactors,
        client_ip: str | None = None,
        certificate_serial: str | None = None,
    ) -> DeviceFingerprint:
        fingerprint_hash = self._generate_fingerprint_hash(factors)
        ua_hash = hashlib.sha256(factors.ua_family.encode()).hexdigest()[:16]

        fingerprint = DeviceFingerprint(
            fingerprint_hash=fingerprint_hash,
            device_uuid=device_uuid,
            ua_family_hash=ua_hash,
            display_class=_display_value(factors.display_class),
            timezone_offset=factors.timezone_offset,
            lang_primary=factors.lang_primary,
            encoding_hash=factors.encoding_hash,
            schema_version=FP_SCHEMA_CLIENT_HINTS,
        )

        key_uuid = f"{PREFIX_FINGERPRINT}:device:{device_uuid}"
        await db.set(key_uuid, fingerprint.to_dict(), expire=TTL_DEVICE_BINDING)

        if certificate_serial:
            key_cert = f"{PREFIX_FINGERPRINT}:{certificate_serial}"
            await db.set(key_cert, fingerprint.to_dict(), expire=TTL_DEVICE_BINDING)

        self._logger.info(
            f"DEVICE-FP: Registered fingerprint for device:{device_uuid[:8]}... "
            f"cert:{certificate_serial[:16] if certificate_serial else 'none'}... hash:{fingerprint_hash[:8]}... ua:{factors.ua_family}"
        )

        await self._record_change(
            identifier=device_uuid,
            old_hash=None,
            new_hash=fingerprint_hash,
            changed_factors=["initial_registration"],
            client_ip=client_ip,
        )

        return fingerprint

    async def verify_fingerprint(
        self,
        device_uuid: str,
        factors: FingerprintFactors,
        client_ip: str | None = None,
        certificate_serial: str | None = None,
    ) -> tuple[FingerprintVerifyResult, float]:
        stored_data = None
        key_used = None

        key_uuid = f"{PREFIX_FINGERPRINT}:device:{device_uuid}"
        stored_data = await db.get(key_uuid)
        if stored_data:
            key_used = key_uuid

        if not stored_data and certificate_serial:
            key_cert = f"{PREFIX_FINGERPRINT}:{certificate_serial}"
            stored_data = await db.get(key_cert)
            if stored_data:
                key_used = key_cert

        try:
            if not stored_data:
                self._logger.debug(
                    f"DEVICE-FP: No fingerprint for device:{device_uuid[:8]}... "
                    f"cert:{certificate_serial[:16] if certificate_serial else 'none'}..."
                )
                return (FingerprintVerifyResult.NEW_DEVICE, 0.0)

            stored = DeviceFingerprint.from_dict(stored_data)
            current_hash = self._generate_fingerprint_hash(
                self._effective_factors(stored, factors)
            )

            if current_hash == stored.fingerprint_hash:
                stored.last_seen = datetime.now(UTC)
                stored.hit_count += 1
                await db.set(
                    key_used,
                    stored.to_dict(),
                    expire=TTL_DEVICE_BINDING,
                    durable=_fp_persist_throttle.should_persist(
                        key_used, _fp_persist_interval_sec()
                    ),
                )

                self._logger.debug(
                    f"DEVICE-FP: Exact match for device:{device_uuid[:8] if device_uuid else 'none'}..."
                )
                return (FingerprintVerifyResult.MATCH, CONFIDENCE_EXACT_MATCH)

            confidence, changed_factors = self._calculate_confidence(stored, factors)

            if confidence >= CONFIDENCE_HIGH:
                result = FingerprintVerifyResult.PARTIAL_MATCH
                self._logger.info(
                    f"DEVICE-FP: Partial match for device:{device_uuid[:8] if device_uuid else 'none'}... "
                    f"confidence:{confidence:.2f} changed:{changed_factors}"
                )
            else:
                result = FingerprintVerifyResult.MISMATCH
                self._logger.warning(
                    f"DEVICE-FP: Mismatch for device:{device_uuid[:8] if device_uuid else 'none'}... "
                    f"confidence:{confidence:.2f} changed:{changed_factors}"
                )

            if changed_factors:
                await self._record_change(
                    identifier=device_uuid,
                    old_hash=stored.fingerprint_hash,
                    new_hash=current_hash,
                    changed_factors=changed_factors,
                    client_ip=client_ip,
                    action_taken=(
                        "stepup_auth" if confidence < STEPUP_AUTH_THRESHOLD else "none"
                    ),
                )

            if result == FingerprintVerifyResult.PARTIAL_MATCH:
                await self._learn_missing_factors(
                    stored, factors, key_used, certificate_serial
                )

            return (result, confidence)

        except Exception as e:
            self._logger.error(f"DEVICE-FP: Verification error: {e}", exc_info=True)
            return (FingerprintVerifyResult.ERROR, 0.0)

    @staticmethod
    def _effective_factors(
        stored: DeviceFingerprint, current: FingerprintFactors
    ) -> FingerprintFactors:
        if current.display_class is not None and current.timezone_offset is not None:
            return current

        return FingerprintFactors(
            ua_family=current.ua_family,
            display_class=(
                current.display_class
                if current.display_class is not None
                else stored.display_class
            ),
            timezone_offset=(
                current.timezone_offset
                if current.timezone_offset is not None
                else stored.timezone_offset
            ),
            lang_primary=current.lang_primary,
            encoding_hash=current.encoding_hash,
            tls_fingerprint=current.tls_fingerprint,
            tls_fingerprint_ja4=current.tls_fingerprint_ja4,
        )

    async def _learn_missing_factors(
        self,
        stored: DeviceFingerprint,
        current: FingerprintFactors,
        key_used: str | None,
        certificate_serial: str | None,
    ) -> bool:
        if not key_used or not _fp_client_hints_enabled():
            return False

        current_display = _display_value(current.display_class)
        learned: list[str] = []

        if stored.display_class is None and current_display is not None:
            stored.display_class = current_display
            learned.append("display_class")

        if stored.timezone_offset is None and current.timezone_offset is not None:
            stored.timezone_offset = current.timezone_offset
            learned.append("timezone")

        if not learned:
            return False

        stored.schema_version = FP_SCHEMA_CLIENT_HINTS
        stored.fingerprint_hash = self._generate_fingerprint_hash(
            FingerprintFactors(
                ua_family=current.ua_family,
                display_class=stored.display_class,
                timezone_offset=stored.timezone_offset,
                lang_primary=stored.lang_primary,
                encoding_hash=stored.encoding_hash,
            )
        )

        keys = {key_used}
        if certificate_serial:
            keys.add(f"{PREFIX_FINGERPRINT}:{certificate_serial}")
        payload = stored.to_dict()
        for key in keys:
            await db.set(
                key,
                payload,
                expire=TTL_DEVICE_BINDING,
                durable=True,
            )

        self._logger.info(
            f"DEVICE-FP: Learned {learned} for device:{stored.device_uuid[:8]}... "
            f"(schema v{FP_SCHEMA_LEGACY} -> v{FP_SCHEMA_CLIENT_HINTS})"
        )
        return True

    def _calculate_confidence(
        self, stored: DeviceFingerprint, current: FingerprintFactors
    ) -> tuple[float, list[str]]:
        changed_factors = []
        total_weight = 0.0
        matched_weight = 0.0

        weights = {
            "ua_family": 0.30,
            "display_class": 0.15,
            "timezone": 0.25,
            "language": 0.20,
            "encoding": 0.10,
        }

        total_weight += weights["ua_family"]
        current_ua_hash = hashlib.sha256(current.ua_family.encode()).hexdigest()[:16]
        if current_ua_hash == stored.ua_family_hash:
            matched_weight += weights["ua_family"]
        else:
            changed_factors.append("ua_family")

        current_display = _display_value(current.display_class)
        if current_display is not None and stored.display_class is not None:
            total_weight += weights["display_class"]
            if current_display == stored.display_class:
                matched_weight += weights["display_class"]
            else:
                changed_factors.append("display_class")

        if current.timezone_offset is not None and stored.timezone_offset is not None:
            total_weight += weights["timezone"]
            tz_diff = abs(current.timezone_offset - stored.timezone_offset)
            if tz_diff <= 60:
                matched_weight += weights["timezone"]
            elif tz_diff <= 120:
                matched_weight += weights["timezone"] * 0.5
                changed_factors.append("timezone_partial")
            else:
                changed_factors.append("timezone")

        total_weight += weights["language"]
        if current.lang_primary == stored.lang_primary:
            matched_weight += weights["language"]
        else:
            changed_factors.append("language")

        if stored.encoding_hash and current.encoding_hash:
            total_weight += weights["encoding"]
            if current.encoding_hash == stored.encoding_hash:
                matched_weight += weights["encoding"]
            else:
                changed_factors.append("encoding")

        confidence = (
            round(matched_weight / total_weight, 4) if total_weight > 0 else 0.0
        )
        return (confidence, changed_factors)

    async def get_fingerprint(
        self, device_uuid: str, certificate_serial: str | None = None
    ) -> DeviceFingerprint | None:
        data = await db.get(f"{PREFIX_FINGERPRINT}:device:{device_uuid}")

        if not data and certificate_serial:
            data = await db.get(f"{PREFIX_FINGERPRINT}:{certificate_serial}")

        if data:
            return DeviceFingerprint.from_dict(data)
        return None

    async def requires_stepup_auth(
        self, device_uuid: str, factors: FingerprintFactors
    ) -> bool:
        result, confidence = await self.verify_fingerprint(device_uuid, factors)

        if result == FingerprintVerifyResult.NEW_DEVICE:
            return False

        if result == FingerprintVerifyResult.MATCH:
            return False

        return confidence < STEPUP_AUTH_THRESHOLD

    async def _record_change(
        self,
        identifier: str,
        old_hash: str | None,
        new_hash: str,
        changed_factors: list[str],
        client_ip: str | None = None,
        action_taken: str = "none",
    ):
        key = f"{PREFIX_HISTORY}:{identifier}"

        change = FingerprintChange(
            old_fingerprint_hash=old_hash,
            new_fingerprint_hash=new_hash,
            changed_factors=changed_factors,
            client_ip=client_ip,
            action_taken=action_taken,
        )

        history = await db.get(key) or []

        history.append(change.to_dict())

        if len(history) > 50:
            history = history[-50:]

        await db.set(key, history, expire=TTL_DEVICE_BINDING)


device_fingerprint_manager = DeviceFingerprintManager()
