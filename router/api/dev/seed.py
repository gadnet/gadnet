from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import secrets
import uuid as _uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any

from api.core.config import IS_DEVELOPMENT
from api.core.database import db
from api.core.database_keys import DatabaseKeys

logger = logging.getLogger(__name__)

SENTINEL_KEY = "dev:seed:applied:v3"
MOCK_ADMIN_USERNAME = "windows-test-admin"

_MOCK_DEVICES_BLUEPRINT: list[dict[str, Any]] = [
    {
        "mac_address": "02:de:01:00:00:01",
        "hostname": "[DEV] Laptop-Anna",
        "zone": "trusted",
        "ip_offset": 1,
        "device_type": "laptop",
        "vendor": "Lenovo",
    },
    {
        "mac_address": "02:de:01:00:00:02",
        "hostname": "[DEV] Phone-Marek",
        "zone": "trusted",
        "ip_offset": 2,
        "device_type": "phone",
        "vendor": "Samsung",
    },
    {
        "mac_address": "02:de:01:00:00:03",
        "hostname": "[DEV] Desktop-Office",
        "zone": "trusted",
        "ip_offset": 3,
        "device_type": "desktop",
        "vendor": "Dell",
    },
    {
        "mac_address": "02:de:01:00:00:09",
        "hostname": "[DEV] MacBook-Kasia",
        "zone": "trusted",
        "ip_offset": 4,
        "device_type": "laptop",
        "vendor": "Apple",
    },
    {
        "mac_address": "02:de:01:00:00:0a",
        "hostname": "[DEV] iPad-Family",
        "zone": "trusted",
        "ip_offset": 5,
        "device_type": "tablet",
        "vendor": "Apple",
    },
    {
        "mac_address": "02:de:01:00:00:0b",
        "hostname": "[DEV] NAS-Synology",
        "zone": "trusted",
        "ip_offset": 6,
        "device_type": "server",
        "vendor": "Synology",
    },
    {
        "mac_address": "02:de:01:00:00:04",
        "hostname": "[DEV] Smart-TV",
        "zone": "iot",
        "ip_offset": 1,
        "device_type": "iot",
        "vendor": "LG",
    },
    {
        "mac_address": "02:de:01:00:00:05",
        "hostname": "[DEV] Thermostat",
        "zone": "iot",
        "ip_offset": 2,
        "device_type": "iot",
        "vendor": "Netatmo",
    },
    {
        "mac_address": "02:de:01:00:00:08",
        "hostname": "[DEV] IP-Camera",
        "zone": "iot",
        "ip_offset": 3,
        "device_type": "iot",
        "vendor": "Hikvision",
    },
    {
        "mac_address": "02:de:01:00:00:0c",
        "hostname": "[DEV] Chromecast",
        "zone": "iot",
        "ip_offset": 4,
        "device_type": "iot",
        "vendor": "Google",
    },
    {
        "mac_address": "02:de:01:00:00:0d",
        "hostname": "[DEV] HomePod",
        "zone": "iot",
        "ip_offset": 5,
        "device_type": "iot",
        "vendor": "Apple",
    },
    {
        "mac_address": "02:de:01:00:00:0e",
        "hostname": "[DEV] Robot-Vacuum",
        "zone": "iot",
        "ip_offset": 6,
        "device_type": "iot",
        "vendor": "Roborock",
    },
    {
        "mac_address": "02:de:01:00:00:06",
        "hostname": "[DEV] Guest-Phone",
        "zone": "guest",
        "ip_offset": 1,
        "device_type": "phone",
        "vendor": "Xiaomi",
    },
    {
        "mac_address": "02:de:01:00:00:0f",
        "hostname": "[DEV] Guest-iPhone",
        "zone": "guest",
        "ip_offset": 2,
        "device_type": "phone",
        "vendor": "Apple",
    },
    {
        "mac_address": "02:de:01:00:00:10",
        "hostname": "[DEV] Guest-Laptop",
        "zone": "guest",
        "ip_offset": 3,
        "device_type": "laptop",
        "vendor": "HP",
    },
    {
        "mac_address": "02:de:01:00:00:11",
        "hostname": "[DEV] Guest-Tablet",
        "zone": "guest",
        "ip_offset": 4,
        "device_type": "tablet",
        "vendor": "Lenovo",
    },
    {
        "mac_address": "02:de:01:00:00:12",
        "hostname": "[DEV] Guest-Android",
        "zone": "guest",
        "ip_offset": 5,
        "device_type": "phone",
        "vendor": "OnePlus",
    },
    {
        "mac_address": "02:de:01:00:00:13",
        "hostname": "[DEV] Guest-Watch",
        "zone": "guest",
        "ip_offset": 6,
        "device_type": "wearable",
        "vendor": "Garmin",
    },
    {
        "mac_address": "02:de:01:00:00:07",
        "hostname": "[DEV] Isolated-Laptop",
        "zone": "isolation",
        "ip_offset": 1,
        "device_type": "laptop",
        "vendor": "Acer",
    },
    {
        "mac_address": "02:de:01:00:00:14",
        "hostname": "[DEV] Unknown-Device",
        "zone": "isolation",
        "ip_offset": 2,
        "device_type": "unknown",
        "vendor": "Unknown",
    },
    {
        "mac_address": "02:de:01:00:00:15",
        "hostname": "[DEV] Quarantine-Phone",
        "zone": "isolation",
        "ip_offset": 3,
        "device_type": "phone",
        "vendor": "Oppo",
    },
    {
        "mac_address": "02:de:01:00:00:16",
        "hostname": "[DEV] Pending-IoT",
        "zone": "isolation",
        "ip_offset": 4,
        "device_type": "iot",
        "vendor": "Tuya",
    },
    {
        "mac_address": "02:de:01:00:00:17",
        "hostname": "[DEV] Untrusted-Bridge",
        "zone": "isolation",
        "ip_offset": 5,
        "device_type": "network",
        "vendor": "TP-Link",
    },
    {
        "mac_address": "02:de:01:00:00:18",
        "hostname": "[DEV] Suspicious-Cam",
        "zone": "isolation",
        "ip_offset": 6,
        "device_type": "iot",
        "vendor": "Generic",
    },
]

_ZONE_OCTET_SHIFT = {"trusted": 0, "iot": 10, "guest": 20, "isolation": 30}

_mock_devices_cache: list[dict[str, Any]] | None = None


def _derive_zone_ip(zone: str, offset: int) -> str:
    from api.core.config import get_config

    base = ipaddress.IPv4Network(get_config().network.ROUTER_SUBNET, strict=False)
    shift = _ZONE_OCTET_SHIFT.get(zone, 0)
    addr_int = int(base.network_address) + (shift << 8) + 10 + offset
    return str(ipaddress.IPv4Address(addr_int))


def get_mock_devices() -> list[dict[str, Any]]:
    global _mock_devices_cache
    if _mock_devices_cache is None:
        _mock_devices_cache = [
            {
                "mac_address": d["mac_address"],
                "hostname": d["hostname"],
                "ip_address": _derive_zone_ip(d["zone"], d["ip_offset"]),
                "zone": d["zone"],
                "device_type": d["device_type"],
                "vendor": d["vendor"],
            }
            for d in _MOCK_DEVICES_BLUEPRINT
        ]
    return _mock_devices_cache


MOCK_USERS: list[dict[str, Any]] = [
    {
        "username": MOCK_ADMIN_USERNAME,
        "full_name": "[DEV] Windows Test Admin",
        "email": "admin@dev.local",
        "roles": ["admin"],
    },
    {
        "username": "dev-viewer",
        "full_name": "[DEV] Read-Only Viewer",
        "email": "viewer@dev.local",
        "roles": ["viewer"],
    },
    {
        "username": "dev-operator",
        "full_name": "[DEV] Network Operator",
        "email": "op@dev.local",
        "roles": ["operator"],
    },
]

_AUDIT_TEMPLATES: list[tuple[str, str, int | None, str]] = [
    ("admin_login_success", "low", 0, "WebAuthn login for {user} from {ip}"),
    ("admin_login_success", "low", 0, "WebAuthn login for {user} from {ip}"),
    ("device_authorized", "medium", 0, "Authorized {device_mac} to zone trusted"),
    ("device_blocked", "high", 0, "Blocked rogue device {device_mac}"),
    (
        "zone_membership_changed",
        "medium",
        0,
        "Moved {device_mac} from isolation to trusted",
    ),
    ("firewall_rule_added", "medium", 0, "Added DROP rule for {device_mac} -> wan"),
    ("dns_query_blocked", "low", None, "RPZ-blocked ads-tracker.test for {device_mac}"),
    ("config_change", "medium", 0, "Updated DNS upstream resolver list"),
    ("certificate_issued", "low", 0, "Issued device cert for {device_mac}"),
    ("session_terminated", "low", 0, "Terminated session for {user}"),
    ("admin_login_failed", "high", None, "Wrong PIN for username 'guest' from {ip}"),
    ("rate_limit_exceeded", "medium", None, "429 on /admin/api/devices from {ip}"),
    (
        "smart_home_discovered",
        "low",
        None,
        "Discovered service _airplay._tcp on {device_mac}",
    ),
    ("firewall_rule_removed", "low", 0, "Removed stale DROP rule for {device_mac}"),
    ("certificate_revoked", "medium", 0, "Revoked device cert for {device_mac}"),
    (
        "pqc_handshake_failure",
        "high",
        None,
        "Client {ip} downgraded to classical X25519 (no hybrid offer)",
    ),
    ("mdns_block", "low", None, "MDNS_FILTER dropped query from {device_mac}"),
    (
        "webauthn_registration_success",
        "medium",
        0,
        "Registered passkey for {user} (cross-platform)",
    ),
]


_MOCK_ZONES_BLUEPRINT: list[dict[str, Any]] = [
    {
        "zone_id": "trusted",
        "zone_name": "Trusted",
        "zone_type": "trusted",
        "vlan_id": 10,
        "qos_priority": 5,
        "internet_access": True,
    },
    {
        "zone_id": "iot",
        "zone_name": "IoT",
        "zone_type": "iot",
        "vlan_id": 20,
        "qos_priority": 2,
        "internet_access": True,
    },
    {
        "zone_id": "guest",
        "zone_name": "Guest",
        "zone_type": "guest",
        "vlan_id": 30,
        "qos_priority": 1,
        "internet_access": True,
    },
    {
        "zone_id": "isolation",
        "zone_name": "Isolation",
        "zone_type": "isolation",
        "vlan_id": 40,
        "qos_priority": 0,
        "internet_access": False,
    },
]


MOCK_WIFI_NETWORKS: list[dict[str, Any]] = [
    {
        "id": "trusted",
        "ssid": "GADNET-Trusted",
        "channel": 36,
        "security_mode": "wpa3",
        "hidden": False,
        "band": "5GHz",
        "zone_id": "trusted",
    },
    {
        "id": "guest",
        "ssid": "GADNET-Guest",
        "channel": 6,
        "security_mode": "wpa2",
        "hidden": False,
        "band": "2.4GHz",
        "zone_id": "guest",
    },
]


MOCK_PQC_HANDSHAKE_SAMPLES: list[dict[str, Any]] = [
    *[
        {
            "group": "X25519MLKEM768",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "hybrid_pqc": True,
            "pq_leaf_served": False,
            "seconds_ago": 600 * (i + 1),
        }
        for i in range(14)
    ],
    {
        "group": "SecP256r1MLKEM768",
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "hybrid_pqc": True,
        "pq_leaf_served": False,
        "seconds_ago": 3600,
    },
    {
        "group": "SecP256r1MLKEM768",
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_128_GCM_SHA256",
        "hybrid_pqc": True,
        "pq_leaf_served": True,
        "seconds_ago": 7200,
    },
    *[
        {
            "group": "x25519",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_128_GCM_SHA256",
            "hybrid_pqc": False,
            "pq_leaf_served": False,
            "seconds_ago": 1800 * (i + 1),
        }
        for i in range(2)
    ],
    *[
        {
            "group": "secp384r1",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "hybrid_pqc": False,
            "pq_leaf_served": False,
            "seconds_ago": 9000 * (i + 1),
        }
        for i in range(2)
    ],
]


def get_mock_zones() -> list[dict[str, Any]]:
    from api.core.config import get_config

    base = ipaddress.IPv4Network(get_config().network.ROUTER_SUBNET, strict=False)
    base_int = int(base.network_address)
    out: list[dict[str, Any]] = []
    for blueprint in _MOCK_ZONES_BLUEPRINT:
        shift = _ZONE_OCTET_SHIFT.get(blueprint["zone_id"], 0)
        zone_net_int = base_int + (shift << 8)
        zone_subnet = f"{ipaddress.IPv4Address(zone_net_int)}/24"
        gateway_int = zone_net_int + 1
        dhcp_start = zone_net_int + 100
        dhcp_end = zone_net_int + 200
        out.append(
            {
                **blueprint,
                "subnet": zone_subnet,
                "default_gateway": str(ipaddress.IPv4Address(gateway_int)),
                "dhcp_range_start": str(ipaddress.IPv4Address(dhcp_start)),
                "dhcp_range_end": str(ipaddress.IPv4Address(dhcp_end)),
                "bridge_name": f"br-{blueprint['zone_id']}",
                "interface_name": f"eth0.{blueprint['vlan_id']}",
            }
        )
    return out


async def seed_dev_data() -> dict[str, int]:
    if not _seed_is_enabled():
        logger.debug("DEV-SEED: not enabled (not dev or GADNET_TEST_MOCK_ADMIN unset)")
        return {}

    if await db.get(SENTINEL_KEY):
        logger.info(
            "DEV-SEED: sentinel %s set; skipping "
            "(DEL it in redis-cli to force fresh seed)",
            SENTINEL_KEY,
        )
        return {}

    logger.info("DEV-SEED: starting (first dev launch)")
    counts = {
        "users": await _safe_seed("users", _seed_users),
        "zones": await _safe_seed("zones", _seed_zones),
        "devices": await _safe_seed("devices", _seed_devices),
        "credentials": await _safe_seed("credentials", _seed_webauthn_credentials),
        "sessions": await _safe_seed("sessions", _seed_sessions),
        "audit_events": await _safe_seed("audit", _seed_audit_events),
        "connection_rules": await _safe_seed("conn_rules", _seed_connection_rules),
        "smart_home": await _safe_seed("smart_home", _seed_smart_home),
        "dns_filter": await _safe_seed("dns_filter", _seed_dns_filter),
        "certificates": await _safe_seed("certificates", _seed_certificates),
        "wifi": await _safe_seed("wifi", _seed_wifi_status),
        "recovery": await _safe_seed("recovery", _seed_recovery_status),
        "pqc_handshakes": await _safe_seed("pqc", _seed_pqc_handshakes),
        "traffic_destinations": await _safe_seed("traffic", _seed_traffic_destinations),
    }
    await db.set(SENTINEL_KEY, "1")
    logger.info("DEV-SEED: applied %d entities total: %s", sum(counts.values()), counts)
    return counts


def _seed_is_enabled() -> bool:
    return IS_DEVELOPMENT and os.environ.get("GADNET_TEST_MOCK_ADMIN") == "1"


def mock_data_enabled() -> bool:
    return _seed_is_enabled() and os.environ.get("GADNET_DEV_MOCK_DATA", "1") != "0"


async def _safe_seed(name: str, fn: Callable[[], Awaitable[int]]) -> int:
    try:
        n = await fn()
        logger.info("DEV-SEED[%s]: %d entities", name, n)
        return n
    except Exception as e:
        logger.warning("DEV-SEED[%s]: FAILED -- %s", name, e, exc_info=True)
        return 0


def _stable_uuid(seed: str) -> str:
    return str(_uuid.uuid5(_uuid.NAMESPACE_DNS, f"gadnet.dev.{seed}"))


async def _seed_users() -> int:
    from api.auth.models import User

    written = 0
    for user_data in MOCK_USERS:
        stable_uuid = _stable_uuid(user_data["username"])
        user = User(
            uuid=stable_uuid,
            username=user_data["username"],
            full_name=user_data["full_name"],
            email=user_data["email"],
            hashed_password="$argon2id$dev-mock-not-usable",
            roles=user_data["roles"],
            is_active=True,
        )
        await db.set(
            DatabaseKeys.user_key_by_uuid(stable_uuid),
            user.model_dump(mode="json"),
        )
        await db.set(
            DatabaseKeys.username_index_key(user_data["username"]), stable_uuid
        )
        await db.set(DatabaseKeys.email_index_key(user_data["email"]), stable_uuid)
        if "admin" in user_data["roles"]:
            await db.set("system:admin_configured", "1")
        written += 1
    return written


async def _seed_devices() -> int:
    from api.devices import device_manager

    written = 0
    for d in get_mock_devices():
        payload = {
            **d,
            "authorized_by": MOCK_ADMIN_USERNAME,
            "duration_hours": 24 * 30,
        }
        result = await device_manager.register_device(payload)
        if result.get("success"):
            written += 1
        else:
            logger.warning(
                "DEV-SEED[devices]: %s -- %s",
                d["mac_address"],
                result.get("message"),
            )
    return written


async def _seed_webauthn_credentials() -> int:
    from api.auth.models import WebAuthnCredential

    admin_uuid = _stable_uuid(MOCK_ADMIN_USERNAME)
    creds_blueprint: list[dict[str, Any]] = [
        {
            "name": "[DEV] Windows Hello",
            "device_type": "platform",
            "transports": ["internal"],
            "attachment": "platform",
        },
        {
            "name": "[DEV] Mock YubiKey 5C",
            "device_type": "yubikey",
            "transports": ["usb", "nfc"],
            "attachment": "cross-platform",
        },
    ]
    creds: list[dict[str, Any]] = []
    for i, blueprint in enumerate(creds_blueprint, start=1):
        cred_id = f"dev-mock-cred-{i:02d}-{secrets.token_urlsafe(16)}"
        cred = WebAuthnCredential(
            credential_id=cred_id,
            public_key=(
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + secrets.token_urlsafe(64)
            ),
            user_id=admin_uuid,
            name=blueprint["name"],
            device_name=blueprint["name"],
            device_type=blueprint["device_type"],
            transports=blueprint["transports"],
            sign_count=0,
            algorithm=-7,
            is_primary=(i == 1),
            authenticator_attachment=blueprint["attachment"],
        )
        creds.append(cred.to_dict())
        await db.set(f"webauthn_credential:{cred_id}", cred.to_dict())

    await db.set(f"user_webauthn_creds:{admin_uuid}", creds)
    await db.set(f"user_webauthn_creds:{MOCK_ADMIN_USERNAME}", creds)
    await db.set(f"webauthn_user_index:{MOCK_ADMIN_USERNAME}", admin_uuid)
    return len(creds)


async def _seed_sessions() -> int:
    from api.auth.session.manager import SessionInfo, SessionStatus

    now = datetime.now(UTC)
    devices = get_mock_devices()
    written = 0

    for i, user_data in enumerate(MOCK_USERS[:3]):
        device = devices[i % len(devices)]
        session_id = f"sess_devseed{i:02d}_{secrets.token_hex(8)}"
        session = SessionInfo(
            session_id=session_id,
            user_id=user_data["username"],
            device_fingerprint=hashlib.sha256(
                device["mac_address"].encode()
            ).hexdigest(),
            ip_address=device["ip_address"],
            user_agent=(
                f"[DEV] Mozilla/5.0 ({device['vendor']} {device['device_type']})"
            ),
            created_at=(now - timedelta(minutes=15 + i * 7)).isoformat(),
            last_activity=(now - timedelta(minutes=1 + i)).isoformat(),
            expires_at=(now + timedelta(hours=8)).isoformat(),
            status=SessionStatus.ACTIVE,
            access_token_hash=f"dev-mock-access-{secrets.token_hex(16)}",
            refresh_token_hash=f"dev-mock-refresh-{secrets.token_hex(16)}",
            session_salt=secrets.token_hex(16),
            device_name=device["hostname"],
            is_mobile=(device["device_type"] == "phone"),
        )
        data = asdict(session)
        data["status"] = (
            session.status.value
            if hasattr(session.status, "value")
            else str(session.status)
        )
        await db.set(f"session:{session_id}", data)
        written += 1

    for i, user_data in enumerate(MOCK_USERS[:2]):
        device = devices[(i + 3) % len(devices)]
        session_id = f"sess_devseed_expired{i:02d}_{secrets.token_hex(8)}"
        session = SessionInfo(
            session_id=session_id,
            user_id=user_data["username"],
            device_fingerprint=hashlib.sha256(
                device["mac_address"].encode()
            ).hexdigest(),
            ip_address=device["ip_address"],
            user_agent=(
                f"[DEV] Mozilla/5.0 ({device['vendor']} {device['device_type']})"
            ),
            created_at=(now - timedelta(hours=10 + i)).isoformat(),
            last_activity=(now - timedelta(hours=2 + i)).isoformat(),
            expires_at=(now - timedelta(hours=1 + i)).isoformat(),
            status=SessionStatus.EXPIRED,
            access_token_hash=f"dev-mock-access-{secrets.token_hex(16)}",
            refresh_token_hash=f"dev-mock-refresh-{secrets.token_hex(16)}",
            session_salt=secrets.token_hex(16),
            device_name=device["hostname"],
            is_mobile=(device["device_type"] == "phone"),
        )
        data = asdict(session)
        data["status"] = (
            session.status.value
            if hasattr(session.status, "value")
            else str(session.status)
        )
        await db.set(f"session:{session_id}", data)
        written += 1
    return written


async def _seed_audit_events() -> int:
    from api.infrastructure.logging.audit_logger import audit_logger

    devices = get_mock_devices()
    written = 0
    for i in range(200):
        event_type, severity, user_idx, detail_template = _AUDIT_TEMPLATES[
            i % len(_AUDIT_TEMPLATES)
        ]
        user = MOCK_USERS[user_idx]["username"] if user_idx is not None else "anonymous"
        device = devices[i % len(devices)]
        ip = device["ip_address"]
        detail = detail_template.format(
            user=user, device_mac=device["mac_address"], ip=ip
        )
        await audit_logger.log_security_event(
            event_type=event_type,
            username=user,
            ip_address=ip,
            details={
                "message": detail,
                "device_mac": device["mac_address"],
                "device_hostname": device["hostname"],
                "_dev_seed": True,
            },
            severity=severity,
            user_agent=f"[DEV] {device['vendor']}",
        )
        written += 1
    return written


async def _seed_connection_rules() -> int:
    from api.network.ui.network_map import ConnectionRule, ConnectionType, Protocol

    devices = get_mock_devices()
    if len(devices) < 2:
        return 0

    variants = [
        (ConnectionType.ALLOW_COMMUNICATION, [443], True, False),
        (ConnectionType.BLOCK_COMMUNICATION, [], True, False),
        (ConnectionType.LOG_ONLY, [631, 9100], True, False),
        (ConnectionType.QUARANTINE, [], True, True),
        (ConnectionType.SEE_NETWORK, [], True, False),
        (ConnectionType.ALLOW_COMMUNICATION, [22], False, False),
    ]
    written = 0
    now = datetime.now(UTC)
    for i, src in enumerate(devices):
        rule_id = f"dev-mock-rule-{i:02d}"
        dst = devices[(i + 1) % len(devices)]
        rule_type, ports, enforced, unresolved = variants[i % len(variants)]
        try:
            rule = ConnectionRule(
                rule_id=rule_id,
                from_device=src["mac_address"],
                to_device=dst["mac_address"],
                rule_type=rule_type,
                ports=ports,
                protocols=[Protocol.TCP],
                created_by=MOCK_ADMIN_USERNAME,
                created_at=now,
                last_modified=now,
                active=True,
                enforced=enforced,
                unresolved_peers=[dst["mac_address"]] if unresolved else [],
                priority=10 * (i + 1),
            )
            await db.set(f"connection_rule:{rule_id}", rule.model_dump(mode="json"))
            await db.sadd(
                DatabaseKeys.connection_rule_by_device_key(src["mac_address"]),
                rule_id,
            )
            await db.sadd(
                DatabaseKeys.connection_rule_by_device_key(dst["mac_address"]),
                rule_id,
            )
            written += 1
        except Exception as e:
            logger.debug("DEV-SEED[conn_rules]: rule %s failed: %s", rule_id, e)
    return written


async def _seed_smart_home() -> int:
    iot_devices = [d for d in get_mock_devices() if d["zone"] == "iot"]
    services_per_short_name = {
        "Smart-TV": [
            {"service": "_airplay._tcp.local.", "port": 7000},
            {"service": "_googlecast._tcp.local.", "port": 8009},
        ],
        "Thermostat": [{"service": "_hap._tcp.local.", "port": 51827}],
        "IP-Camera": [{"service": "_rtsp._tcp.local.", "port": 554}],
    }
    written = 0
    for d in iot_devices:
        short_name = d["hostname"].replace("[DEV] ", "")
        services = services_per_short_name.get(
            short_name, [{"service": "_http._tcp.local.", "port": 80}]
        )
        for svc in services:
            key = f"smart_home:discovered:{d['mac_address']}:{svc['service']}"
            await db.set(
                key,
                {
                    "mac_address": d["mac_address"],
                    "ip_address": d["ip_address"],
                    "hostname": d["hostname"],
                    "service_type": svc["service"],
                    "port": svc["port"],
                    "discovered_at": datetime.now(UTC).isoformat(),
                    "_dev_seed": True,
                },
            )
            written += 1
    return written


async def _seed_dns_filter() -> int:
    blocked = [
        ("ads.dev-tracker.test", "ads"),
        ("analytics.dev-tracker.test", "ads"),
        ("trackers.dev-tracker.test", "ads"),
        ("pixel.dev-tracker.test", "ads"),
        ("doubleclick.dev-tracker.test", "ads"),
        ("malware.dev-honeypot.test", "malware"),
        ("c2-beacon.dev-honeypot.test", "malware"),
        ("ransomware.dev-honeypot.test", "malware"),
        ("crypto-miner.dev.test", "malware"),
        ("coinhive.dev.test", "malware"),
        ("social-time-sink.dev.test", "productivity"),
        ("addictive-app.dev.test", "productivity"),
        ("gambling.dev.test", "productivity"),
        ("adult-content.dev.test", "adult"),
        ("phishing.dev-honeypot.test", "phishing"),
        ("typosquat-bank.dev.test", "phishing"),
        ("fake-login.dev.test", "phishing"),
        ("known-bad.dev-honeypot.test", "malware"),
    ]
    written = 0
    for domain, category in blocked:
        try:
            await db.set(
                f"dns_filter:blocked:{domain}",
                {
                    "domain": domain,
                    "category": category,
                    "action": "block",
                    "added_at": datetime.now(UTC).isoformat(),
                    "added_by": MOCK_ADMIN_USERNAME,
                    "_dev_seed": True,
                },
            )
            written += 1
        except Exception as e:
            logger.debug("DEV-SEED[dns_filter]: %s failed: %s", domain, e)
    return written


async def _seed_zones() -> int:
    from api.network.zones.models import NetworkZone, ZoneStatus, ZoneType

    written = 0
    now = datetime.now(UTC)
    type_map = {
        "trusted": ZoneType.TRUSTED,
        "iot": ZoneType.IOT,
        "guest": ZoneType.GUEST,
        "isolation": ZoneType.ISOLATED,
    }
    for z in get_mock_zones():
        try:
            zone_type = type_map.get(z["zone_type"], ZoneType.CUSTOM)
            zone = NetworkZone(
                zone_id=z["zone_id"],
                zone_name=z["zone_name"],
                zone_type=zone_type,
                vlan_id=z["vlan_id"],
                subnet=z["subnet"],
                interface_name=z["interface_name"],
                bridge_name=z["bridge_name"],
                dhcp_enabled=True,
                dhcp_range_start=z["dhcp_range_start"],
                dhcp_range_end=z["dhcp_range_end"],
                default_gateway=z["default_gateway"],
                internet_access=z["internet_access"],
                qos_priority=z["qos_priority"],
                ipv6_enabled=True,
                status=ZoneStatus.ACTIVE,
                device_count=sum(
                    1 for d in get_mock_devices() if d["zone"] == z["zone_id"]
                ),
                created_at=now,
                last_modified=now,
            )
            zone_key = f"network_zone:{z['zone_id']}"
            await db.set(zone_key, zone.model_dump(mode="json"))
            await db.sadd("index:network_zone", zone_key)
            written += 1
        except Exception as e:
            logger.debug("DEV-SEED[zones]: %s failed: %s", z.get("zone_id"), e)
    return written


async def _seed_wifi_status() -> int:
    devices = get_mock_devices()
    written = 0
    for net in MOCK_WIFI_NETWORKS:
        try:
            connected = sum(1 for d in devices if d["zone"] == net["zone_id"])
            payload = {
                "ssid": net["ssid"],
                "channel": net["channel"],
                "security_mode": net["security_mode"],
                "band": net["band"],
                "hidden": net["hidden"],
                "service_active": True,
                "mode": "production",
                "config_exists": True,
                "connected_clients": connected,
                "connected_clients_error": False,
                "last_modified": datetime.now(UTC).isoformat(),
                "modified_by": MOCK_ADMIN_USERNAME,
                "zone_id": net["zone_id"],
                "_dev_seed": True,
            }
            await db.set(f"dev_mock:wifi:ssid:{net['id']}", payload)
            written += 1
        except Exception as e:
            logger.debug("DEV-SEED[wifi]: %s failed: %s", net.get("ssid"), e)

    try:
        primary = MOCK_WIFI_NETWORKS[0]
        await db.set(
            "dev_mock:wifi:status",
            {
                "service_active": True,
                "mode": "production",
                "config_exists": True,
                "ssid": primary["ssid"],
                "channel": primary["channel"],
                "security_mode": primary["security_mode"],
                "hidden": primary["hidden"],
                "connected_clients": sum(
                    1 for d in devices if d["zone"] == primary["zone_id"]
                ),
                "connected_clients_error": False,
                "last_modified": datetime.now(UTC).isoformat(),
                "modified_by": MOCK_ADMIN_USERNAME,
                "_dev_seed": True,
            },
        )
        written += 1
    except Exception as e:
        logger.debug("DEV-SEED[wifi]: aggregate failed: %s", e)
    return written


async def _seed_certificates() -> int:
    written = 0
    try:
        from api.certificates.internal_ca import get_internal_ca_manager
    except Exception as e:
        logger.debug("DEV-SEED[certificates]: ca module unavailable: %s", e)
        return 0

    try:
        ca_manager = get_internal_ca_manager()
    except Exception as e:
        logger.debug("DEV-SEED[certificates]: get_internal_ca_manager failed: %s", e)
        return 0

    cert_db = getattr(ca_manager, "cert_db", None)
    if cert_db is None or not cert_db.parent.exists():
        logger.debug("DEV-SEED[certificates]: CA data dir missing — no-op")
        return 0

    now = datetime.now(UTC)
    trusted_devices = [d for d in get_mock_devices() if d["zone"] == "trusted"]
    revoked_serial = None
    for i, device in enumerate(trusted_devices):
        serial = int.from_bytes(secrets.token_bytes(20), "big") | 1
        days_valid = 365 + (i * 10)
        cert_info: dict[str, Any] = {
            "serial_number": str(serial),
            "common_name": device["hostname"].replace("[DEV] ", "").lower(),
            "subject": (
                f"CN={device['hostname'].replace('[DEV] ', '').lower()},O=GADNET"
            ),
            "certificate_type": "client",
            "device_mac": device["mac_address"],
            "device_hostname": device["hostname"],
            "issued_date": now.isoformat(),
            "expiry_date": (now + timedelta(days=days_valid)).isoformat(),
            "status": "active",
            "key_algorithm": "EC P-384" if i % 2 == 0 else "EC P-256",
            "fingerprint_sha256": secrets.token_hex(32),
            "issued_by": MOCK_ADMIN_USERNAME,
            "_dev_seed": True,
        }
        try:
            ca_manager._record_issued_certificate(serial, cert_info)
            written += 1
            if i == 0:
                revoked_serial = serial
        except Exception as e:
            logger.debug("DEV-SEED[certificates]: serial %s failed: %s", serial, e)

    if revoked_serial is not None:
        try:
            db_data: dict[str, Any] = {}
            from api.certificates.utils import (
                _read_file_privileged,
                _write_file_privileged,
            )

            raw = _read_file_privileged(str(cert_db))
            import json as _json

            db_data = _json.loads(raw.decode())
            certificates = db_data.get("certificates", {})
            entry = certificates.get(str(revoked_serial))
            if entry is not None:
                entry["status"] = "revoked"
                entry["revocation_date"] = now.isoformat()
                entry["revocation_reason"] = "superseded"
                db_data["last_updated"] = now.isoformat()
                _write_file_privileged(
                    str(cert_db), _json.dumps(db_data, indent=2).encode(), mode="644"
                )
        except Exception as e:
            logger.debug("DEV-SEED[certificates]: revoke flag failed: %s", e)
    return written


async def _seed_recovery_status() -> int:
    try:
        from pathlib import Path

        from api.core.config import _data_subpath
    except Exception as e:
        logger.debug("DEV-SEED[recovery]: imports failed: %s", e)
        return 0

    try:
        flag_path = Path(_data_subpath("escrow-completed"))
        flag_path.parent.mkdir(parents=True, exist_ok=True)
        flag_path.write_text(datetime.now(UTC).isoformat(), encoding="utf-8")
        return 1
    except Exception as e:
        logger.debug("DEV-SEED[recovery]: flag write failed: %s", e)
        return 0


async def _seed_pqc_handshakes() -> int:
    from api.infrastructure.logging.audit_logger import audit_logger

    devices = get_mock_devices()
    written = 0
    for i, sample in enumerate(MOCK_PQC_HANDSHAKE_SAMPLES):
        device = devices[i % len(devices)]
        try:
            await audit_logger.log_security_event(
                event_type="tls_handshake",
                ip_address=device["ip_address"],
                details={
                    "tls_version": sample["tls_version"],
                    "cipher": sample["cipher"],
                    "group": sample["group"],
                    "hybrid_pqc": sample["hybrid_pqc"],
                    "pq_leaf_served": sample["pq_leaf_served"],
                    "_dev_seed": True,
                    "_seconds_ago_hint": sample["seconds_ago"],
                },
                severity="low",
                user_agent=f"[DEV] {device['vendor']}",
            )
            written += 1
        except Exception as e:
            logger.debug(
                "DEV-SEED[pqc]: handshake %s failed: %s", sample.get("group"), e
            )
    return written


_MOCK_TRAFFIC_DESTS: list[tuple[str | None, int, int, int]] = [
    ("google.com", 820_000, 9_400_000, 42),
    ("github.com", 1_900_000, 3_100_000, 18),
    ("netflix-cdn.com", 310_000, 210_000_000, 7),
    ("mbank.pl", 140_000, 2_300_000, 11),
    ("telemetry.microsoft.com", 4_200_000, 600_000, 96),
    ("apple.com", 260_000, 1_800_000, 9),
    ("cloudflare.com", 90_000, 520_000, 23),
    (None, 50_000, 40_000, 3),
]

_DOC_NET_BASE = (203 << 24) | (113 << 8)


def _doc_dest_ip(index: int) -> str:
    return str(ipaddress.IPv4Address(_DOC_NET_BASE + 10 + index))


async def _seed_traffic_destinations() -> int:
    from api.core.config import get_config
    from api.network.tls_fingerprint.sni_observer import sni_observer
    from api.network.traffic_accounting._crypto import encrypt_ip, iphash

    if not (hasattr(db, "redis_backend") and db.redis_backend.client is not None):
        logger.warning("DEV-SEED[traffic]: no redis client; skipping")
        return 0
    client = db.redis_backend.client

    ttl = int(get_config().monitoring.effective_aggregate_ttl_seconds())
    now = datetime.now(UTC)
    subset = get_mock_devices()[:6]

    dests = [
        (_doc_dest_ip(i), dom, b_out, b_in, conn)
        for i, (dom, b_out, b_in, conn) in enumerate(_MOCK_TRAFFIC_DESTS)
    ]

    for dst_ip, domain, *_ in dests:
        if domain:
            await sni_observer.observe(
                src_ip=subset[0]["ip_address"], dst_ip=dst_ip, sni=domain
            )

    written = 0
    for di, device in enumerate(subset):
        device_id = DatabaseKeys.normalize_mac_for_key(device["mac_address"])
        ikey = DatabaseKeys.traffic_dest_index_key(device_id)
        for dst_ip, _domain, b_out, b_in, conn in dests:
            mult = 1.0 + (di % 3) * 0.5
            b_out_i = int(b_out * mult)
            b_in_i = int(b_in * mult)
            tag = iphash(dst_ip)
            hkey = DatabaseKeys.traffic_dest_key(device_id, tag)
            await client.hset(
                hkey,
                mapping={
                    "bytes_out": b_out_i,
                    "bytes_in": b_in_i,
                    "conn_count": conn,
                    "first_seen": (now - timedelta(hours=6 + di)).isoformat(),
                    "last_seen": (now - timedelta(minutes=2 + di)).isoformat(),
                    "ip_enc": encrypt_ip(dst_ip),
                    "mac": device_id,
                    "cls": "internet",
                },
            )
            await client.expire(hkey, ttl)
            await client.zadd(ikey, {tag: float(b_out_i + b_in_i)})
            written += 1
        await client.expire(ikey, ttl)
        await _seed_traffic_series(client, device_id, di, now, ttl)
    await client.set(
        DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY,
        str(int((now - timedelta(seconds=ttl)).timestamp())),
        ex=ttl,
    )
    return written


async def _seed_traffic_series(client, device_id: str, di: int, now, ttl: int) -> None:
    import math

    from api.core.config import get_config

    bucket_seconds = max(60, int(get_config().monitoring.TRAFFIC_ACCT_BUCKET_SECONDS))
    last = int(now.timestamp()) // bucket_seconds
    count = ttl // bucket_seconds
    scale = 1.0 + (di % 3) * 0.5
    for i in range(count):
        bucket = last - i
        hour = (bucket * bucket_seconds // 3600) % 24
        shape = 0.15 + max(0.0, math.sin((hour - 6) / 24 * 2 * math.pi)) * (
            2.0 if 18 <= hour <= 22 else 1.0
        )
        base = int(400_000 * shape * scale)
        await client.hset(
            DatabaseKeys.traffic_series_key(device_id, bucket),
            mapping={
                "internet_out": base // 8,
                "internet_in": base,
                "internet_conn": max(1, base // 40_000),
                "local_out": base // 50,
                "local_in": base // 40,
                "local_conn": 1,
                "router_out": 2_000,
                "router_in": 6_000,
                "router_conn": 3,
            },
        )
        await client.expire(
            DatabaseKeys.traffic_series_key(device_id, bucket), ttl + bucket_seconds
        )
