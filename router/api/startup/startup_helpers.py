#!/usr/bin/env python3

import asyncio
import os
import sys
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ..core.config import IS_DEVELOPMENT, IS_PRODUCTION, IS_WINDOWS, _data_subpath
from ..core.db_utils.constants import REDIS_SOCKET_TIMEOUT, mac_cert_binding_key
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.system.privileged import (
    priv_chmod,
    priv_chown,
    priv_command_argv,
)

if TYPE_CHECKING:
    from ..certificates.network.ip_binding import CertificateIPBindingManager
    from ..core.database import RedisBackend, UnifiedDatabase
    from ..network.wireless.setup_ap import SetupAPManager

_audit_silent_logger = get_module_logger(__name__)
_FILE_READINESS_TIMEOUT_SECONDS = 10


def ensure_encrypted_storage_directories() -> bool:
    logger = get_module_logger(__name__)

    encrypted_subs = [
        "encrypted",
        "encrypted/general",
        "encrypted/sensitive",
        "encrypted/cache",
        "encrypted/users",
        "encrypted/devices",
        "encrypted/device-cache",
        "encrypted/sessions",
        "encrypted/policies",
        "encrypted/emergency",
        "encrypted/.tmp",
    ]
    encrypted_dirs = [_data_subpath(s) for s in encrypted_subs]

    success = True
    created_count = 0
    verified_count = 0

    logger.info("🔐 Ensuring encrypted storage directories exist...")

    for dir_path in encrypted_dirs:
        try:
            path = Path(dir_path)
            if not path.exists():
                path.mkdir(parents=True, exist_ok=True)
                os.chmod(path, 0o700)
                created_count += 1
                logger.debug(f"   Created: {dir_path}")
            else:
                current_mode = path.stat().st_mode & 0o777
                if current_mode != 0o700:
                    os.chmod(path, 0o700)
                    logger.debug(
                        f"   Fixed permissions: {dir_path} ({oct(current_mode)} -> 0o700)"
                    )
                verified_count += 1

        except PermissionError as e:
            logger.warning(f"   ⚠️  Permission denied creating {dir_path}: {e}")
            try:
                import subprocess

                subprocess.run(
                    ["doas", "/bin/mkdir", "-p", dir_path], check=True, timeout=5
                )
                priv_chmod("700", dir_path)
                priv_chown("gadnet:gadnet", dir_path)
                created_count += 1
                logger.debug(f"   Created via gadnet-priv: {dir_path}")
            except Exception as doas_error:
                logger.error(
                    f"   ❌ Failed to create {dir_path} via gadnet-priv: {doas_error}"
                )
                success = False

        except Exception as e:
            logger.error(f"   ❌ Failed to create {dir_path}: {e}")
            success = False

    _set_encrypted_directory_owners(encrypted_dirs)
    for dir_path in encrypted_dirs:
        if not _ensure_encrypted_directory_writable(dir_path):
            success = False

    if success:
        logger.info(
            f"✅ Encrypted storage directories verified: {created_count} created, {verified_count} existed"
        )
    else:
        logger.warning("⚠️  Some encrypted storage directories could not be created!")

    return success


def _set_encrypted_directory_owners(encrypted_dirs: list[str]) -> None:
    try:
        import pwd

        account = pwd.getpwnam("gadnet")
        for dir_path in encrypted_dirs:
            if os.path.exists(dir_path):
                os.chown(dir_path, account.pw_uid, account.pw_gid)
    except (KeyError, PermissionError, ImportError) as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )


def _ensure_encrypted_directory_writable(dir_path: str) -> bool:
    logger = get_module_logger(__name__)
    test_file = Path(dir_path) / ".write_test"
    try:
        test_file.touch()
        test_file.unlink()
    except (PermissionError, OSError) as e:
        logger.warning(
            f"   Write access denied to {dir_path}: {e}. Fixing with doas..."
        )
        try:
            priv_chown("gadnet:gadnet", dir_path, recursive=True)
            priv_chmod("700", dir_path)
            test_file.touch()
            test_file.unlink()
            logger.info(f"   Fixed write access to {dir_path} via gadnet-priv")
        except Exception as fix_err:
            logger.error(f"   Failed to fix write access to {dir_path}: {fix_err}")
            return False
    return True


def verify_redis_encryption_status() -> bool:
    logger = get_module_logger(__name__)

    try:
        from ..core.config import get_config

        config = get_config()
        encrypt_enabled = config.security.ENCRYPT_REDIS_DATA

        if IS_PRODUCTION and not encrypt_enabled:
            logger.critical(
                "FATAL: Redis data encryption (ENCRYPT_REDIS_DATA) is disabled "
                "in production. This is a security violation. "
                "Set ENCRYPT_REDIS_DATA=true to proceed."
            )
            raise RuntimeError(
                "Production startup blocked: ENCRYPT_REDIS_DATA must be enabled"
            )

        if not encrypt_enabled:
            logger.warning(
                "Redis data encryption is disabled (development mode). "
                "Enable ENCRYPT_REDIS_DATA=true for production deployments."
            )

        logger.info(
            f"Redis encryption status: {'ENABLED' if encrypt_enabled else 'DISABLED (dev)'}"
        )
        return True

    except RuntimeError:
        raise
    except Exception as e:
        logger.error(f"Failed to verify Redis encryption status: {e}")
        if IS_PRODUCTION:
            raise RuntimeError(
                f"Cannot verify Redis encryption in production: {e}"
            ) from e
        return False


async def _ensure_setup_ap_dns_if_wifi_active(setup_ap_manager) -> None:
    await asyncio.to_thread(_ensure_setup_ap_dns_sync, setup_ap_manager)


def _ensure_setup_ap_dns_sync(setup_ap_manager) -> None:
    import os
    import subprocess
    from pathlib import Path

    logger = get_module_logger(__name__)

    try:
        if not setup_ap_manager.setup_interface:
            logger.debug("No Setup AP interface configured, skipping DNS setup")
            return

        hostapd_pid_file = Path("/var/run/hostapd-setup.pid")
        if not hostapd_pid_file.exists():
            logger.debug("Setup AP hostapd not running, skipping DNS setup")
            return

        try:
            with open(hostapd_pid_file) as f:
                hostapd_pid = int(f.read().strip())
            if not os.path.exists(f"/proc/{hostapd_pid}"):
                logger.debug("Setup AP hostapd PID not found, skipping DNS setup")
                return
        except (ValueError, FileNotFoundError):
            logger.debug("Cannot read hostapd PID, skipping DNS setup")
            return

        logger.info("🔧 Setup AP WiFi is active - ensuring DNS is available...")

        for service_pid_file in (
            Path("/var/run/dnsmasq-setup.pid"),
            Path("/var/run/dnsmasq-setup-dns.pid"),
        ):
            try:
                if service_pid_file.exists():
                    with open(service_pid_file) as stream:
                        pid = int(stream.read().strip())
                    if os.path.exists(f"/proc/{pid}"):
                        logger.info("Setup AP DNS already running (PID %d)", pid)
                        return
            except (ValueError, FileNotFoundError) as exc:
                _audit_silent_logger.debug(
                    "Could not read Setup AP DNS PID", exc_info=exc
                )

        from ..core.config import _get_system_value

        setup_ip = getattr(setup_ap_manager, "setup_ip", "192.168.100.1")
        system_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        dns_config = _render_setup_dns_config(
            setup_ip, setup_ap_manager.setup_interface, system_hostname
        )

        try:
            result = subprocess.run(
                priv_command_argv("setup_dns_start"),
                input=dns_config.encode(),
                capture_output=True,
                timeout=10,
                check=False,
            )
            if result.returncode == 0:
                logger.info("   ✅ Started minimal dnsmasq for Setup AP DNS")
                logger.info("Setup AP DNS resolves local names to %s", setup_ip)
            else:
                logger.warning(f"   Failed to start dnsmasq: {result.stderr.decode()}")
        except subprocess.SubprocessError as e:
            logger.warning(f"   Failed to start dnsmasq: {e}")

    except Exception as e:
        logger.warning(f"Error ensuring Setup AP DNS: {e}")


def _render_setup_dns_config(
    setup_ip: str, interface: str, system_hostname: str
) -> str:
    base_name = system_hostname.split(".", 1)[0]
    return f"""# Minimal DNS for Setup AP (post-admin-config)
# Generated by startup_helpers.py
# Provides DNS resolution for gadnet domains on Setup AP interface

# Listen only on Setup AP interface
listen-address={setup_ip}
bind-interfaces
port=53

# No DHCP - only DNS
no-dhcp-interface={interface}

# Gadnet domain resolution - point to setup IP so admin panel remains accessible via Setup WiFi
address=/{base_name}/{setup_ip}
address=/admin.{base_name}/{setup_ip}
address=/setup.{base_name}/{setup_ip}
address=/pki.{base_name}/{setup_ip}
address=/{system_hostname}/{setup_ip}
address=/admin.{system_hostname}/{setup_ip}
address=/setup.{system_hostname}/{setup_ip}
address=/pki.{system_hostname}/{setup_ip}

# Windows Certificate Trust List infrastructure - return NXDOMAIN
# so Windows/Edge falls back to local cert store gracefully (RFC 8910)
address=/ctldl.windowsupdate.com/
address=/crl.microsoft.com/
address=/ocsp.digicert.com/
address=/ocsp.msocsp.com/
address=/oneocsp.microsoft.com/
address=/crl3.digicert.com/
address=/crl4.digicert.com/

# Catch-all for captive portal behavior on Setup AP
# All other domains resolve to Setup AP IP
address=/#/{setup_ip}

# Cache
cache-size=150

# Logging
log-facility=/var/log/dnsmasq-setup-dns.log
"""


_production_ap_tasks: set[asyncio.Task] = set()


async def reconcile_production_ap() -> bool:
    logger = get_module_logger(__name__)

    try:
        from ..core.config import _get_system_value
        from ..network.wireless.wifi_state_manager import (
            WiFiState,
            get_wifi_manager,
        )

        wifi_manager = await get_wifi_manager()
        await wifi_manager._detect_current_state()
        state = await wifi_manager.get_state()

        if state == WiFiState.PRODUCTION_AP_RUNNING:
            logger.debug("Production AP already running — no reconciliation needed")
            return False
        if state == WiFiState.SETUP_AP_RUNNING:
            logger.debug("Setup AP owns wlan0 — leaving production AP alone")
            return False

        hostapd_conf = Path(
            _get_system_value("HOSTAPD_CONFIG", "/etc/hostapd/hostapd.conf")
        )
        if not hostapd_conf.exists():
            logger.warning(
                f"Production AP is down and {hostapd_conf} is missing — cannot "
                "start the AP; re-save WiFi settings in the admin panel"
            )
            return False

        from ..network.wireless.wifi_config import wifi_config_manager

        if await wifi_config_manager.hostapd_rc_status() == "starting":
            logger.info(
                "hostapd is starting under OpenRC (ordered after gadnet) — "
                "adopting that start instead of restarting it"
            )
            task = asyncio.create_task(wifi_config_manager.adopt_openrc_hostapd_start())
            _production_ap_tasks.add(task)
            task.add_done_callback(_production_ap_tasks.discard)
            return True

        logger.info(
            f"Production AP is down after boot (WiFi state: {state.value}) — "
            "restarting hostapd. Usual cause: OpenRC started hostapd before "
            "wlan0 was ready and the daemon died silently."
        )
        if await wifi_config_manager.restart_hostapd_safe(
            restore_backup_on_failure=False
        ):
            logger.info("Production AP recovered by startup reconciliation")
            return True

        logger.warning(
            "Production AP could not be restarted — WiFi clients will not be able "
            "to associate until this is resolved"
        )
        return False
    except Exception as e:
        logger.warning(f"Production AP reconciliation failed: {e}")
        return False


async def _load_admin_restore_users(db: "UnifiedDatabase") -> dict[str, str | None]:
    users = {}
    for key in await db.keys("users:*"):
        row = await db.get(key)
        if not isinstance(row, dict):
            continue
        username = row.get("username")
        roles = row.get("roles")
        if (
            not isinstance(username, str)
            or not username
            or not isinstance(roles, list)
            or "admin" not in roles
        ):
            continue
        uuid = row.get("uuid")
        users[username] = uuid if isinstance(uuid, str) else None
    return users


async def _group_admin_restore_reservations(
    db: "UnifiedDatabase", users: dict[str, str | None]
) -> dict[str, list[dict[str, Any]]]:
    reservations: dict[str, list[dict[str, Any]]] = {}
    for key in await db.keys("admin_static_ip:*"):
        row = await db.get(key)
        if isinstance(row, dict):
            username = row.get("username")
            if isinstance(username, str) and username in users:
                reservations.setdefault(username, []).append(row)
    return reservations


async def _restore_admin_zone_assignments(
    db: "UnifiedDatabase", username: str, serial: str, ip: str, mac: str | None
) -> None:
    common = {
        "device_mac": mac,
        "device_name": f"{username}-device",
        "zone_id": "admin",
        "assigned_by": "system_restore",
        "assigned_at": datetime.now(UTC).isoformat(),
        "expires_at": None,
        "is_active": True,
    }
    rows = [
        (
            f"zone_assignment:cert:{serial}",
            {
                **common,
                "assignment_id": f"cert_{serial}_admin",
                "certificate_serial": serial,
                "ip_address": ip,
                "current_ip": ip,
                "assignment_type": "certificate",
            },
        )
    ]
    if mac:
        assignment_id = f"{mac.replace(':', '').lower()}_admin"
        rows.insert(
            0,
            (
                f"zone_assignment:{assignment_id}",
                {**common, "assignment_id": assignment_id},
            ),
        )
    for key, row in rows:
        if await db.get(key):
            continue
        if await db.set(key, row):
            await db.sadd("index:zone_assignment", key)
        else:
            get_module_logger(__name__).warning(
                "Could not persist restored admin zone assignment"
            )


async def _publish_restored_admin_mac(
    db: "UnifiedDatabase", mac: str, serial: str, username: str, device_uuid: str | None
) -> None:
    key = mac_cert_binding_key(mac)
    if await db.get(key):
        return
    if await db.confirm_durable_value(key, None) is not True:
        get_module_logger(__name__).warning(
            "Could not confirm absence of admin MAC binding"
        )
        return
    row = {
        "certificate_serial": serial,
        "device_uuid": device_uuid or "",
        "username": username,
        "zone": "admin",
        "created_at": datetime.now(UTC).isoformat(),
        "source": "restore_admin_bindings",
    }
    if await db.set_durable(key, row) is not True:
        get_module_logger(__name__).warning(
            "Could not confirm restored admin MAC binding"
        )


async def _restore_admin_reservation(
    db: "UnifiedDatabase",
    manager: "CertificateIPBindingManager",
    username: str,
    user_uuid: str | None,
    reservation: dict[str, Any],
) -> bool:
    from ..infrastructure.validation.validators.unified import validate_ip_address

    serial = reservation.get("certificate_serial")
    ip = reservation.get("ip_address")
    mac = reservation.get("mac_address")
    if not isinstance(serial, str) or not serial or not isinstance(ip, str) or not ip:
        return False
    if mac is not None and not isinstance(mac, str):
        return False
    valid_ip = validate_ip_address(ip, allow_private=True)
    if valid_ip is None:
        return False

    if await manager.get_binding(serial, identifier_type="cert"):
        return False
    if await manager.get_binding_by_uuid(serial):
        return False
    device_uuid = await manager.resolve_device_uuid_for_cert(
        serial, exclude={str(user_uuid or "")}
    )
    if device_uuid and await manager.get_binding_by_uuid(device_uuid):
        return False

    binding = await manager.bind(
        certificate_serial=serial,
        ip_address=valid_ip,
        device_uuid=device_uuid,
        zone="admin",
        username=username,
        user_uuid=user_uuid,
        mac_address=mac,
        duration_hours=manager.DEFAULT_TTL_HOURS,
        create_firewall_rule=True,
        two_fa_verified=False,
    )
    if not binding:
        return False

    if mac:
        try:
            await _publish_restored_admin_mac(
                db, mac, serial, username, binding.device_uuid
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Could not publish restored admin MAC binding (%s)", type(exc).__name__
            )

    logger = get_module_logger(__name__)
    logger.info("Restored admin binding for %s", username)
    try:
        await _restore_admin_zone_assignments(db, username, serial, valid_ip, mac)
    except Exception as exc:
        logger.warning(
            "Could not restore admin zone assignments (%s)", type(exc).__name__
        )
    return True


async def _refresh_dhcp_after_admin_restore() -> None:
    logger = get_module_logger(__name__)
    try:
        from ..network.zones.services.dhcp_service import DHCPService

        dhcp = DHCPService()
        await dhcp.generate_flat_mode_hosts("admin")
        await dhcp.reload_dnsmasq()
        logger.info("Regenerated DHCP hosts for admin zone after binding restore")
    except Exception as exc:
        logger.warning("Failed to regenerate DHCP hosts after restore: %s", exc)


async def restore_admin_bindings() -> int:
    if IS_WINDOWS or IS_DEVELOPMENT:
        return 0

    from ..auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
    from ..certificates.network.ip_binding import cert_ip_binding_manager
    from ..core.database import db
    from ..network.zones import zone_manager

    logger = get_module_logger(__name__)
    if not zone_manager._initialized or "admin" not in zone_manager.zones:
        logger.warning("Admin zone unavailable; skipping binding restore")
        return 0

    try:
        await cert_ip_binding_manager.cleanup_stale_admin_static_conf()
        users = await _load_admin_restore_users(db)
        if not users:
            return 0
        reservations = await _group_admin_restore_reservations(db, users)
    except Exception:
        logger.exception("Could not prepare admin binding restore")
        return 0

    restored = 0
    for username, user_uuid in users.items():
        for reservation in reservations.get(username, []):
            try:
                async with security_lock(IPS_MUTATION_LOCK_KEY):
                    if await _restore_admin_reservation(
                        db, cert_ip_binding_manager, username, user_uuid, reservation
                    ):
                        restored += 1
            except Exception as exc:
                logger.warning(
                    "Failed to restore binding for admin %s (%s: %s)",
                    username,
                    type(exc).__name__,
                    exc,
                )
    if restored:
        await _refresh_dhcp_after_admin_restore()
    return restored


async def reconcile_zone_assignment_counters() -> int:
    logger = get_module_logger(__name__)
    from ..core.database import db
    from ..network.zones.services.device_service import zone_count_key

    try:
        counts: dict[str, int] = {}
        cursor = 0
        while True:
            cursor, keys = await db.scan(cursor, match="zone_assignment:*", count=200)
            for key in keys:
                data = await db.get(key)
                if not isinstance(data, dict):
                    continue
                if data.get("is_active") is False:
                    continue
                zone_id = data.get("zone_id")
                if not isinstance(zone_id, str) or not zone_id:
                    continue
                counts[zone_id] = counts.get(zone_id, 0) + 1
            if cursor == 0:
                break

        for zone_id, n in counts.items():
            try:
                await db.set(zone_count_key(zone_id), n)
            except Exception as set_err:
                logger.debug(
                    "Failed to write zone counter %s=%d: %s", zone_id, n, set_err
                )

        logger.info("Reconciled %d zone assignment counters", len(counts))
        return len(counts)

    except Exception as e:
        logger.warning(
            "Zone assignment counter reconciliation failed: %s", e, exc_info=True
        )
        return 0


async def restore_cert_firewall_rules() -> int:
    logger = get_module_logger(__name__)

    if IS_WINDOWS or IS_DEVELOPMENT:
        logger.info("Windows/Development mode: Skipping cert firewall rule restore")
        return 0

    try:
        from ..core.database import db

        device_keys = await db.keys("cert_ip_binding:device:*")
        logger.info("Found %d device-uuid cert binding keys in Redis", len(device_keys))
        restored = await _restore_cert_binding_rows(device_keys, legacy=False)

        legacy_keys = [
            key
            for key in await db.keys("cert_ip_binding:*")
            if not key.startswith("cert_ip_binding:device:")
        ]
        if legacy_keys:
            logger.info("Found %d legacy cert binding keys", len(legacy_keys))
            restored += await _restore_cert_binding_rows(legacy_keys, legacy=True)
        return restored
    except Exception as exc:
        logger.error("Failed to restore cert firewall rules: %s", exc, exc_info=True)
        return 0


async def _restore_cert_binding_rows(keys: list[str], *, legacy: bool) -> int:
    from ..certificates.network.ip_binding import CertificateIPBinding
    from ..core.database import db
    from ..network.firewall import FirewallAction, firewall_manager

    logger = get_module_logger(__name__)
    restored = 0
    label = "legacy " if legacy else ""
    for key in keys:
        data = await db.get(key)
        if not data:
            continue
        if legacy and "device_uuid" in data and "certificate_serial" not in data:
            continue
        try:
            binding = CertificateIPBinding(**data)
        except Exception as exc:
            if not legacy:
                logger.warning("Failed to parse binding from %s: %s", key, exc)
            continue

        expiry = binding.expires_at
        now = datetime.now(UTC)
        if expiry and expiry <= now:
            if not legacy:
                logger.debug("Skipping expired binding for IP:%s", binding.ip_address)
            continue
        if legacy and binding.device_uuid:
            continue
        remaining_hours = (
            max(1, int((expiry - now).total_seconds() / 3600)) if expiry else 8
        )

        try:
            await firewall_manager.add_certificate_rule(
                certificate_serial=binding.certificate_serial,
                current_ip=binding.ip_address,
                zone=binding.zone,
                action=FirewallAction.ACCEPT,
                duration_hours=remaining_hours,
            )
            restored += 1
            logger.info(
                "Restored %sfirewall rule: IP:%s zone:%s remaining:%dh",
                label,
                binding.ip_address,
                binding.zone,
                remaining_hours,
            )
        except Exception as exc:
            logger.warning(
                "Failed to restore %srule for %s: %s", label, binding.ip_address, exc
            )
    return restored


async def restore_cross_bridge_admin_rules() -> int:
    logger = get_module_logger(__name__)

    if IS_WINDOWS or IS_DEVELOPMENT:
        logger.info(
            "Windows/Development mode: Skipping cross-bridge admin rule restore"
        )
        return 0

    try:
        from ..auth.services.zone_assigner import zone_assigner
        from ..core.database import db
    except Exception as import_err:
        logger.warning(f"Cross-bridge restore skipped (import failed): {import_err}")
        return 0

    try:
        keys = await db.keys("cross_bridge_admin:*", user_context=None)
    except Exception as keys_err:
        logger.warning(f"Cross-bridge restore: failed to list Redis keys: {keys_err}")
        return 0

    if not keys:
        return 0

    restored = 0
    for key in keys:
        try:
            data = await db.get(key)
        except Exception:
            continue
        if not data:
            continue

        client_ip = data.get("ip_address")
        device_mac = data.get("mac_address")
        if not client_ip:
            continue

        try:
            ok = await zone_assigner._create_cross_bridge_admin_rules(
                client_ip, device_mac
            )
            if ok:
                restored += 1
                logger.info(
                    f"Restored cross-bridge admin rule for {client_ip} "
                    f"(mac={device_mac})"
                )
            else:
                logger.warning(f"Cross-bridge restore returned False for {client_ip}")
        except Exception as restore_err:
            logger.warning(
                f"Failed to restore cross-bridge rule for {client_ip}: {restore_err}"
            )

    return restored


async def _check_startup_file_backend(
    db: "UnifiedDatabase",
) -> tuple[dict[str, Any], str | None]:
    try:
        async with asyncio.timeout(_FILE_READINESS_TIMEOUT_SECONDS):
            health = await db._check_file_health()
    except TimeoutError:
        error = (
            f"File backend check timed out after {_FILE_READINESS_TIMEOUT_SECONDS:g}s"
        )
        return {"status": "timeout", "available": False, "error": error}, error
    except Exception as exc:
        error = str(exc)
    else:
        if health.get("available"):
            return {
                "status": "healthy",
                "available": True,
                "data_directory": health.get("data_directory"),
                "operations_tested": ["directory_writable", "read_write_test"],
            }, None
        error = str(health.get("error", "File backend check failed"))

    return {
        "status": "unhealthy",
        "available": False,
        "error": error,
    }, f"File backend error: {error}"


async def _probe_startup_redis(backend: "RedisBackend") -> None:
    await backend._connect()
    client = backend.client
    if client is None:
        raise RuntimeError("Redis client unavailable after connecting")
    await client.ping()

    marker = uuid4().hex
    key = f"startup_test:{marker}"
    await client.set(key, marker, ex=10)
    raw_value = await client.get(key)
    await client.delete(key)
    if raw_value not in (marker, marker.encode("ascii")):
        raise RuntimeError("Read/write test failed - data mismatch")


async def _check_startup_redis(
    backend: "RedisBackend", max_wait_seconds: float
) -> tuple[dict[str, Any], str | None]:
    logger = get_module_logger(__name__)
    loop = asyncio.get_running_loop()
    started = loop.time()
    deadline = started + max_wait_seconds
    attempts = 0
    delay = 1
    error = "Readiness deadline expired"

    try:
        async with asyncio.timeout_at(deadline):
            while loop.time() < deadline:
                attempts += 1
                try:
                    await _probe_startup_redis(backend)
                except Exception as exc:
                    error = str(exc) or type(exc).__name__
                    if attempts == 1:
                        logger.warning("Redis not ready yet: %s", error)
                    await asyncio.sleep(delay)
                    delay = min(delay * 2, 30)
                else:
                    if loop.time() >= deadline:
                        break
                    return {
                        "status": "healthy",
                        "available": True,
                        "latency_ms": round((loop.time() - started) * 1000, 2),
                        "operations_tested": [
                            "connect",
                            "ping",
                            "set",
                            "get",
                            "delete",
                        ],
                    }, None
    except TimeoutError:
        pass

    return {
        "status": "unhealthy",
        "available": False,
        "error": error,
        "retries_attempted": attempts,
        "elapsed_seconds": int(loop.time() - started),
    }, f"Redis timeout after {max_wait_seconds:g}s: {error}"


async def wait_for_critical_services(max_wait_seconds: float = 60) -> dict[str, Any]:
    from ..core.database import db

    logger = get_module_logger(__name__)
    loop = asyncio.get_running_loop()
    started = loop.time()
    file_status, file_error = await _check_startup_file_backend(db)

    if IS_WINDOWS or IS_DEVELOPMENT:
        redis_status: dict[str, Any] = {
            "status": "skipped",
            "available": False,
            "reason": "Windows/development mode - using file backend",
        }
        redis_error = None
    else:
        if sys.platform == "win32":
            max_wait_seconds = min(max_wait_seconds, 5)
        redis_status, redis_error = await _check_startup_redis(
            db.redis_backend, max_wait_seconds
        )

    errors = [error for error in (file_error, redis_error) if error is not None]
    elapsed = round(loop.time() - started, 2)
    if errors:
        for error in errors:
            logger.critical("%s", error)
        logger.critical("Critical storage readiness check failed")
    else:
        logger.info("Critical services ready in %.2fs", elapsed)

    return {
        "success": not errors,
        "redis": redis_status,
        "file_backend": file_status,
        "errors": errors,
        "elapsed_seconds": elapsed,
    }


async def check_and_start_setup_ap(
    skip_pin_rotation: bool = False,
) -> tuple[bool, bool]:
    from ..network.wireless.setup_ap import setup_ap_manager

    logger = get_module_logger(__name__)
    admin_configured = False
    try:
        if not await _setup_ap_storage_available():
            return False, False
        await setup_ap_manager.initialize()
        if not setup_ap_manager.setup_interface:
            logger.warning("No wireless interface available - skipping Setup AP")
            admin_configured = await setup_ap_manager.is_admin_configured()
            if admin_configured and await setup_ap_manager.is_main_wifi_configured():
                await _revoke_setup_ap_internet_after_restart(setup_ap_manager)
            return False, admin_configured

        try:
            await setup_ap_manager.reconcile_admin_flag()
        except Exception as exc:
            logger.warning("Admin flag reconcile failed: %s", exc)
        admin_configured = await setup_ap_manager.is_admin_configured()
        if not admin_configured:
            return (
                await _start_first_boot_setup_ap(setup_ap_manager, skip_pin_rotation),
                False,
            )
        return (
            await _reconcile_admin_setup_ap(setup_ap_manager, skip_pin_rotation),
            True,
        )
    except Exception as exc:
        logger.error("Continuing without Setup AP: %s", exc)
        _write_setup_ap_motd(
            f"WARNING: SETUP WIFI ACCESS POINT FAILED TO START\nError: {exc!s}"
        )
        return False, admin_configured


async def _setup_ap_storage_available() -> bool:
    from ..core.database import db

    logger = get_module_logger(__name__)
    _, file_error = await _check_startup_file_backend(db)
    if file_error is not None:
        logger.warning("Setup AP deferred: %s", file_error)
        return False
    if not (IS_WINDOWS or IS_DEVELOPMENT):
        try:
            async with asyncio.timeout(REDIS_SOCKET_TIMEOUT):
                await _probe_startup_redis(db.redis_backend)
        except Exception as exc:
            logger.warning(
                "Setup AP deferred: Redis probe failed (%s)", type(exc).__name__
            )
            return False
    return True


async def _start_first_boot_setup_ap(
    setup_ap_manager: "SetupAPManager", skip_pin_rotation: bool
) -> bool:
    logger = get_module_logger(__name__)
    try:
        from ..core.database import db

        for key in ("system:admin_configured", "system:setup_complete"):
            if await db.get(key):
                await db.delete(key)
                logger.warning("Cleared stale setup flag %s", key)
    except Exception as exc:
        logger.debug("Stale setup flag cleanup failed: %s", exc)

    result = await setup_ap_manager.start_setup_ap(skip_pin_rotation=skip_pin_rotation)
    if result and result.get("success"):
        logger.info("Setup AP active: %s", result["ssid"])
        logger.info("Setup portal: %s", result["setup_url"])
        return True
    _write_setup_ap_motd("WARNING: SETUP WIFI ACCESS POINT DID NOT START")
    return False


async def _reconcile_admin_setup_ap(
    setup_ap_manager: "SetupAPManager", skip_pin_rotation: bool
) -> bool:
    from ..core.database import db

    logger = get_module_logger(__name__)
    if await setup_ap_manager.is_main_wifi_configured():
        await _finish_setup_ap_after_restart(setup_ap_manager)
        return False

    connection = await db.get("setup:admin_connection_type")
    if connection == "lan":
        logger.info("Admin registered via LAN - skipping automatic Setup AP start")
        return False
    if connection is None:
        logger.warning(
            "Admin connection type unavailable - checking Setup AP for WiFi configuration"
        )

    result = await setup_ap_manager.start_setup_ap(
        skip_pin_rotation=skip_pin_rotation, force_for_wifi_config=True
    )
    if result and result.get("success"):
        logger.info("Setup AP active for WiFi configuration: %s", result["ssid"])
        return True
    logger.warning("Failed to start Setup AP for WiFi configuration")
    return False


async def _revoke_setup_ap_internet_after_restart(
    setup_ap_manager: "SetupAPManager",
) -> bool:
    if IS_WINDOWS or IS_DEVELOPMENT:
        return True
    try:
        await setup_ap_manager.revoke_post_registration_internet()
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Temporary Setup AP internet revocation failed: %s", exc
        )
        return False
    return True


async def _finish_setup_ap_after_restart(setup_ap_manager: "SetupAPManager") -> None:
    from ..core.database import db
    from ..network.wireless.setup_ap import SetupAPInfo

    logger = get_module_logger(__name__)
    try:
        radio_running = await setup_ap_manager.probe_setup_ap_radio()
    except Exception as exc:
        logger.warning("Could not determine Setup AP state before teardown: %s", exc)
        await _revoke_setup_ap_internet_after_restart(setup_ap_manager)
        return

    if not radio_running:
        if await _revoke_setup_ap_internet_after_restart(setup_ap_manager):
            await reconcile_production_ap()
        return

    try:
        stored_info = await db.get(setup_ap_manager.setup_ap_info_key)
        if stored_info:
            setup_ap_manager.ap_info = SetupAPInfo.from_dict(stored_info)
        if setup_ap_manager.ap_info is None:
            logger.warning(
                "Setup AP is running without a stored record - deferring teardown"
            )
            await _revoke_setup_ap_internet_after_restart(setup_ap_manager)
            return
    except Exception as exc:
        logger.warning("Could not load Setup AP metadata: %s", exc)
        await _revoke_setup_ap_internet_after_restart(setup_ap_manager)
        return

    try:
        if (
            await setup_ap_manager.stop_setup_ap(reason="setup_complete_restart")
            is not True
        ):
            logger.warning("Setup AP stop was not acknowledged")
            await _ensure_setup_ap_dns_if_wifi_active(setup_ap_manager)
            return

        await _ensure_setup_ap_dns_if_wifi_active(setup_ap_manager)
        if Path("/etc/hostapd/hostapd.conf").exists():
            from ..network.wireless.wifi_config import wifi_config_manager

            asyncio.create_task(wifi_config_manager.restart_hostapd_safe())
        else:
            logger.warning("No hostapd.conf found - production AP cannot start")
    except Exception as exc:
        logger.warning("Failed to stop Setup AP: %s", exc)
        await _ensure_setup_ap_dns_if_wifi_active(setup_ap_manager)


def _write_setup_ap_motd(message: str) -> None:
    try:
        with open("/etc/motd", "w", encoding="utf-8") as f:
            f.write(
                f"\n{'=' * 70}\n{message}\n{'=' * 70}\n"
                "Troubleshooting:\n"
                "  1. Check logs: tail -f /var/log/gadnet/api.log\n"
                "  2. Check WiFi: iw dev\n"
                "  3. Restart: rc-service gadnet restart\n"
            )
    except OSError as exc:
        get_module_logger(__name__).warning(
            "Could not create MOTD notification: %s", exc
        )


async def _startup_resolver_answers(port: int) -> bool:
    from ..monitoring.health_check import _check_dns_resolution

    for domain in ("cloudflare.com", "google.com"):
        if await _check_dns_resolution(domain, "127.0.0.1", port=port):
            return True
    return False


async def _try_startup_dns_fallback(port: int) -> bool:
    from ..core.admin_state import pre_admin_access_confirmed
    from ..core.config import _get_system_value
    from ..network.dns_filter.dns_protocol_manager import dns_protocol_manager
    from ..network.dns_filter.unbound_utils import (
        STARTUP_PLAIN_DNS_FALLBACK_HEADER,
        atomic_write,
        reload_unbound_resolver,
        resolver_forward_conf_path,
    )

    logger = get_module_logger(__name__)
    async with dns_protocol_manager._apply_lock:
        if not _get_system_value("DNS_FALLBACK_ENABLED", True, bool):
            return False
        path = resolver_forward_conf_path()
        try:
            original = (await asyncio.to_thread(path.read_bytes)).decode("utf-8")
            servers = tuple(
                dict.fromkeys(
                    str(ip_address(_get_system_value(key, default)))
                    for key, default in (
                        ("DNS_FALLBACK_PRIMARY", "8.8.8.8"),
                        ("DNS_FALLBACK_SECONDARY", "1.1.1.1"),
                    )
                )
            )
        except (OSError, ValueError):
            logger.warning("Cannot prepare the startup DNS fallback")
            return False
        if not any(
            line.split("#", 1)[0].strip() == "forward-tls-upstream: yes"
            for line in original.splitlines()
        ):
            return False

        fallback = "\n".join(
            (
                STARTUP_PLAIN_DNS_FALLBACK_HEADER,
                "forward-zone:",
                '    name: "."',
                "    forward-tls-upstream: no",
                "    forward-first: no",
                *(f"    forward-addr: {server}" for server in servers),
                "",
            )
        )
        if not await pre_admin_access_confirmed():
            logger.info("Startup DNS fallback requires confirmed setup mode")
            return False

        await atomic_write(
            path.with_name(f"{path.name}.dot-backup"),
            original,
            commit=False,
            skip_if_unchanged=False,
        )
        confirmed = False
        try:
            await atomic_write(path, fallback, commit=False)
            if await reload_unbound_resolver():
                confirmed = (
                    await _startup_resolver_answers(port)
                    and await pre_admin_access_confirmed()
                )
            return confirmed
        finally:
            if not confirmed:
                await atomic_write(path, original, commit=False)
                if not await reload_unbound_resolver():
                    logger.error(
                        "Could not reload the restored startup DNS configuration"
                    )


async def check_dns_and_add_fallback() -> bool:
    if IS_WINDOWS:
        return True

    from ..core.config import get_config
    from ..network.dns_filter.unbound_utils import finish_task

    port = int(get_config().dns.UNBOUND_RESOLVER_PORT)
    if await _startup_resolver_answers(port):
        return True

    try:
        return await finish_task(asyncio.create_task(_try_startup_dns_fallback(port)))
    except Exception as error:
        get_module_logger(__name__).warning("Startup DNS fallback failed: %s", error)
        return False


async def log_firewall_backend() -> str:
    from ..network.netfilter import firewall_backend, names, nft
    from ..network.netfilter.backend import configured_backend

    logger = get_module_logger(__name__)
    backend = firewall_backend()
    configured = configured_backend()
    if backend == configured:
        logger.info(f"Firewall backend: FIREWALL_BACKEND={backend}")
    else:
        logger.warning(
            f"Firewall backend: FIREWALL_BACKEND={configured} configured, "
            f"{backend} effective (device cannot run {configured} yet)"
        )
    if backend != "nftables" or IS_WINDOWS or IS_DEVELOPMENT:
        return backend
    try:
        present = await nft.chain_exists(names.SETUP_AP_INPUT)
    except Exception as exc:
        logger.error(f"Firewall backend nftables: skeleton probe failed: {exc}")
        return backend
    if present:
        logger.info(
            f"Firewall backend nftables: table {names.FAMILY} {names.TABLE} ready"
        )
    else:
        logger.error(
            f"Firewall backend nftables: table {names.FAMILY} {names.TABLE} has no "
            "skeleton (owner chains missing) - iptables-base has not loaded "
            "gadnet.nft; rules written now match nothing until it does"
        )
    return backend
