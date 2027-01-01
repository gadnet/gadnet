#!/usr/bin/env python3

import asyncio
import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiofiles

from ..core.config import _data_subpath, get_config, router_hostname
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from .manager import certificate_manager


def _require_server_auth(policy: Any, cert: Any, ext: Any) -> None:
    from cryptography.x509.oid import ExtendedKeyUsageOID

    if ExtendedKeyUsageOID.SERVER_AUTH not in ext:
        raise ValueError("serverAuth missing from EKU")


def _verify_server_chain(leaf_cert, root_cert, intermediate_cert, cn: str) -> bool:
    from cryptography import x509
    from cryptography.x509.verification import (
        Criticality,
        ExtensionPolicy,
        PolicyBuilder,
        Store,
        VerificationError,
    )

    ee_policy = (
        ExtensionPolicy.webpki_defaults_ee()
        .require_present(x509.SubjectAlternativeName, Criticality.AGNOSTIC, None)
        .require_present(
            x509.ExtendedKeyUsage, Criticality.AGNOSTIC, _require_server_auth
        )
    )
    verifier = (
        PolicyBuilder()
        .store(Store([root_cert]))
        .extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(), ee_policy=ee_policy
        )
        .build_server_verifier(x509.DNSName(router_hostname()))
    )
    try:
        verifier.verify(leaf_cert, [intermediate_cert] if intermediate_cert else [])
        return True
    except VerificationError as exc:
        get_module_logger(__name__).warning(
            f"Server certificate chain validation failed for {cn}: {exc}"
        )
        return False


class CertificateRotationManager:

    def __init__(self):
        _sec = get_config().security
        self.rotation_enabled = getattr(_sec, "CERT_AUTO_ROTATION", True)
        self.rotation_days_before_expiry = getattr(_sec, "CERT_ROTATION_DAYS", 30)
        self.backup_dir = Path(
            getattr(_sec, "CERT_BACKUP_DIR", _data_subpath("cert_backup"))
        )
        self.max_backup_count = getattr(_sec, "CERT_MAX_BACKUPS", 10)
        self.rotation_check_interval = getattr(
            _sec, "CERT_CHECK_INTERVAL", 3600
        )
        self._rotation_task = None
        self._is_rotating = False

        self.backup_dir.mkdir(parents=True, exist_ok=True)

        get_module_logger(__name__).info(
            f"Certificate rotation manager initialized (enabled: {self.rotation_enabled})"
        )

    async def start(self):
        if not self.rotation_enabled:
            get_module_logger(__name__).info("Certificate auto-rotation is disabled")
            return

        if self._rotation_task is not None:
            get_module_logger(__name__).warning(
                "Certificate rotation manager already started"
            )
            return

        self._rotation_task = asyncio.create_task(self._rotation_monitor())
        get_module_logger(__name__).info("Certificate rotation monitoring started")

    async def stop(self):
        if self._rotation_task:
            self._rotation_task.cancel()
            try:
                await self._rotation_task
            except asyncio.CancelledError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            self._rotation_task = None
            get_module_logger(__name__).info("Certificate rotation monitoring stopped")

    async def _rotation_monitor(self):
        while True:
            try:
                await asyncio.sleep(self.rotation_check_interval)

                if self._is_rotating:
                    get_module_logger(__name__).debug(
                        "Certificate rotation already in progress, skipping check"
                    )
                    continue

                rotation_needed = await self._check_rotation_needed()
                if rotation_needed:
                    get_module_logger(__name__).info(
                        "Certificate rotation needed, initiating rotation..."
                    )
                    await self.rotate_certificates()

            except asyncio.CancelledError:
                break
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error in certificate rotation monitor: {e}"
                )
                await asyncio.sleep(60)

    async def _check_rotation_needed(self) -> bool:
        try:
            cert_info = await certificate_manager.get_certificate_info()
            if not cert_info:
                get_module_logger(__name__).warning(
                    "No certificate information available"
                )
                return True

            expiry_str = cert_info.get("not_valid_after")
            if not expiry_str:
                get_module_logger(__name__).warning(
                    "Certificate expiry date not available"
                )
                return True

            expiry_date = datetime.fromisoformat(expiry_str.replace("Z", "+00:00"))
            now = datetime.now(UTC)
            days_until_expiry = (expiry_date - now).days

            if days_until_expiry <= self.rotation_days_before_expiry:
                get_module_logger(__name__).info(
                    f"Certificate expires in {days_until_expiry} days, rotation needed"
                )
                return True

            if days_until_expiry < 0:
                get_module_logger(__name__).critical("Certificate has already expired!")
                return True

            get_module_logger(__name__).debug(
                f"Certificate valid for {days_until_expiry} more days"
            )
            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking certificate rotation need: {e}"
            )
            return False

    async def rotate_certificates(self) -> dict[str, Any]:
        if self._is_rotating:
            return {
                "success": False,
                "error": "Certificate rotation already in progress",
            }

        self._is_rotating = True
        try:
            get_module_logger(__name__).info("Starting certificate rotation process")

            backup_result = await self._backup_current_certificates()
            backup_path = backup_result.get("backup_path")
            if not backup_result["success"]:
                get_module_logger(__name__).error(
                    f"Failed to backup certificates: {backup_result['error']}"
                )

            get_module_logger(__name__).info("Generating new CA-signed certificates...")
            generation_success = (
                await certificate_manager._generate_ca_signed_server_certificate()
            )

            if not generation_success:
                get_module_logger(__name__).error(
                    "Failed to generate new CA-signed certificates"
                )

                if backup_path:
                    await self._restore_from_backup(backup_path)

                return {
                    "success": False,
                    "error": "Certificate generation failed - see logs for details",
                }

            chain_ok = await self._chain_verify_new_cert()
            if not chain_ok:
                get_module_logger(__name__).error(
                    "PKI-LOW-07: new server cert failed chain validation; "
                    "restoring from backup"
                )
                if backup_path:
                    await self._restore_from_backup(backup_path)
                return {
                    "success": False,
                    "error": "Chain validation failed for newly generated certificate",
                }

            validation_result = (
                await certificate_manager._validate_existing_certificate()
            )
            if not validation_result["valid"]:
                get_module_logger(__name__).error(
                    f"New certificate validation failed: {validation_result['error']}"
                )

                if backup_path:
                    await self._restore_from_backup(backup_path)

                return {
                    "success": False,
                    "error": f"New certificate validation failed: {validation_result['error']}",
                }

            await self._log_rotation_event(
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "old_certificate": backup_result.get("certificate_info"),
                    "new_certificate": await certificate_manager.get_certificate_info(),
                    "reason": "scheduled_rotation",
                }
            )

            await self._cleanup_old_backups()

            get_module_logger(__name__).info(
                "Certificate rotation completed successfully"
            )
            return {
                "success": True,
                "details": {},
                "backup_path": backup_path,
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Certificate rotation error: {e}")
            return {"success": False, "error": str(e)}
        finally:
            self._is_rotating = False

    async def _chain_verify_new_cert(self) -> bool:
        try:
            from cryptography import x509
            from cryptography.x509 import NameOID

            cert_path = Path(get_config().security.SERVER_CERT_PATH)
            ca_dir = Path("/etc/gadnet/ca")
            root_path = ca_dir / "root_ca.crt"
            inter_path = ca_dir / "intermediate_ca.crt"

            if not cert_path.exists() or not root_path.exists():
                get_module_logger(__name__).warning(
                    "PKI-LOW-07: cannot chain-verify — missing leaf or Root CA"
                )
                return False

            leaf_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            root_cert = x509.load_pem_x509_certificate(root_path.read_bytes())
            intermediate_cert = (
                x509.load_pem_x509_certificate(inter_path.read_bytes())
                if inter_path.exists()
                else None
            )

            cn_attrs = leaf_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            cn = cn_attrs[0].value if cn_attrs else "(server)"

            return _verify_server_chain(leaf_cert, root_cert, intermediate_cert, cn)
        except Exception as exc:
            get_module_logger(__name__).error(
                f"PKI-LOW-07: chain verification raised: {exc}"
            )
            return False

    async def _backup_current_certificates(self) -> dict[str, Any]:
        try:
            cert_path = Path(get_config().security.SERVER_CERT_PATH)
            key_path = Path(get_config().security.SERVER_KEY_PATH)

            if not cert_path.exists() or not key_path.exists():
                get_module_logger(__name__).warning(
                    "No existing certificates to backup"
                )
                return {"success": True, "message": "No certificates to backup"}

            timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            backup_path = self.backup_dir / timestamp
            backup_path.mkdir(parents=True, exist_ok=True)

            cert_info = await certificate_manager.get_certificate_info()

            shutil.copy2(cert_path, backup_path / "server.crt")
            shutil.copy2(key_path, backup_path / "server.key")

            info_file = backup_path / "cert_info.json"
            async with aiofiles.open(info_file, "w") as f:
                await f.write(json.dumps(cert_info, indent=2))

            get_module_logger(__name__).info(
                f"Certificates backed up to: {backup_path}"
            )
            return {
                "success": True,
                "backup_path": str(backup_path),
                "certificate_info": cert_info,
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Certificate backup error: {e}")
            return {"success": False, "error": str(e)}

    async def _restore_from_backup(self, backup_path: str):
        try:
            backup_dir = Path(backup_path)
            if not backup_dir.exists():
                get_module_logger(__name__).error(
                    f"Backup directory not found: {backup_path}"
                )
                return False

            cert_backup = backup_dir / "server.crt"
            if cert_backup.exists():
                shutil.copy2(cert_backup, get_config().security.SERVER_CERT_PATH)

            key_backup = backup_dir / "server.key"
            if key_backup.exists():
                shutil.copy2(key_backup, get_config().security.SERVER_KEY_PATH)

            get_module_logger(__name__).info(
                f"Certificates restored from backup: {backup_path}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Certificate restore error: {e}")
            return False

    async def _cleanup_old_backups(self):
        try:
            backup_dirs = sorted(
                [d for d in self.backup_dir.iterdir() if d.is_dir()], reverse=True
            )

            if len(backup_dirs) > self.max_backup_count:
                for old_backup in backup_dirs[self.max_backup_count :]:
                    shutil.rmtree(old_backup)
                    get_module_logger(__name__).info(
                        f"Removed old certificate backup: {old_backup}"
                    )

        except Exception as e:
            get_module_logger(__name__).error(f"Backup cleanup error: {e}")

    async def _log_rotation_event(self, event_data: dict[str, Any]):
        try:
            await db.set(
                f"cert_rotation:{datetime.now(UTC).timestamp()}",
                event_data,
                expire=86400 * 365,
            )

            get_module_logger(__name__).info(
                "Certificate rotation event logged for audit"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to log rotation event: {e}")


certificate_rotation_manager = CertificateRotationManager()
