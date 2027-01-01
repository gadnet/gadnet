#!/usr/bin/env python3

import uuid
from datetime import UTC, datetime
from typing import Any

from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from .internal_ca import get_internal_ca_manager

logger = get_module_logger(__name__)


class ProvisioningManager:

    async def issue_device_certificate(
        self,
        username: str,
        device_mac: str,
        csr_pem: str | None = None,
        fingerprint: str = "unknown",
    ) -> dict[str, Any]:
        ca_manager = get_internal_ca_manager()

        safe_user = username[:40]
        safe_mac = device_mac.replace(":", "").lower()
        common_name = f"{safe_user}@{safe_mac}"

        if not csr_pem:
            return {
                "success": False,
                "error": "Zero Trust violation: Private key must be generated locally on the device. CSR is required.",
            }

        result = await ca_manager.sign_csr(
            csr_pem=csr_pem,
            validity_days=365,
            certificate_type="client_auth",
            override_common_name=common_name,
            client_only=True,
        )

        if result.get("success"):
            token = str(uuid.uuid4())
            provisioning_data = {
                "username": username,
                "device_mac": device_mac,
                "certificate": result["certificate"],
                "serial": result["serial_number"],
                "issued_at": datetime.now(UTC).isoformat(),
                "fingerprint": fingerprint,
            }

            await db.set(f"provisioning_token:{token}", provisioning_data, expire=600)

            await db.set(
                f"device_cert_binding:{safe_mac}",
                {
                    "user": username,
                    "serial": result["serial_number"],
                    "fingerprint": fingerprint,
                    "issued_at": provisioning_data["issued_at"],
                },
            )

            return {
                "success": True,
                "token": token,
                "common_name": common_name,
                "certificate": result["certificate"],
            }

        return {
            "success": False,
            "error": result.get("error", "Failed to issue certificate"),
        }


provisioning_manager = ProvisioningManager()
