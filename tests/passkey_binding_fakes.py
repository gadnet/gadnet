from datetime import UTC, datetime, timedelta
from typing import Any

from api.certificates.network.ip_binding import CertificateIPBinding


async def confirmed_passkey_binding(**kwargs: Any) -> CertificateIPBinding:
    now = datetime.now(UTC)
    duration = kwargs.get("duration_hours", 0)
    verified = kwargs.get("two_fa_verified", False)
    return CertificateIPBinding(
        certificate_serial=kwargs["certificate_serial"],
        device_uuid=kwargs.get("device_uuid"),
        username=kwargs.get("username"),
        user_uuid=kwargs.get("user_uuid"),
        ip_address=kwargs["ip_address"],
        zone=kwargs["zone"],
        expires_at=now + timedelta(hours=duration) if duration > 0 else None,
        firewall_rule_id="forward" if kwargs.get("create_firewall_rule") else None,
        two_fa_verified=verified,
        two_fa_method=kwargs.get("two_fa_method"),
        two_fa_verified_at=now if verified else None,
    )
