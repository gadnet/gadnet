from __future__ import annotations

from ..core.config import WPAgentConfig
from . import store
from .errors import WPAgentForbiddenError
from .models import HostSettings, WPAgentRecord


def default_settings() -> HostSettings:
    cfg = WPAgentConfig()
    return HostSettings(
        cert_validity_days=min(max(cfg.WP_AGENT_CERT_VALIDITY_DAYS, 1), 100),
        allowed_zones=list(cfg.WP_AGENT_ALLOWED_ZONES),
        tunnel_enabled=bool(cfg.WP_AGENT_TUNNEL_ENABLED),
        tunnel_require_mtls=bool(cfg.WP_AGENT_TUNNEL_REQUIRE_MTLS),
        vuln_check_enabled=bool(cfg.WP_AGENT_VULN_CHECK_ENABLED),
        site_check_enabled=bool(cfg.WP_AGENT_SITE_CHECK_ENABLED),
    )


def settings_of(record: WPAgentRecord) -> HostSettings:
    return record.settings or default_settings()


async def direct_zones() -> list[str]:
    zones: set[str] = set()
    for record in await store.list_agents():
        if record.transport_mode == "direct" and record.status != "revoked":
            zones.update(settings_of(record).allowed_zones)
    return sorted(zones)


async def require_allowed_zone(record: WPAgentRecord, source_ip: str) -> None:
    from ..network.zones import zone_manager

    zone = await zone_manager.get_zone_for_ip(source_ip)
    if (zone or "").lower() not in settings_of(record).allowed_zones:
        raise WPAgentForbiddenError("zone_not_allowed")


__all__ = [
    "default_settings",
    "direct_zones",
    "require_allowed_zone",
    "settings_of",
]
