from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from ...core.admin_state import is_admin_configured
from ...core.config import get_config
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from ..zones.models import DeviceZoneAssignment, NetworkZone
    from ..zones.services.device_service import DeviceService
    from ..zones.services.firewall_service import FirewallService

_logger = get_module_logger(__name__)


async def default_for_owner(owner_username: str | None) -> bool:
    if not owner_username:
        return False
    try:
        from ...auth.roles.store import normalise_slugs, role_store
        from ...core.database import db

        row = await db.get_user_by_username(owner_username)
        if not row:
            return False
        slugs = normalise_slugs(row.get("policy_roles") or [])
        if not slugs:
            return False
        defaults = await role_store.defaults_for(slugs)
        return bool(defaults.browser_only_default)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"browser-only default lookup for {owner_username!r}: {exc}")
        return False


class BrowserOnlyManager:

    def __init__(
        self,
        *,
        device_service: DeviceService,
        firewall_service: FirewallService,
        zones_dict: dict[str, NetworkZone],
    ) -> None:
        self._device_service = device_service
        self._firewall_service = firewall_service
        self._zones = zones_dict
        self._lock = asyncio.Lock()
        self._last_macs: list[str] | None = None
        self.last_init_error: str | None = None

    def enforced_macs(self) -> list[str]:
        return list(self._last_macs or ())

    def last_applied_macs(self) -> tuple[str, ...] | None:
        return tuple(self._last_macs) if self._last_macs is not None else None

    async def collect_devices(
        self, *, raise_on_error: bool = False
    ) -> list[DeviceZoneAssignment]:
        flagged: list[DeviceZoneAssignment] = []
        options = {"raise_on_error": True} if raise_on_error else {}
        for zone_id in list(self._zones):
            for d in await self._device_service.get_zone_devices(zone_id, **options):
                if getattr(d, "browser_only", False):
                    flagged.append(d)
        return flagged

    async def reapply(self, *, reason: str) -> tuple[bool, str]:
        async with self._lock:
            try:
                result = await self._reapply_locked(reason=reason)
            except (Exception, asyncio.CancelledError) as exc:
                self.last_init_error = (str(exc) or type(exc).__name__)[:500]
                raise
            self.last_init_error = None if result[0] else result[1][:500]
            return result

    async def reconcile_on_boot(self) -> tuple[bool, str]:
        from .firewall_extension import block_browser_only_devices, flagged_macs

        async with self._lock:
            macs: list[str] = []
            guarded = False
            try:
                if await is_admin_configured():
                    macs = flagged_macs(await self.collect_devices())
                    await block_browser_only_devices(
                        firewall_service=self._firewall_service,
                        macs=macs,
                    )
                    guarded = True
                result = await self._reapply_locked(reason="boot reconcile")
                if guarded and not result[0]:
                    await block_browser_only_devices(
                        firewall_service=self._firewall_service, macs=macs
                    )
            except (Exception, asyncio.CancelledError) as exc:
                self.last_init_error = (str(exc) or type(exc).__name__)[:500]
                if guarded:
                    await block_browser_only_devices(
                        firewall_service=self._firewall_service, macs=macs
                    )
                raise
            self.last_init_error = None if result[0] else result[1][:500]
            return result

    async def _reapply_locked(self, *, reason: str) -> tuple[bool, str]:
        from ..dns_filter.dnsmasq_ipset_generator import (
            sync_os_allowlist_ipsets,
            warm_seed_os_allowlist_ipsets,
        )
        from .firewall_extension import (
            apply_browser_onboarding,
            apply_browser_only_rules,
            flagged_macs,
        )
        from .onboarding import onboarding_probe_hosts

        admin_configured = await is_admin_configured()
        network = get_config().network
        await audit_logger.log_event(
            "browser_only:reapply_started",
            details={"reason": reason, "admin_configured": admin_configured},
            severity="INFO",
        )

        macs: list[str] = []
        if admin_configured:
            macs = flagged_macs(await self.collect_devices())

        domains = network.browser_os_allow_domains_list if admin_configured else []
        try:
            if await sync_os_allowlist_ipsets(domains):
                await self._restart_dnsmasq()
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"browser-only: ipset config sync failed: {exc}")

        await self._firewall_service._detect_wan_interface()
        ok, msg = await apply_browser_only_rules(
            firewall_service=self._firewall_service,
            enabled=admin_configured,
            macs=macs,
        )
        if not ok:
            await audit_logger.log_event(
                "browser_only:reapply_failed",
                details={"reason": reason, "error": msg},
                severity="ERROR",
            )
            return (False, msg)
        self._last_macs = macs
        try:
            await apply_browser_onboarding(
                self._firewall_service, macs if onboarding_probe_hosts(domains) else []
            )
        except Exception as exc:
            _logger.warning(f"browser-only: onboarding redirect not applied: {exc}")

        if admin_configured and macs:
            try:
                await warm_seed_os_allowlist_ipsets(
                    domains, network.browser_os_allow_cidrs_list
                )
            except Exception as exc:  # noqa: BLE001
                _logger.warning(f"browser-only: ipset warm-seed failed: {exc}")

        await audit_logger.log_event(
            "browser_only:reapply_completed",
            details={"reason": reason, "devices": len(macs)},
            severity="INFO",
        )
        return (True, msg)

    async def _restart_dnsmasq(self) -> None:
        try:
            from ..zones.manager import zone_manager

            dhcp_svc = getattr(zone_manager, "_dhcp_svc", None)
            if dhcp_svc is not None:
                await dhcp_svc.restart_dnsmasq()
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"browser-only: dnsmasq restart failed (non-fatal): {exc}")


def get_browser_only_manager() -> BrowserOnlyManager | None:
    from ..zones.manager import zone_manager

    return getattr(zone_manager, "_browser_only_manager", None)


__all__ = ["BrowserOnlyManager", "default_for_owner", "get_browser_only_manager"]
