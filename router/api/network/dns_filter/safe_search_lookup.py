import asyncio
from ipaddress import ip_address, ip_network

from ...core.database import get_db
from ...core.database_keys import DatabaseKeys
from .category_manager import category_manager
from .device_keys import normalize_device_key
from .domain_lookup import _host_key
from .models import DNSFilterSettings
from .unbound_config_generator import (
    _DnsScopeAddresses,
    _SafeSearchTargets,
    safe_search_netblocks,
)


async def _settings() -> DNSFilterSettings:
    (data,) = await get_db().mget_primary([DatabaseKeys.dns_settings_key()])
    return (
        DNSFilterSettings.model_validate(data)
        if data is not None
        else DNSFilterSettings()
    )


async def safe_search_for_client(
    *, client_ip: str | None = None, device_key: str | None = None
) -> dict | None:
    settings, policies, assignments, inputs = await asyncio.gather(
        _settings(),
        category_manager.list_policies(include_templates=False, primary_only=True),
        category_manager.list_policy_assignments(primary_only=True),
        category_manager._build_zone_inputs(require_zones=True, confirm_topology=True),
    )
    zones, devices, accounts = inputs
    address = (
        devices.get(normalize_device_key(device_key) or device_key)
        if device_key is not None
        else client_ip
    )
    host = _host_key(address)
    if host is None:
        return None
    ip = ip_address(host)
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
        return None
    if not any(
        ip in ip_network(netblock, strict=False)
        for networks in zones.values()
        for netblock in networks
    ) and not any(_host_key(value) == host for value in devices.values()):
        return None

    targets = category_manager._safe_search_from_settings(
        policies, assignments, settings
    )
    scopes = {"router_wide"} if targets.router_wide else set()
    if not targets.router_wide:
        matching_accounts = {
            account: ips
            for account, ips in accounts.items()
            if any(_host_key(value) == host for value in ips)
        }
        roles = (
            await category_manager._build_role_ips(
                matching_accounts, require_complete=True
            )
            if targets.roles
            else {}
        )
        scopes.update(
            scope
            for scope, netblock in safe_search_netblocks(
                _SafeSearchTargets(
                    targets.zones, targets.devices, targets.users, targets.roles, False
                ),
                _DnsScopeAddresses(zones, devices, matching_accounts, roles),
            )
            if ip in ip_network(netblock, strict=False)
        )
    return {
        "enabled": bool(scopes),
        "scopes": sorted(scopes),
        "youtube_mode": (
            ("strict" if targets.youtube_strict else "moderate") if scopes else None
        ),
    }
