from typing import Any

from ...core.config import _get_system_value as _sys
from ...core.config import get_config
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger("api.admin.pwa")


async def _resolve_top_talker(top_talker: Any) -> Any:
    _talker_id = top_talker.get("device_id") if isinstance(top_talker, dict) else None
    if _talker_id:
        try:
            from ...devices.identity import resolve_identity_for_device_id

            identity = await resolve_identity_for_device_id(str(_talker_id))
            if identity is not None:
                top_talker = {
                    **top_talker,
                    "name": identity.name,
                    "identity": identity.to_public_dict(),
                }
        except Exception as _name_exc:
            _logger.debug(
                "traffic_summary talker name lookup failed",
                exc_info=_name_exc,
            )
    return top_talker


async def get_traffic_summary() -> dict[str, Any]:
    try:
        mon = get_config().monitoring
        mode = mon.TRAFFIC_ACCT_MODE
        enabled = mode != "off"
        if not enabled:
            from ...core.config import IS_DEVELOPMENT

            if IS_DEVELOPMENT:
                from api.dev.seed import _seed_is_enabled

                if _seed_is_enabled():
                    enabled = True
                    mode = "per-device"
        if not enabled:
            return {"enabled": False, "mode": mode}

        from ...network.traffic_accounting.aggregator import (
            traffic_destinations_aggregator,
        )

        top_n = max(1, int(_sys("DASHBOARD_TRAFFIC_TOP_N", 5, int)))
        target = None
        if mode == "aggregate":
            from ...core.database_keys import DatabaseKeys

            target = DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID
        from ...network.traffic_accounting.classify import normalize_classes

        hours = max(1, int(_sys("DASHBOARD_TRAFFIC_HOURS", 24, int)))
        classes = normalize_classes(
            str(_sys("DASHBOARD_TRAFFIC_TYPES", "internet", str))
        )
        result = await traffic_destinations_aggregator.get_cached(
            target,
            limit=top_n,
            direction="both",
            hours=hours,
            classes=classes,
        )
        summary = result.get("summary") or {}
        top_talker = summary.get("top_talker")
        top_talker = await _resolve_top_talker(top_talker)
        top_destinations = [
            {
                "domain": item.get("domain"),
                "ip": item.get("ip"),
                "bytes_total": (
                    int(item.get("bytes_out") or 0) + int(item.get("bytes_in") or 0)
                ),
                "country_code": item.get("country_code"),
            }
            for item in (result.get("items") or [])[:top_n]
        ]
        return {
            "enabled": True,
            "mode": mode,
            "total_bytes_out": summary.get("total_bytes_out", 0),
            "total_bytes_in": summary.get("total_bytes_in", 0),
            "unique_destinations": summary.get("unique_destinations", 0),
            "total_connections": summary.get("total_connections", 0),
            "top_talker": top_talker,
            "top_destinations": top_destinations,
            "classes": result.get("classes") or list(classes),
            "window": result.get("window"),
            "by_class": result.get("by_class") or {},
            "series": result.get("series") or [],
            "volume_basis": result.get("volume_basis"),
            "aggregated_at": result.get("aggregated_at"),
        }
    except Exception as e:
        _logger.warning(f"traffic_summary panel failed: {e}", exc_info=True)
        return {"enabled": False, "unavailable": True}


async def get_dns_summary() -> dict[str, Any]:
    try:
        from ...network.dns_filter.dns_stats import dns_stats_aggregator

        stats = await dns_stats_aggregator.get_stats(top_n=5)
        return {
            "qps": stats.get("qps", 0.0),
            "queries_24h": stats.get("queries_24h", 0),
            "blocked_24h": stats.get("blocked_24h", 0),
            "allowed_24h": stats.get("allowed_24h", 0),
            "top_blocked": stats.get("top_blocked", []),
        }
    except Exception as e:
        _logger.warning(f"dns_summary panel failed: {e}", exc_info=True)
        return {"qps": 0.0, "unavailable": True}


async def get_ai_summary() -> dict[str, Any]:
    try:
        from ...network.ai_access import service as ai_service
        from ...network.ai_access.catalog import load_catalog
        from ...network.ai_access.usage import (
            attach_devices,
            read_usage_with_daily,
            summarise_usage,
            usage_enabled,
        )

        enabled = usage_enabled()
        summary: dict = {}
        if enabled:
            rows, _daily = await read_usage_with_daily(1)
            await attach_devices(rows)
            summary = summarise_usage(rows, top=3)
        catalog = load_catalog()
        top_services = []
        for item in summary.get("top_services", []):
            svc = catalog.get(item["service"])
            top_services.append(
                {
                    "id": item["service"],
                    "name": svc.name if svc else item["service"],
                    "queries": item["queries"],
                    "blocked": item["blocked"],
                }
            )
        policy = await ai_service.load_policy()
        everyone = next(
            (r for r in policy.rules if r.scope == "all" and r.enabled),
            None,
        )
        state = await ai_service.status()
        return {
            "enabled": enabled,
            "queries_today": summary.get("queries", 0),
            "blocked_today": summary.get("blocked", 0),
            "services_used": summary.get("services_used", 0),
            "devices": summary.get("devices", 0),
            "top_services": top_services,
            "active_rules": len(state.get("active_rules") or []),
            "default_mode": everyone.mode if everyone else None,
        }
    except Exception as e:
        _logger.warning(f"ai_summary panel failed: {e}", exc_info=True)
        return {"enabled": False, "unavailable": True}


async def get_connection_geography() -> dict[str, Any]:
    try:
        from ...network.connection_geography import (
            connection_geography_aggregator,
        )

        return await connection_geography_aggregator.get_cached()
    except Exception as e:
        _logger.warning(f"Error getting connection geography: {e}", exc_info=True)
        return {
            "countries": [],
            "total_connections": 0,
            "total_countries": 0,
            "geoip_available": False,
            "aggregated_at": None,
        }
