#!/usr/bin/env python3

import asyncio
from collections import defaultdict
from datetime import UTC, datetime

from api.infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

CACHE_KEY = "dashboard:connection_geography"
CACHE_TTL_SECONDS = 60


def _build_geography(observed: list, geoip_service) -> dict:
    countries: dict[str, dict] = defaultdict(
        lambda: {
            "country_code": "",
            "country_name": "",
            "connection_count": 0,
            "ips": set(),
            "domains": set(),
            "last_seen": None,
        }
    )

    for obs in observed:
        geo = geoip_service.lookup_country(obs.destination_ip)
        if geo is None:
            geo = {"country_code": "XX", "country_name": "Unknown / Private"}

        code = geo["country_code"]
        entry = countries[code]
        entry["country_code"] = code
        entry["country_name"] = geo["country_name"]
        entry["connection_count"] += obs.hit_count
        entry["ips"].add(obs.destination_ip)
        if obs.server_name:
            entry["domains"].add(obs.server_name)

        obs_last = obs.last_seen
        if entry["last_seen"] is None or obs_last > entry["last_seen"]:
            entry["last_seen"] = obs_last

    country_list = []
    for entry in countries.values():
        ips = sorted(entry["ips"])
        domains = sorted(entry["domains"])
        country_list.append(
            {
                "country_code": entry["country_code"],
                "country_name": entry["country_name"],
                "connection_count": entry["connection_count"],
                "unique_ips": len(ips),
                "top_ips": ips[:5],
                "unique_domains": len(domains),
                "top_domains": domains[:5],
                "last_seen": (
                    entry["last_seen"].isoformat() if entry["last_seen"] else None
                ),
            }
        )

    country_list.sort(key=lambda c: c["connection_count"], reverse=True)

    return {
        "countries": country_list,
        "total_connections": sum(c["connection_count"] for c in country_list),
        "total_countries": len(country_list),
        "geoip_available": geoip_service.available,
        "aggregated_at": datetime.now(UTC).isoformat(),
    }


class ConnectionGeographyAggregator:

    async def aggregate(self) -> dict:
        from .geoip_service import geoip_service
        from .tls_fingerprint.manager import tls_fingerprint_manager

        observed = await tls_fingerprint_manager.list_observed(limit=1000)

        result = await asyncio.to_thread(_build_geography, observed, geoip_service)

        try:
            from api.core.database import db

            await db.set(CACHE_KEY, result, expire=CACHE_TTL_SECONDS)
        except Exception as e:
            _logger.debug(f"Failed to cache connection geography: {e}")

        return result

    async def get_cached(self) -> dict:
        try:
            from api.core.database import db

            cached = await db.get(CACHE_KEY)
            if cached:
                return cached
        except Exception as e:
            _logger.debug(f"Cache retrieval failed, will aggregate fresh: {e}")

        return await self.aggregate()


connection_geography_aggregator = ConnectionGeographyAggregator()

__all__ = ["ConnectionGeographyAggregator", "connection_geography_aggregator"]
