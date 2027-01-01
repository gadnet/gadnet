#!/usr/bin/env python3

import asyncio
import ipaddress
from pathlib import Path
from typing import Any

from api.infrastructure.logging.logger_factory import get_module_logger

try:
    import geoip2.database
    import geoip2.errors
except ImportError:
    geoip2 = None

_logger = get_module_logger(__name__)

GEOIP_DB_PATH = Path("data/geoip/GeoLite2-Country.mmdb")


class GeoIPService:

    def __init__(self) -> None:
        self._reader: Any = None
        self._available = False

    async def initialize(self) -> None:
        if not GEOIP_DB_PATH.exists():
            _logger.info(
                f"GeoIP database not found at {GEOIP_DB_PATH} "
                "- country lookups will be unavailable"
            )
            return

        if geoip2 is None:
            _logger.warning(
                "geoip2 package not installed - country lookups will be unavailable"
            )
            return

        try:
            self._reader = await asyncio.to_thread(
                geoip2.database.Reader, str(GEOIP_DB_PATH)
            )
            self._available = True
            _logger.info("GeoIP service initialized")
        except Exception as e:
            _logger.warning(f"Failed to load GeoIP database: {e}")

    def lookup_country(
        self, ip: str, *, include_registered: bool = False
    ) -> dict[str, str] | None:
        if not self._available or not self._reader:
            return None

        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_reserved:
                return None
        except ValueError:
            return None

        try:
            response = self._reader.country(ip)
            country = response.country
            if country and country.iso_code:
                return {
                    "country_code": country.iso_code,
                    "country_name": country.name or country.iso_code,
                }
            if include_registered:
                registered = response.registered_country
                if registered and registered.iso_code:
                    return {
                        "country_code": registered.iso_code,
                        "country_name": registered.name or registered.iso_code,
                        "country_source": "registered",
                    }
        except geoip2.errors.AddressNotFoundError:
            return None
        except Exception as e:
            _logger.debug(f"GeoIP lookup error for {ip}: {e}")

        return None

    async def reinitialize(self) -> None:
        self.close()
        await self.initialize()

    def get_status(self) -> dict:
        status = {
            "available": self._available,
            "db_exists": GEOIP_DB_PATH.exists(),
            "db_size_bytes": None,
            "db_modified_at": None,
        }
        if status["db_exists"]:
            stat = GEOIP_DB_PATH.stat()
            status["db_size_bytes"] = stat.st_size
            status["db_modified_at"] = stat.st_mtime
        return status

    @property
    def available(self) -> bool:
        return self._available

    def close(self) -> None:
        if self._reader:
            try:
                self._reader.close()
            except Exception as e:
                _logger.debug(f"GeoIP close error: {e}")
            self._reader = None
            self._available = False
            _logger.info("GeoIP service closed")


geoip_service = GeoIPService()

__all__ = ["GeoIPService", "geoip_service"]
