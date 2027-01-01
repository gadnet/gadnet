import ipaddress
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..models import NetworkZone


def validate_flat_zone_scopes(
    zone: "NetworkZone", zones: dict[str, "NetworkZone"]
) -> None:
    peers = [zones[key] for key in (zone.inter_zone_access or {}) if key in zones]
    for scoped_zone in [zone, *peers]:
        start = scoped_zone.flat_mode_ip_start
        end = scoped_zone.flat_mode_ip_end
        try:
            if not start or not end:
                raise ValueError("missing flat_mode_ip_start/flat_mode_ip_end")
            first = ipaddress.IPv4Address(start)
            last = ipaddress.IPv4Address(end)
            if first > last:
                raise ValueError("range endpoints must be ordered")
        except ValueError as error:
            raise ValueError(
                f"Invalid flat-mode scope for zone '{scoped_zone.zone_id}': {error}"
            ) from error
