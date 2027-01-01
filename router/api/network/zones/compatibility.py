from collections.abc import Iterable
from typing import Any


def simulator_zone_matrix(records: Iterable[Any]) -> dict[str, bool]:
    from ..ui.network_map import NetworkSecurityValidator

    matrix = {
        f"{source},{destination}": allowed
        for (
            source,
            destination,
        ), allowed in NetworkSecurityValidator.ZONE_COMPATIBILITY.items()
    }
    for record in records:
        if not isinstance(record, dict):
            continue
        source = record.get("zone_id")
        access = record.get("inter_zone_access")
        if not isinstance(source, str) or not source or not isinstance(access, dict):
            continue
        for destination, allowed in access.items():
            if isinstance(destination, str):
                matrix[f"{source},{destination}"] = bool(allowed)
    return matrix
