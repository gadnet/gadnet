from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .inventory import Port


@dataclass(frozen=True)
class Suggestion:
    role: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def wan_is_working(wan: Port | None) -> bool:
    return wan is not None and wan.carrier is True


def suggest_role(port: Port, *, wan: Port | None) -> Suggestion:
    if not wan_is_working(wan) and port.carrier:
        return Suggestion("wan", "no_working_uplink")
    if port.carrier is False:
        return Suggestion("lan", "no_cable_yet")
    return Suggestion("lan", "new_lan_port")
