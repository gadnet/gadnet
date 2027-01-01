from __future__ import annotations

import asyncio
import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

TRUNK_KEY = "PORT_TRUNK_CONFIG"
_ZONE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
SYSFS_ROOT = "/sys"


@dataclass
class TrunkConfig:
    native: str = "lan"
    tagged: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "native": self.native,
            "tagged": [{"zone": z, "vid": v} for z, v in sorted(self.tagged.items())],
        }


def _reserved_vid(vid: int) -> bool:
    from ..zones.models import RESERVED_ZONE_VLAN_IDS

    return vid in RESERVED_ZONE_VLAN_IDS


def parse_trunk_value(raw: str) -> TrunkConfig | None:
    cfg = TrunkConfig()
    for part in raw.split(";"):
        key, sep, value = part.partition(":")
        if not sep:
            continue
        if key == "native" and (value in ("lan", "none") or _ZONE_ID_RE.match(value)):
            cfg.native = value
        elif key == "tagged":
            for item in value.split(","):
                zone, slash, vid = item.partition("/")
                if not (
                    slash
                    and _ZONE_ID_RE.match(zone)
                    and vid.isdigit()
                    and 1 <= int(vid) <= 4094
                ):
                    continue
                if _reserved_vid(int(vid)):
                    logger.warning(
                        "Trunk entry %s/%s skipped: VLAN %s is the switch's "
                        "untagged LAN",
                        zone,
                        vid,
                        vid,
                    )
                    continue
                cfg.tagged[zone] = int(vid)
    try:
        validate_trunk(cfg)
    except ValueError:
        return None
    return cfg


def format_trunk_value(cfg: TrunkConfig) -> str:
    tagged = ",".join(f"{z}/{v}" for z, v in sorted(cfg.tagged.items()))
    return f"native:{cfg.native};tagged:{tagged}"


def parse_all(raw: str | None) -> dict[str, TrunkConfig]:
    from .store import normalise_mac

    out: dict[str, TrunkConfig] = {}
    for token in str(raw or "").split():
        mac, sep, value = token.partition("=")
        if not sep:
            continue
        try:
            key = normalise_mac(mac)
        except ValueError:
            continue
        cfg = parse_trunk_value(value)
        if cfg is not None:
            out[key] = cfg
    return out


def format_all(configs: dict[str, TrunkConfig]) -> str:
    return " ".join(
        f"{mac}={format_trunk_value(c)}" for mac, c in sorted(configs.items())
    )


def validate_trunk(cfg: TrunkConfig) -> None:
    vids = list(cfg.tagged.values())
    if len(vids) != len(set(vids)):
        raise ValueError("each VLAN id may carry only one zone on a port")
    if any(not 1 <= v <= 4094 for v in vids):
        raise ValueError("VLAN ids are 1-4094 (IEEE 802.1Q)")
    for vid in vids:
        if _reserved_vid(vid):
            raise ValueError(
                f"GADNET reserves VLAN {vid} for its untagged LAN; "
                "choose 2-4094 for a tagged zone"
            )
    if cfg.native in cfg.tagged:
        raise ValueError("a zone cannot be both untagged and tagged on one port")
    if not cfg.tagged and cfg.native in ("lan", "none"):
        raise ValueError("a trunk needs at least one tagged zone")


def subif_name(mac: str, vid: int) -> str:
    return f"p{mac.replace(':', '')[-6:]}.{vid}"


def subif_collisions(
    configs: dict[str, TrunkConfig], mac: str, cfg: TrunkConfig
) -> list[str]:
    taken = {
        subif_name(other, vid)
        for other, other_cfg in configs.items()
        if other != mac
        for vid in other_cfg.tagged.values()
    }
    return sorted(
        name
        for name in (subif_name(mac, v) for v in cfg.tagged.values())
        if name in taken
    )


def physical_of(ifname: str, sysfs_root: str = SYSFS_ROOT) -> str:
    base = os.path.join(sysfs_root, "class", "net", ifname)
    try:
        for entry in os.listdir(base):
            if entry.startswith("lower_"):
                return entry[len("lower_") :]
    except OSError:
        pass
    return ifname


def vlan_mode() -> bool:
    try:
        from ..zones.manager import zone_manager

        return not zone_manager._is_flat_mode()
    except Exception:  # noqa: BLE001
        return False


def zones() -> dict[str, dict[str, Any]]:
    try:
        from ..zones.manager import zone_bridge_name, zone_manager
        from ..zones.models import NetworkTopology

        flat = getattr(zone_manager, "_topology", None) == NetworkTopology.FLAT_NETWORK
        out: dict[str, dict[str, Any]] = {}
        for zone_id, zone in zone_manager.zones.items():
            out[zone_id] = {
                "id": zone_id,
                "name": getattr(zone, "zone_name", None) or zone_id,
                "bridge": zone.bridge_name or zone_bridge_name(zone_id),
                "vlan_id": zone.vlan_id,
                "interface": getattr(zone, "interface_name", None),
                "subnet": getattr(zone, "subnet", None),
                "gateway": getattr(zone, "default_gateway", None),
                "dhcp_range_start": getattr(zone, "dhcp_range_start", None),
                "dhcp_range_end": getattr(zone, "dhcp_range_end", None),
                "flat_range": (
                    (
                        getattr(zone, "flat_mode_ip_start", None),
                        getattr(zone, "flat_mode_ip_end", None),
                    )
                    if flat
                    else None
                ),
            }
        return out
    except Exception:  # noqa: BLE001
        return {}


def ports_using_zone(zone_id: str) -> list[str]:
    from . import store

    macs = {mac for mac, pin in store.read_pins().items() if pin == f"zone:{zone_id}"}
    for mac, cfg in parse_all(store.read_conf(TRUNK_KEY)).items():
        if cfg.native == zone_id or zone_id in cfg.tagged:
            macs.add(mac)
    return sorted(macs)


def zone_bridges() -> list[str]:
    return sorted({z["bridge"] for z in zones().values() if z.get("bridge")})


async def suggest_segment() -> dict[str, Any]:
    from ...core.config import _get_system_value
    from . import store

    known = zones()
    local_subnets = [
        str(_get_system_value(key, "") or "")
        for key in ("ROUTER_SUBNET", "SETUP_AP_SUBNET")
    ]
    trunks = store.read_conf(TRUNK_KEY)
    return await asyncio.to_thread(
        _build_segment_suggestion, known, local_subnets, trunks
    )


def _build_segment_suggestion(
    known: dict[str, dict[str, Any]], local_subnets: list[str], trunks: str
) -> dict[str, Any]:
    from ..zones.manager import _wan_ipv4_networks

    used_vids = {int(z["vlan_id"]) for z in known.values() if z.get("vlan_id")}
    for cfg in parse_all(trunks).values():
        used_vids.update(cfg.tagged.values())
    taken: list[ipaddress.IPv4Network] = []
    raws = [z.get("subnet") for z in known.values()]
    raws.extend(local_subnets)
    raws.extend(_wan_ipv4_networks())
    for raw in raws:
        try:
            taken.append(ipaddress.IPv4Network(str(raw), strict=False))
        except ValueError:
            continue

    def free(net: ipaddress.IPv4Network) -> bool:
        return not any(net.overlaps(t) for t in taken)

    vid = next((v for v in range(2, 4095) if v not in used_vids), None)
    candidates = ([vid] if vid and vid <= 254 else []) + list(range(2, 255))
    subnet = next(
        (
            net
            for n in candidates
            if free(net := ipaddress.IPv4Network(f"192.168.{n}.0/24"))
        ),
        None,
    )
    if subnet is None:
        return {"vlan_id": vid, "subnet": None}
    base = subnet.network_address
    return {
        "vlan_id": vid,
        "subnet": str(subnet),
        "gateway": str(base + 1),
        "dhcp_range_start": str(base + 100),
        "dhcp_range_end": str(base + 200),
    }
