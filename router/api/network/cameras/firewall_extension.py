from __future__ import annotations

from typing import TYPE_CHECKING

from ...core.config import get_config
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ..netfilter import nft
from ..netfilter.expr import addr as nft_addr
from ..netfilter.expr import addr_family, anon_set, comment, port, ports
from ..netfilter.expr import mac as nft_mac
from .models import CameraMode

if TYPE_CHECKING:
    from ..zones.services.firewall_service import FirewallService

_logger = get_module_logger(__name__)

CAMERA_PINHOLE_CHAIN = "CAMERA_PINHOLE"

WS_DISCOVERY_GROUP_V4 = "239.255.255.250"
WS_DISCOVERY_GROUP_V6 = "ff02::c"
WS_DISCOVERY_PORT = "3702"


def _macs(devices: list) -> list[str]:
    out: list[str] = []
    for d in devices:
        mac = getattr(d, "device_mac", None)
        if mac and mac not in out:
            out.append(mac)
    return out


def pinhole_ports_from_config() -> list[str]:
    return [
        p.strip()
        for p in str(get_config().network.CAMERA_PINHOLE_PORTS).split(",")
        if p.strip()
    ]


def recorder_discovery_from_config() -> bool:
    return bool(
        getattr(get_config().network, "CAMERA_RECORDER_DISCOVERY_ENABLED", False)
    )


def _emit_pinhole_rules(
    *,
    family: str,
    mode: CameraMode,
    cameras: list,
    recorders: list,
    pinhole_ports: list[str],
    allow_recorder_discovery: bool,
) -> list[list[str]]:
    rules: list[list[str]] = []
    want_v6 = family == "ipv6"

    if mode in ("discover", "preview"):
        recorder_macs = _macs(recorders)
        for cam in cameras:
            cam_mac = getattr(cam, "device_mac", None)
            cam_ip = getattr(cam, "current_ip", None)
            if not cam_mac or not cam_ip:
                continue
            if (":" in cam_ip) != want_v6:
                continue

            for rec_mac in recorder_macs:
                for port in pinhole_ports:
                    rules.append(
                        [
                            "-p",
                            "tcp",
                            "--dport",
                            port,
                            "-d",
                            cam_ip,
                            "-m",
                            "mac",
                            "--mac-source",
                            rec_mac,
                            "-j",
                            "ACCEPT",
                        ]
                    )

            rules.append(
                [
                    "-s",
                    cam_ip,
                    "-m",
                    "mac",
                    "--mac-source",
                    cam_mac,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-j",
                    "ACCEPT",
                ]
            )

        if allow_recorder_discovery:
            group = WS_DISCOVERY_GROUP_V6 if want_v6 else WS_DISCOVERY_GROUP_V4
            for rec_mac in recorder_macs:
                rules.append(
                    [
                        "-p",
                        "udp",
                        "--dport",
                        WS_DISCOVERY_PORT,
                        "-d",
                        group,
                        "-m",
                        "mac",
                        "--mac-source",
                        rec_mac,
                        "-j",
                        "ACCEPT",
                    ]
                )

    rules.append(["-j", "RETURN"])
    return rules


def _valid_ports(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        try:
            ports([v])
        except ValueError:
            _logger.warning(f"camera pinhole: skipped malformed port {str(v)[:32]!r}")
            continue
        out.append(v)
    return out


def _emit_pinhole_nft(
    *,
    mode: CameraMode,
    cameras: list,
    recorders: list,
    pinhole_ports: list[str],
    allow_recorder_discovery: bool,
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"ipv4": [], "ipv6": []}
    if mode not in ("discover", "preview"):
        return out
    tag = comment("gadnet:camera_pinhole")
    recorder_macs: list[str] = []
    for raw in _macs(recorders):
        try:
            recorder_macs.append(nft_mac(raw))
        except ValueError:
            _logger.warning(
                f"camera pinhole: skipped malformed recorder MAC {str(raw)[:32]!r}"
            )
    recorder_macs = list(dict.fromkeys(recorder_macs))
    good_ports = _valid_ports(pinhole_ports)
    for cam in cameras:
        raw_mac = getattr(cam, "device_mac", None)
        raw_ip = getattr(cam, "current_ip", None)
        if not raw_mac or not raw_ip:
            continue
        try:
            cam_mac = nft_mac(raw_mac)
            cam_ip = nft_addr(raw_ip)
        except ValueError:
            _logger.warning(
                f"camera pinhole: skipped camera with malformed MAC/IP "
                f"{str(raw_mac)[:32]!r}/{str(raw_ip)[:48]!r}"
            )
            continue
        fam = addr_family(cam_ip)
        rules = out["ipv6" if fam == "ip6" else "ipv4"]
        if recorder_macs and good_ports:
            rules.append(
                f"{fam} daddr {cam_ip} tcp dport {ports(good_ports)} "
                f"ether saddr {anon_set(recorder_macs)} counter accept {tag}"
            )
        rules.append(
            f"{fam} saddr {cam_ip} ether saddr {cam_mac} ct state established,related "
            f"counter accept {tag}"
        )
    if allow_recorder_discovery and recorder_macs:
        for family, fam, group in (
            ("ipv4", "ip", WS_DISCOVERY_GROUP_V4),
            ("ipv6", "ip6", WS_DISCOVERY_GROUP_V6),
        ):
            out[family].append(
                f"{fam} daddr {group} udp dport {port(WS_DISCOVERY_PORT)} "
                f"ether saddr {anon_set(recorder_macs)} counter accept {tag}"
            )
    return out


async def apply_camera_firewall_rules(
    *,
    firewall_service: FirewallService,
    mode: CameraMode,
    cameras: list,
    recorders: list,
) -> tuple[bool, str]:
    pinhole_ports = pinhole_ports_from_config()
    allow_recorder_discovery = recorder_discovery_from_config()

    rule_counts = {"ipv4": 0, "ipv6": 0}
    try:
        by_family = _emit_pinhole_nft(
            mode=mode,
            cameras=cameras,
            recorders=recorders,
            pinhole_ports=pinhole_ports,
            allow_recorder_discovery=allow_recorder_discovery,
        )
        rule_counts = {fam: len(rules) for fam, rules in by_family.items()}
        await nft.replace_chain(
            CAMERA_PINHOLE_CHAIN, [*by_family["ipv4"], *by_family["ipv6"]]
        )
    except Exception as exc:  # noqa: BLE001
        return (False, f"camera firewall apply failed: {exc!r}")

    if mode == "disabled":
        await audit_logger.log_event(
            "cameras:firewall_pinhole_removed",
            details={"mode": mode},
            severity="INFO",
        )
    else:
        await audit_logger.log_event(
            "cameras:firewall_pinhole_applied",
            details={
                "mode": mode,
                "v4_rules": rule_counts["ipv4"],
                "v6_rules": rule_counts["ipv6"],
                "pinhole_ports": pinhole_ports,
                "cameras": len(cameras),
                "recorders": len(recorders),
                "recorder_discovery": allow_recorder_discovery,
            },
            severity="INFO",
        )

    return (
        True,
        (
            f"mode={mode} cameras={len(cameras)} recorders={len(recorders)} "
            f"pinhole_ports={pinhole_ports} recorder_discovery={allow_recorder_discovery}"
        ),
    )


__all__ = [
    "CAMERA_PINHOLE_CHAIN",
    "WS_DISCOVERY_GROUP_V4",
    "WS_DISCOVERY_GROUP_V6",
    "WS_DISCOVERY_PORT",
    "apply_camera_firewall_rules",
]
