from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system import run_command_with_timeout

_logger = get_module_logger(__name__)

_CONNTRACK = "/usr/sbin/conntrack"
MAX_FLOWS_PER_SOURCE = 512


def public_destinations(listing: str) -> list[str]:
    out: list[str] = []
    for line in listing.splitlines():
        dst = next((f[4:] for f in line.split() if f.startswith("dst=")), None)
        if not dst:
            continue
        try:
            if not ipaddress.ip_address(dst).is_global:
                continue
        except ValueError:
            continue
        if dst not in out:
            out.append(dst)
    return out


async def cut_internet_flows(addresses: Iterable[str]) -> int:
    cut = 0
    for src in dict.fromkeys(addresses):
        try:
            ipaddress.IPv4Address(src)
        except ValueError:
            continue
        try:
            rc, listing, _err = await run_command_with_timeout(
                ["doas", _CONNTRACK, "-L", "-f", "ipv4", "-s", src], timeout=5.0
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"internet access: conntrack -L {src} failed: {exc}")
            continue
        if rc not in (0, 1):
            continue
        text = (
            listing.decode(errors="replace")
            if isinstance(listing, bytes)
            else str(listing or "")
        )
        for dst in public_destinations(text)[:MAX_FLOWS_PER_SOURCE]:
            try:
                rc, _o, _e = await run_command_with_timeout(
                    ["doas", _CONNTRACK, "-D", "-f", "ipv4", "-s", src, "-d", dst],
                    timeout=5.0,
                )
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"internet access: conntrack -D {src} {dst}: {exc}")
                continue
            if rc == 0:
                cut += 1
    if cut:
        _logger.info(f"internet access: cut {cut} open internet flow(s)")
    return cut


__all__ = ["cut_internet_flows", "public_destinations"]
