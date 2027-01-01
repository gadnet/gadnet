import asyncio
import re
from ipaddress import ip_address
from pathlib import Path
from typing import Literal

_SERVERS_FILE = Path("/run/gadnet-dnsmasq-fallback.servers")
_SERVER_ROW = re.compile(r'^"([^#\s"]+)(?:#(\d+))? \d+ \d+"$')
FallbackState = Literal["loaded", "partial", "pending", "inactive", "other_upstreams"]


def _requested_servers() -> set[str]:
    try:
        rows = _SERVERS_FILE.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return set()
    return {str(ip_address(row.removeprefix("server="))) for row in rows if row}


async def dnsmasq_fallback_state() -> FallbackState:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    (code, stdout, _), requested = await asyncio.gather(
        run_command_with_timeout(
            [
                "dig",
                "-r",
                "@127.0.0.1",
                "servers.bind",
                "CH",
                "TXT",
                "+short",
                "+time=1",
                "+tries=1",
            ],
            timeout=1.2,
            quiet_timeout=True,
        ),
        asyncio.to_thread(_requested_servers),
    )
    loaded: set[tuple[str, int]] = set()
    for row in stdout.decode("ascii", errors="replace").splitlines():
        if match := _SERVER_ROW.fullmatch(row.strip()):
            loaded.add((str(ip_address(match[1])), int(match[2] or 53)))
    if code or not loaded:
        raise OSError("Dnsmasq upstream list is unavailable")
    if requested:
        standard_dns = {address for address, port in loaded if port == 53}
        if requested <= standard_dns:
            return "loaded"
        return "partial" if requested & standard_dns else "pending"
    if any(not ip_address(address).is_loopback for address, _port in loaded):
        return "other_upstreams"
    return "inactive"
