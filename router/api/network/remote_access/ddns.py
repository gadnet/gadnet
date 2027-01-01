from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from typing import Any

import aiohttp

from ...core.config import _get_system_value, resolve_wan_interface
from ...core.database import db
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from .models import DdnsConfig

KEY = "password:remote_ddns"
STATUS_KEY = "remote_ddns:status"
_lock = asyncio.Lock()


class ProviderRefused(RuntimeError):
    def __init__(self, *, blocked: bool = False) -> None:
        super().__init__("DDNS provider refused the update")
        self.blocked = blocked


async def config() -> DdnsConfig:
    value = await db.get(KEY)
    if value is None:
        return DdnsConfig()
    if not isinstance(value, dict):
        raise RuntimeError("DDNS configuration is unreadable")
    return DdnsConfig(**value)


async def save(value: DdnsConfig) -> dict:
    async with _lock:
        old = await config()
        if (
            value.token is None
            and old.provider == value.provider
            and old.username == value.username
        ):
            value.token = old.token
        if value.enabled and value.token is None:
            raise ValueError("Enter a provider token")
        stored = value.model_dump(exclude={"token"})
        stored["token"] = value.token.get_secret_value() if value.token else None
        if await db.set(KEY, stored) is False:
            raise RuntimeError("DDNS settings were not saved")
        if (
            await db.set(
                STATUS_KEY, {"state": "pending" if value.enabled else "disabled"}
            )
            is False
        ):
            raise RuntimeError("DDNS status was not saved")
    from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

    schedule_lbu_commit_debounced(reason="ddns")
    return value.public()


async def wan_address() -> tuple[str, str | None]:
    interface = resolve_wan_interface()
    rc, output, _ = await run_command_with_timeout(
        ["ip", "-j", "-4", "address", "show", "dev", interface], timeout=5
    )
    if rc:
        raise RuntimeError("WAN address is unavailable")
    addresses = [
        entry["local"]
        for link in json.loads(output)
        for entry in link.get("addr_info", [])
        if entry.get("family") == "inet" and entry.get("scope") == "global"
    ]
    public = [a for a in addresses if ipaddress.IPv4Address(a).is_global]
    return interface, public[0] if len(public) == 1 else None


async def _read(response: aiohttp.ClientResponse) -> bytes:
    response.raise_for_status()
    try:
        value = await response.content.readexactly(65537)
    except asyncio.IncompleteReadError as exc:
        value = exc.partial
    if len(value) > 65536:
        raise RuntimeError("Provider response is too large")
    return value


async def publish(settings: DdnsConfig, address: str) -> None:
    if settings.token is None or not ipaddress.IPv4Address(address).is_global:
        raise ValueError("A provider token and public WAN address are required")
    timeout = aiohttp.ClientTimeout(
        total=max(3, min(60, int(_get_system_value("DDNS_HTTP_TIMEOUT_SECONDS", 15))))
    )
    async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
        if settings.provider == "duckdns":
            async with session.post(
                "https://www.duckdns.org/update",
                data={
                    "domains": settings.hostname.removesuffix(".duckdns.org"),
                    "token": settings.token.get_secret_value(),
                    "ip": address,
                },
                allow_redirects=False,
            ) as response:
                if response.status != 200 or (await _read(response)).strip() != b"OK":
                    raise RuntimeError("DDNS provider refused the update")
        elif settings.provider == "cloudflare":
            url = f"https://api.cloudflare.com/client/v4/zones/{settings.zone_id}/dns_records/{settings.record_id}"
            headers = {"Authorization": "Bearer " + settings.token.get_secret_value()}
            async with session.get(
                url, headers=headers, allow_redirects=False
            ) as response:
                if response.status != 200:
                    raise RuntimeError("DDNS record could not be read")
                record = json.loads(await _read(response))
            result = record.get("result", {})
            if (
                not record.get("success")
                or result.get("type") != "A"
                or result.get("name", "").lower().rstrip(".") != settings.hostname
            ):
                raise ValueError("Choose the existing A record for this name")
            async with session.patch(
                url,
                headers=headers,
                json={"content": address, "proxied": False},
                allow_redirects=False,
            ) as response:
                if (
                    response.status != 200
                    or json.loads(await _read(response)).get("success") is not True
                ):
                    raise RuntimeError("DDNS provider refused the update")

        else:
            urls = {
                "dynu": "https://api.dynu.com/nic/update",
                "noip": "https://dynupdate.no-ip.com/nic/update",
                "desec": "https://update.dedyn.io/",
            }
            params = {"hostname": settings.hostname, "myip": address}
            headers = {
                "User-Agent": settings.user_agent
                or "GADNET-DDNS/1.0 (https://gadnet.pl)"
            }
            auth = None
            if settings.provider == "desec":
                headers["Authorization"] = "Token " + settings.token.get_secret_value()
                params["myipv6"] = "preserve"
            else:
                auth = aiohttp.BasicAuth(
                    settings.username, settings.token.get_secret_value()
                )
                if settings.provider == "dynu":
                    params["myipv6"] = "no"
            async with session.get(
                urls[settings.provider],
                params=params,
                headers=headers,
                auth=auth,
                allow_redirects=False,
            ) as response:
                if response.status in (401, 403):
                    raise ProviderRefused(blocked=True)
                body = (await _read(response)).decode("ascii", errors="replace").strip()
                code = body.split(maxsplit=1)[:1]
                if response.status != 200 or code not in (["good"], ["nochg"]):
                    raise ProviderRefused(
                        blocked=code
                        in (["badauth"], ["nohost"], ["abuse"], ["badagent"])
                    )


async def update(*, force: bool = False) -> dict[str, Any]:
    async with _lock:
        settings = await config()
        if not settings.enabled:
            return {"state": "disabled"}
        previous = await db.get(STATUS_KEY) or {}
        if previous.get("blocked") or previous.get("retry_at", 0) > time.time():
            return previous
        state: dict[str, Any] = {"state": "failed", "checked_at": int(time.time())}
        try:
            interface, address = await wan_address()
        except Exception:
            state["state"] = "wan_error"
            if await db.set(STATUS_KEY, state) is False:
                raise RuntimeError("DDNS status was not saved") from None
            return state
        try:
            state.update(interface=interface, address=address)
            if not address:
                state["state"] = "public_ip_required"
            elif (
                (
                    not force
                    or (
                        settings.provider == "noip"
                        and time.time() - previous.get("updated_at", 0) < 60
                    )
                )
                and previous.get("state") == "updated"
                and previous.get("address") == address
                and time.time() - previous.get("updated_at", 0)
                < int(_get_system_value("DDNS_REFRESH_SECONDS", 86400))
            ):
                return previous
            else:
                await publish(settings, address)
                state.update(state="updated", updated_at=int(time.time()))
        except ProviderRefused as exc:
            state.update(
                state="provider_error",
                blocked=exc.blocked,
                retry_at=int(time.time()) + 600,
            )
        except Exception:
            state["state"] = "provider_error"
            state["retry_at"] = int(time.time()) + 600
        if await db.set(STATUS_KEY, state) is False:
            raise RuntimeError("DDNS status was not saved")
        return state


async def status() -> dict:
    settings = await config()
    return {
        "config": settings.public(),
        "status": await db.get(STATUS_KEY)
        or {"state": "disabled" if not settings.enabled else "pending"},
    }
