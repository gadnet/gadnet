from __future__ import annotations

import ipaddress
from urllib.parse import urljoin, urlsplit, urlunsplit

import aiohttp


def panel_candidates(ip: str, service_url: str | None = None) -> list[str]:
    address = ipaddress.ip_address(ip)
    host = f"[{address}]" if address.version == 6 else str(address)
    candidates = []
    if service_url:
        try:
            parsed = urlsplit(service_url)
            if (
                parsed.scheme in ("http", "https")
                and not parsed.username
                and not parsed.password
                and ipaddress.ip_address(parsed.hostname) == address
            ):
                port = parsed.port
                authority = f"{host}:{port}" if port else host
                candidates.append(urlunsplit((parsed.scheme, authority, "/", "", "")))
        except (ValueError, TypeError):
            pass
    candidates.extend([f"https://{host}/", f"http://{host}/"])
    return list(dict.fromkeys(candidates))


async def find_web_panel(ip: str, service_url: str | None = None) -> str | None:
    candidates = panel_candidates(ip, service_url)
    timeout = aiohttp.ClientTimeout(total=3, connect=2)
    async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
        for url in candidates:
            for _hop in range(2):
                try:
                    async with session.get(url, allow_redirects=False) as response:
                        ctype = response.headers.get("Content-Type", "").lower()
                        if response.status in (200, 401, 403) and "text/html" in ctype:
                            await response.content.read(4096)
                            return url
                        if response.status == 401 and response.headers.get(
                            "WWW-Authenticate"
                        ):
                            return url
                        if response.status in (301, 302, 303, 307, 308):
                            target = urlsplit(
                                urljoin(url, response.headers.get("Location", ""))
                            )
                            origin = urlsplit(url)
                            if (
                                target.scheme == origin.scheme
                                and target.netloc == origin.netloc
                                and not target.username
                                and not target.password
                            ):
                                url = target.geturl()
                                continue
                except (aiohttp.ClientError, TimeoutError, OSError, ValueError):
                    pass
                break
    return None
