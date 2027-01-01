from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

SET_V4 = "G_THREAT_V4"
SET_V6 = "G_THREAT_V6"
LOG_PREFIX = "THREAT_IP: "

DEFAULT_FEEDS = (
    "https://www.spamhaus.org/drop/drop.txt,"
    "https://www.spamhaus.org/drop/dropv6.txt,"
    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
)
DEFAULT_CACHE_DIR = "/var/lib/gadnet/threat-ip"

_MIN_PREFIXLEN_V4 = 8
_MIN_PREFIXLEN_V6 = 16
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_MAX_FEEDS = 16
_STATE_FILE = "state.json"


def enabled() -> bool:
    return bool(_get_system_value("THREAT_IP_BLOCK_ENABLED", "true", bool))


def feed_urls() -> list[str]:
    raw = str(_get_system_value("THREAT_IP_FEEDS", DEFAULT_FEEDS) or "")
    out: list[str] = []
    for tok in re.split(r"[\s,]+", raw):
        tok = tok.strip()
        if tok and tok not in out and _url_ok(tok):
            out.append(tok)
    return out[:_MAX_FEEDS]


def refresh_hours() -> int:
    return max(1, int(_get_system_value("THREAT_IP_REFRESH_HOURS", 12, int)))


def max_entries() -> int:
    return max(1, int(_get_system_value("THREAT_IP_MAX_ENTRIES", 200000, int)))


def cache_dir() -> str:
    return str(
        _get_system_value("THREAT_IP_CACHE_DIR", DEFAULT_CACHE_DIR) or DEFAULT_CACHE_DIR
    )


def allowlist() -> list[Network]:
    raw = str(_get_system_value("THREAT_IP_ALLOWLIST", "") or "")
    nets: list[Network] = []
    for tok in re.split(r"[\s,]+", raw):
        if not tok:
            continue
        try:
            nets.append(ipaddress.ip_network(tok, strict=False))
        except ValueError:
            _logger.warning("threat-ip: ignoring invalid allowlist entry %r", tok)
    return nets


def _fetch_timeout() -> int:
    return max(5, int(_get_system_value("THREAT_IP_FETCH_TIMEOUT_SECONDS", 30, int)))


def _max_feed_bytes() -> int:
    return max(
        4096, int(_get_system_value("THREAT_IP_MAX_FEED_BYTES", 8 * 1024 * 1024, int))
    )


def _log_rate() -> str:
    return str(_get_system_value("THREAT_IP_LOG_RATE", "6/min") or "6/min")


def _alert_cooldown() -> int:
    return max(0, int(_get_system_value("THREAT_IP_ALERT_COOLDOWN_SECONDS", 3600, int)))


def config_signature() -> str:
    parts = [
        "|".join(feed_urls()),
        str(max_entries()),
        "|".join(str(n) for n in allowlist()),
    ]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]


def _url_ok(url: str) -> bool:
    parts = urlsplit(url)
    return (
        parts.scheme == "https"
        and bool(parts.hostname)
        and parts.username is None
        and parts.password is None
    )


def is_blockable(net: Network) -> bool:
    floor = _MIN_PREFIXLEN_V6 if net.version == 6 else _MIN_PREFIXLEN_V4
    if net.prefixlen < floor:
        return False
    if (
        net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_reserved
        or net.is_unspecified
        or not net.is_global
    ):
        return False
    if net.version == 4 and net.overlaps(_CGNAT):
        return False
    return True


def parse_feed(text: str) -> tuple[list[Network], int]:
    nets: list[Network] = []
    rejected = 0
    for line in text.splitlines():
        body = re.split(r"[#;]", line, maxsplit=1)[0].strip()
        if not body:
            continue
        token = body.split()[0]
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            rejected += 1
            continue
        if not is_blockable(net):
            rejected += 1
            continue
        nets.append(net)
    return nets, rejected


def _exclude(nets: Iterable[Network], holes: list[Network]) -> list[Network]:
    out: list[Network] = []
    for net in nets:
        pieces: list[Network] = [net]
        for hole in holes:
            if hole.version != net.version:
                continue
            nxt: list[Network] = []
            for piece in pieces:
                if not piece.overlaps(hole):
                    nxt.append(piece)
                elif piece.subnet_of(hole):
                    continue
                else:
                    nxt.extend(piece.address_exclude(hole))
            pieces = nxt
        out.extend(pieces)
    return out


def build_sets(
    nets: Iterable[Network],
    *,
    allow: list[Network],
    router_nets: list[Network],
    limit: int,
) -> tuple[list[str], list[str], int]:
    dropped = 0
    kept: list[Network] = []
    for net in nets:
        if any(net.version == r.version and net.overlaps(r) for r in router_nets):
            dropped += 1
            continue
        kept.append(net)
    kept = _exclude(kept, allow)
    v4 = [
        str(n)
        for n in ipaddress.collapse_addresses(
            [n for n in kept if isinstance(n, ipaddress.IPv4Network)]
        )
    ]
    v6 = [
        str(n)
        for n in ipaddress.collapse_addresses(
            [n for n in kept if isinstance(n, ipaddress.IPv6Network)]
        )
    ]
    if len(v4) + len(v6) > limit:
        _logger.error(
            "threat-ip: %d entries exceed THREAT_IP_MAX_ENTRIES=%d - truncated",
            len(v4) + len(v6),
            limit,
        )
        v4 = v4[:limit]
        v6 = v6[: max(0, limit - len(v4))]
    return v4, v6, dropped


def router_networks() -> list[Network]:
    nets: list[Network] = []
    try:
        import psutil

        rows = psutil.net_if_addrs()
    except Exception as exc:  # noqa: BLE001
        _logger.debug("threat-ip: interface table unavailable: %s", exc)
        rows = {}
    for addrs in rows.values():
        for a in addrs:
            raw = str(getattr(a, "address", "") or "").split("%", 1)[0]
            try:
                addr = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if addr.is_loopback or addr.is_link_local:
                continue
            nets.append(ipaddress.ip_network(addr))
            mask = getattr(a, "netmask", None)
            if mask:
                try:
                    bits = int(ipaddress.ip_address(mask)).bit_count()
                    net = ipaddress.ip_network(f"{addr}/{bits}", strict=False)
                except ValueError:
                    continue
                if net.prefixlen:
                    nets.append(net)
    for key in ("ROUTER_SUBNET", "IPV6_ULA_PREFIX"):
        raw = str(_get_system_value(key, "") or "").strip()
        if raw:
            try:
                nets.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                pass
    return nets


class FeedError(Exception):
    pass


def _public_resolver() -> Any:
    import aiohttp

    class _PublicOnlyResolver(aiohttp.DefaultResolver):  # type: ignore[misc,valid-type]

        async def resolve(
            self, host: str, port: int = 0, family: int = 0
        ) -> list[dict]:
            results = await super().resolve(host, port, family)
            for res in results:
                try:
                    ip = ipaddress.ip_address(str(res.get("host") or ""))
                except ValueError:
                    continue
                if not ip.is_global or ip.is_multicast:
                    raise FeedError(f"{host} resolves to non-public {ip}")
            return results

    return _PublicOnlyResolver()


async def fetch_feed(url: str) -> str:
    import aiohttp

    if not _url_ok(url):
        raise FeedError("feed URL must be https without credentials")
    limit = _max_feed_bytes()
    timeout = aiohttp.ClientTimeout(total=_fetch_timeout())
    try:
        async with (
            aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(resolver=_public_resolver()),
                timeout=timeout,
                headers={"User-Agent": "GADNET-router threat-ip"},
            ) as session,
            session.get(url, allow_redirects=False) as resp,
        ):
            if resp.status != 200:
                raise FeedError(f"HTTP {resp.status}")
            declared = resp.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > limit:
                raise FeedError(f"feed larger than {limit} bytes")
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.content.iter_chunked(65536):
                total += len(chunk)
                if total > limit:
                    raise FeedError(f"feed larger than {limit} bytes")
                chunks.append(chunk)
    except FeedError:
        raise
    except (aiohttp.ClientError, TimeoutError, OSError) as exc:
        raise FeedError(f"{type(exc).__name__}: {exc}") from exc
    return b"".join(chunks).decode("utf-8", errors="replace")


def _cache_path(directory: str, url: str) -> str:
    digest = hashlib.sha256(url.encode()).hexdigest()[:20]
    return os.path.join(directory, f"feed-{digest}.txt")


def _atomic_write(path: str, text: str) -> None:
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o750, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as fh:
            fh.write(text)
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save_last_good(directory: str, url: str, nets: list[Network]) -> None:
    body = f"# {url}\n" + "".join(f"{n}\n" for n in nets)
    _atomic_write(_cache_path(directory, url), body)


def load_last_good(directory: str, url: str) -> list[Network] | None:
    try:
        with open(_cache_path(directory, url), encoding="ascii") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError):
        return None
    nets, _ = parse_feed(text)
    return nets


def _saved_feed_contains(
    directory: str,
    url: str,
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    deadline: float,
) -> bool | None:
    try:
        header = f"# {url}\n".encode("ascii")
        with open(_cache_path(directory, url), "rb") as feed:
            if feed.readline(len(header) + 1) != header:
                return None
            while time.monotonic() < deadline:
                entry = feed.readline(64)
                if not entry:
                    return False
                if not entry.endswith(b"\n"):
                    return None
                if address in ipaddress.ip_network(entry[:-1].decode("ascii")):
                    return True
    except (OSError, ValueError):
        return None
    return None


def cached_feed_sources(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[int, int, list[str]]:
    deadline = time.monotonic() + 0.55
    urls = feed_urls()
    directory = cache_dir()
    checked = 0
    hosts = set()
    for url in urls:
        if time.monotonic() >= deadline:
            break
        match = _saved_feed_contains(directory, url, address, deadline)
        if match is not None:
            checked += 1
        if match and (host := urlsplit(url).hostname):
            hosts.add(host)
    return len(urls), checked, sorted(hosts)


def read_state(directory: str | None = None) -> dict[str, Any]:
    try:
        with open(
            os.path.join(directory or cache_dir(), _STATE_FILE), encoding="utf-8"
        ) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(directory: str, state: dict[str, Any]) -> None:
    try:
        _atomic_write(
            os.path.join(directory, _STATE_FILE), json.dumps(state, sort_keys=True)
        )
    except OSError as exc:
        _logger.warning("threat-ip: cannot write state: %s", exc)


Fetcher = Callable[[str], Any]


async def collect(
    *, fetch: bool, fetcher: Fetcher | None = None
) -> tuple[list[Network], dict[str, dict[str, Any]]]:
    directory = cache_dir()
    limit = max_entries()
    get = fetcher or fetch_feed
    nets: list[Network] = []
    report: dict[str, dict[str, Any]] = {}
    for url in feed_urls():
        entry: dict[str, Any] = {"source": "cache"}
        fresh: list[Network] | None = None
        if fetch:
            try:
                parsed, rejected = parse_feed(await get(url))
                entry["rejected"] = rejected
                if not parsed:
                    raise FeedError("no valid entry")
                if len(parsed) > limit:
                    raise FeedError(f"{len(parsed)} entries exceed the cap {limit}")
                fresh = parsed
            except FeedError as exc:
                entry["error"] = str(exc)[:200]
                _logger.warning("threat-ip: feed %s kept last good: %s", url, exc)
            except Exception as exc:  # noqa: BLE001
                entry["error"] = type(exc).__name__
                _logger.warning("threat-ip: feed %s failed: %r", url, exc)
        if fresh is not None:
            try:
                save_last_good(directory, url, fresh)
            except OSError as exc:
                _logger.warning("threat-ip: cannot cache %s: %s", url, exc)
            entry["source"] = "fetched"
            got: list[Network] | None = fresh
        else:
            got = load_last_good(directory, url)
            if got is None:
                entry["source"] = "none"
        entry["entries"] = len(got or [])
        nets.extend(got or [])
        report[url] = entry
    return nets, report


def rules_nft(rate: str | None = None) -> list[str]:
    from .netfilter.expr import comment, log_prefix
    from .netfilter.expr import rate as nft_rate

    try:
        limit = f"limit rate {nft_rate(rate or _log_rate())} burst 10 packets"
    except ValueError:
        limit = "limit rate 6/minute burst 10 packets"
    rules: list[str] = []
    for kw, set_name in (("ip", SET_V4), ("ip6", SET_V6)):
        rules.append(
            f"{kw} daddr @{set_name} {limit} counter "
            f"{log_prefix(LOG_PREFIX)} level warn"
        )
        rules.append(
            f"{kw} daddr @{set_name} counter drop "
            f"{comment(f'gadnet:threat_ip:{kw}')}"
        )
    return rules


class ThreatIpBlocker:

    def __init__(self) -> None:
        self._lock = asyncio.Lock()

    @staticmethod
    def _chain() -> str:
        from .netfilter import names

        return names.THREAT_IP

    async def _apply_nft(self, v4: list[str], v6: list[str]) -> None:
        from .netfilter import nft

        before = nft.NftScript()
        for name, type_, elems in (
            (SET_V4, "ipv4_addr", v4),
            (SET_V6, "ipv6_addr", v6),
        ):
            before.add_set(name, type_, flags=("interval",))
            before.flush_set(name)
            before.add_elements(name, elems)
        await nft.replace_chain(self._chain(), rules_nft(), before=before)

    async def remove(self) -> bool:
        chain = self._chain()
        try:
            from .netfilter import nft

            await nft.flush_chain(chain)
            return True
        except Exception as exc:  # noqa: BLE001
            _logger.warning("threat-ip: teardown failed: %s", exc)
            return False

    async def apply(
        self,
        *,
        admin_configured: bool,
        fetch: bool,
        fetcher: Fetcher | None = None,
        router_nets: list[Network] | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            if not admin_configured:
                _logger.info("threat-ip: Stage 1 (no admin) - enforcement skipped")
                return {"applied": False, "reason": "stage1"}
            directory = cache_dir()
            state = read_state(directory)
            if not enabled() or not feed_urls():
                await self.remove()
                state.update({"applied": False, "signature": config_signature()})
                _write_state(directory, state)
                return {"applied": False, "reason": "disabled_or_empty"}
            nets, report = await collect(fetch=fetch, fetcher=fetcher)
            v4, v6, dropped = build_sets(
                nets,
                allow=allowlist(),
                router_nets=router_networks() if router_nets is None else router_nets,
                limit=max_entries(),
            )
            if dropped:
                _logger.warning(
                    "threat-ip: %d entries overlap the router's own networks - skipped",
                    dropped,
                )
            if not v4 and not v6 and state.get("applied") and state.get("entries"):
                _logger.warning("threat-ip: no entries available - set left as is")
                return {"applied": False, "reason": "no_entries_kept_previous"}
            try:
                await self._apply_nft(v4, v6)
            except Exception as exc:  # noqa: BLE001
                _logger.error("threat-ip: firewall load failed: %s", exc)
                return {"applied": False, "reason": "firewall_error"}
            now = int(time.time())
            state.update(
                {
                    "applied": True,
                    "signature": config_signature(),
                    "entries": len(v4) + len(v6),
                    "v4": len(v4),
                    "v6": len(v6),
                    "router_overlaps_skipped": dropped,
                    "feeds": report,
                    "loaded_at": now,
                }
            )
            if fetch:
                state["refreshed_at"] = now
            _write_state(directory, state)
            _logger.info(
                "threat-ip: blocking %d IPv4 + %d IPv6 networks", len(v4), len(v6)
            )
            return {"applied": True, "reason": "ok", "v4": len(v4), "v6": len(v6)}


threat_ip_blocker = ThreatIpBlocker()


def refresh_due(state: dict[str, Any], now: float | None = None) -> bool:
    now = time.time() if now is None else now
    if state.get("signature") != config_signature():
        return True
    last = state.get("refreshed_at")
    if not isinstance(last, int | float):
        return True
    return now - float(last) >= refresh_hours() * 3600


async def bootstrap(*, admin_configured: bool) -> dict[str, Any]:
    return await threat_ip_blocker.apply(admin_configured=admin_configured, fetch=False)


async def run_refresh_tick() -> dict[str, Any] | None:
    from ..core.admin_state import is_admin_configured

    if not await is_admin_configured():
        return None
    state = read_state()
    if not enabled() or not feed_urls():
        if state.get("applied"):
            return await threat_ip_blocker.apply(admin_configured=True, fetch=False)
        return None
    if not refresh_due(state):
        if state.get("applied"):
            return None
        return await threat_ip_blocker.apply(admin_configured=True, fetch=False)
    return await threat_ip_blocker.apply(admin_configured=True, fetch=True)


_FIELDS = re.compile(r"\b(SRC|DST|MAC|SPT|DPT|PROTO)=(\S*)")


def parse_hit(line: str) -> dict[str, str] | None:
    idx = line.find(LOG_PREFIX.strip())
    if idx < 0:
        return None
    fields = dict(_FIELDS.findall(line[idx:]))
    src, dst = fields.get("SRC"), fields.get("DST")
    if not src or not dst:
        return None
    try:
        ipaddress.ip_address(src)
        ipaddress.ip_address(dst)
    except ValueError:
        return None
    hit = {"src": src, "dst": dst}
    from ..detection.portscan_tail import _source_mac

    mac = _source_mac(fields.get("MAC", ""))
    if mac:
        hit["mac"] = mac
    for key, name in (("SPT", "spt"), ("DPT", "dpt"), ("PROTO", "proto")):
        if fields.get(key):
            hit[name] = fields[key][:16]
    return hit


def feeds_listing(address: str) -> list[str]:
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return []
    directory = cache_dir()
    out: list[str] = []
    for url in feed_urls():
        nets = load_last_good(directory, url) or []
        if any(addr.version == n.version and addr in n for n in nets):
            out.append(url)
    return out


class HitWatcher:

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._tailer: Any = None
        self._clock = clock
        self._quiet_until: dict[tuple[str, str], float] = {}

    def _read_lines(self) -> list[str]:
        if self._tailer is None:
            from ..core.config import get_config
            from ..detection.portscan_tail import KernelLogTailer

            self._tailer = KernelLogTailer(str(get_config().monitoring.KERNEL_LOG_PATH))
        return list(self._tailer.read_new_lines())

    def group(self, lines: Iterable[str]) -> dict[tuple[str, str], dict[str, Any]]:
        hits: dict[tuple[str, str], dict[str, Any]] = {}
        for line in lines:
            hit = parse_hit(line)
            if hit is None:
                continue
            key = (hit["src"], hit["dst"])
            agg = hits.setdefault(key, {**hit, "count": 0})
            agg["count"] += 1
        return hits

    async def tick(self, lines: list[str] | None = None) -> int:
        if lines is None:
            lines = await asyncio.to_thread(self._read_lines)
        now = self._clock()
        cooldown = _alert_cooldown()
        reported = 0
        for key, hit in self.group(lines).items():
            if self._quiet_until.get(key, 0.0) > now:
                continue
            self._quiet_until[key] = now + cooldown
            await self._report(hit, cooldown)
            reported += 1
        if len(self._quiet_until) > 4096:
            self._quiet_until = {k: v for k, v in self._quiet_until.items() if v > now}
        return reported

    @staticmethod
    async def _label(mac: str | None, src: str) -> str:
        if not mac:
            return f"Device {src}"
        try:
            from ..core.database import db
            from ..core.database_keys import DatabaseKeys

            info = await db.get(DatabaseKeys.device_info_key(mac)) or {}
            name = str(
                info.get("custom_name")
                or info.get("name")
                or info.get("hostname")
                or ""
            ).strip()
        except Exception:  # noqa: BLE001
            name = ""
        return f"{name} ({src}, {mac})" if name else f"Device {src} ({mac})"

    async def _report(self, hit: dict[str, Any], cooldown: int) -> None:
        feeds = await asyncio.to_thread(feeds_listing, hit["dst"])
        hosts = sorted({urlsplit(u).hostname or u for u in feeds})
        label = await self._label(hit.get("mac"), hit["src"])
        source = f" (listed by {', '.join(hosts)})" if hosts else ""
        title = "Connection to a known malicious address blocked"
        body = (
            f"{label} tried to reach {hit['dst']}{source}. The router dropped "
            "it. The device may be infected; check it."
        )
        _logger.warning(
            "threat-ip hit: %s -> %s x%d", hit["src"], hit["dst"], hit["count"]
        )
        try:
            from ..infrastructure.logging.audit_logger import (
                THREAT_IP_HIT_EVENT,
                audit_logger,
            )

            await audit_logger.log_security_event(
                event_type=THREAT_IP_HIT_EVENT,
                ip_address=hit["src"],
                details={
                    "device_mac": hit.get("mac"),
                    "source_ip": hit["src"],
                    "destination_ip": hit["dst"],
                    "source_port": hit.get("spt"),
                    "destination_port": hit.get("dpt"),
                    "protocol": hit.get("proto"),
                    "drops_logged": hit["count"],
                    "feeds": hosts,
                },
                severity="high",
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("threat-ip audit failed: %s", exc)
        from ..infrastructure.notifications.dispatch import notify_admin_alert

        await notify_admin_alert(
            "threat_ip_hit",
            event_key=f"{hit['src']}:{hit['dst']}",
            title=title,
            body=body,
            severity="high",
            cooldown_seconds=cooldown,
            url="/admin/devices",
        )


hit_watcher = HitWatcher()


async def run_hit_tick() -> int:
    from ..core.admin_state import is_admin_configured

    if not enabled() or not await is_admin_configured():
        return 0
    return await hit_watcher.tick()


__all__ = [
    "ThreatIpBlocker",
    "bootstrap",
    "build_sets",
    "parse_feed",
    "parse_hit",
    "run_hit_tick",
    "run_refresh_tick",
    "threat_ip_blocker",
]
