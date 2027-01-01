from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import secrets
from typing import Any
from urllib.parse import urlsplit

from ..infrastructure.logging.logger_factory import get_module_logger
from . import service as S

_logger = get_module_logger(__name__)
TRANSPORT_PREFIX = "federation:transport:"
PARTNER_SECRETS_PREFIX = "federation:partner_secrets:"
_DIGEST_RECONCILE_INTERVAL = 60.0
_tasks: dict[str, asyncio.Task[None]] = {}
_pins: dict[str, str | None] = {}
STATE: dict[str, dict[str, Any]] = {}
_manager: asyncio.Task[None] | None = None
_digest_sync_version = 0
_digest_sync_events: set[asyncio.Event] = set()


def notify_secrets_changed() -> None:
    global _digest_sync_version
    _digest_sync_version += 1
    for event in list(_digest_sync_events):
        event.set()
    with contextlib.suppress(Exception):
        from ..browser.remote_connector import notify_relay_secrets_changed

        notify_relay_secrets_changed()


def _offering() -> list[dict[str, Any]]:
    return [r for r in S.trusted_routers() if r.get("offered")]


def _relay_address(url: str) -> tuple[str, int, str]:
    parts = urlsplit(url)
    return (
        (parts.hostname or "").rstrip("."),
        parts.port or 443,
        parts.path.rstrip("/"),
    )


def _is_router_relay(relay: dict[str, Any]) -> bool:
    if relay.get("mode") != "custom" or not relay.get("url"):
        return True
    from ..browser.remote_config import relay_url

    return _relay_address(str(relay["url"])) == _relay_address(relay_url())


def uses_router_relay() -> bool:
    return any(_is_router_relay(r.get("relay") or {}) for r in _offering())


def custom_relays() -> dict[str, str | None]:
    result: dict[str, str | None] = {}
    for entry in sorted(_offering(), key=lambda r: str(r.get("terms_changed_at"))):
        relay = entry.get("relay") or {}
        if not _is_router_relay(relay):
            result[str(relay["url"])] = relay.get("certificate_sha256")
    return result


def _url_hash(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:16]


def _key_for(url: str) -> str:
    return TRANSPORT_PREFIX + _url_hash(url)


def _secrets_key(url: str) -> str:
    return PARTNER_SECRETS_PREFIX + _url_hash(url)


async def transport_for(
    relay: dict[str, Any],
    *,
    partner: str | None = None,
    rotate_secret: bool = False,
) -> dict[str, Any]:
    from ..browser.remote_config import relay_url
    from ..browser.remote_transport import _fresh, ensure_transport
    from ..core.database import db

    if not _is_router_relay(relay):
        url = str(relay["url"])
        key = _key_for(url)
        config = await db.get(key)
        if not config:
            config = _fresh()
            await db.set(key, config)
        pin = relay.get("certificate_sha256")
    else:
        url = relay_url()
        config = await ensure_transport()
        pin = None
    client_secret = config["client_secret"]
    if partner is not None:
        fp = S.normalise_fingerprint(partner)
        skey = _secrets_key(url)
        stored = await db.get(skey)
        mapping = dict(stored) if isinstance(stored, dict) else {}
        existing = mapping.get(fp)
        if rotate_secret or not isinstance(existing, str) or not existing:
            client_secret = secrets.token_urlsafe(32)
            mapping[fp] = client_secret
            await db.set(skey, mapping)
        else:
            client_secret = existing
    return {
        "url": url,
        "certificate_sha256": pin,
        "channel": config["channel"],
        "client_secret": client_secret,
    }


async def delete_partner_secrets(fingerprint: str) -> None:
    from ..browser.remote_config import relay_url
    from ..core.database import db

    fp = S.normalise_fingerprint(fingerprint)
    targets = {fp}
    urls = {relay_url(), *STATE.keys()}
    for entry in await asyncio.to_thread(S.trusted_routers):
        relay = entry.get("relay") or {}
        if not _is_router_relay(relay) and relay.get("url"):
            urls.add(str(relay["url"]))
        if entry.get("fingerprint") == fp:
            targets.update(str(k) for k in (entry.get("retired_keys") or {}))
    for url in urls:
        skey = _secrets_key(url)
        stored = await db.get(skey)
        if not isinstance(stored, dict):
            continue
        updated = {k: v for k, v in stored.items() if k not in targets}
        if len(updated) != len(stored):
            await db.set(skey, updated)


async def _active_digests_for(url: str, *, router_relay: bool) -> tuple[str, ...]:
    from ..core.database import db

    stored = await db.get(_secrets_key(url))
    if not isinstance(stored, dict) or not stored:
        return ()
    target_addr = _relay_address(url)
    digests: set[str] = set()
    for entry in await asyncio.to_thread(S.trusted_routers):
        if entry.get("suspended") or not entry.get("offered"):
            continue
        relay = entry.get("relay") or {}
        if router_relay:
            if not _is_router_relay(relay):
                continue
        elif (
            _is_router_relay(relay)
            or _relay_address(str(relay.get("url") or "")) != target_addr
        ):
            continue
        if S.passport_revocation_problem(entry) is not None:
            continue
        secret = stored.get(entry.get("fingerprint"))
        if not isinstance(secret, str) or not secret:
            for old_fp in entry.get("retired_keys") or {}:
                candidate = stored.get(old_fp)
                if isinstance(candidate, str) and candidate:
                    secret = candidate
                    break
        if isinstance(secret, str) and secret:
            digests.add(hashlib.sha256(secret.encode()).hexdigest())
    return tuple(sorted(digests))


async def active_router_relay_digests() -> tuple[str, ...]:
    from ..browser.remote_config import relay_url

    return await _active_digests_for(relay_url(), router_relay=True)


async def active_partner_digests(url: str | None = None) -> tuple[str, ...]:
    if url is None:
        return await active_router_relay_digests()
    return await _active_digests_for(
        url, router_relay=_is_router_relay({"mode": "custom", "url": url})
    )


async def _register_for_relay(
    config: dict[str, Any],
    url: str,
    pin: str | None,
    extra_clients: tuple[str, ...],
) -> None:
    from ..browser.remote_transport import register_transport

    kwargs: dict[str, Any] = {"relay": url, "pin": pin}
    if extra_clients:
        kwargs["extra_client_digests"] = extra_clients
    await register_transport(config, **kwargs)


async def _serve(session: Any, url: str, config: dict[str, Any], port: int) -> None:
    import aiohttp

    from ..browser.remote_connector import _error_code, bridge, max_bridges

    state = STATE.setdefault(url, {})
    active: set[asyncio.Task[None]] = set()
    known_extra = list(await active_partner_digests(url))
    seen_version = _digest_sync_version
    loop = asyncio.get_running_loop()
    last_reconcile = loop.time()
    sync_event = asyncio.Event()
    _digest_sync_events.add(sync_event)
    try:
        async with session.ws_connect(
            f"{url}/connector/{config['channel']}",
            headers={"Authorization": "Bearer " + config["connector_secret"]},
            max_msg_size=4096,
            compress=0,
            heartbeat=25,
        ) as ws:
            state.update(connected=True, stage="connected", last_error=None)
            _logger.info("federation connector attached to a partner relay")
            while True:
                now_mono = loop.time()
                if (
                    _digest_sync_version != seen_version
                    or now_mono - last_reconcile >= _DIGEST_RECONCILE_INTERVAL
                ):
                    seen_version = _digest_sync_version
                    last_reconcile = now_mono
                    sync_event.clear()
                    current_extra = list(await active_partner_digests(url))
                    if current_extra != known_extra:
                        try:
                            await _register_for_relay(
                                config, url, _pins.get(url), tuple(current_extra)
                            )
                        except Exception as exc:  # noqa: BLE001
                            _logger.warning(
                                "federation client digest sync failed: %s",
                                _error_code(exc),
                            )
                        else:
                            known_extra = current_extra
                recv_task = asyncio.create_task(ws.receive())
                sync_task = asyncio.create_task(sync_event.wait())
                try:
                    done, pending = await asyncio.wait(
                        {recv_task, sync_task},
                        timeout=5,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    if not done or recv_task not in done:
                        continue
                    message = recv_task.result()
                except TimeoutError:
                    continue
                if message.type != aiohttp.WSMsgType.TEXT:
                    break
                try:
                    announcement = json.loads(message.data)
                except ValueError:
                    continue
                if (
                    not isinstance(announcement, dict)
                    or set(announcement) != {"connection"}
                    or len(active) >= max_bridges()
                ):
                    continue
                task = asyncio.create_task(
                    bridge(session, url, config, announcement["connection"], port)
                )
                active.add(task)
                task.add_done_callback(active.discard)
    finally:
        _digest_sync_events.discard(sync_event)
        state["connected"] = False
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)


async def run_relay(url: str, pin: str | None, port: int) -> None:
    import aiohttp

    from ..browser.remote_connector import _error_code
    from ..browser.remote_transport import relay_connector
    from ..core.database import db

    state = STATE.setdefault(
        url, {"connected": False, "stage": "registering", "last_error": None}
    )
    backoff = 2
    registered = False
    while True:
        try:
            config = await db.get(_key_for(url))
            if not config:
                await transport_for({"mode": "custom", "url": url})
                config = await db.get(_key_for(url))
            if not registered:
                state["stage"] = "registering"
                extra_clients = await active_partner_digests(url)
                await _register_for_relay(config, url, pin, extra_clients)
                registered = True
            state["stage"] = "connecting"
            async with aiohttp.ClientSession(
                connector=relay_connector(pin),
                timeout=aiohttp.ClientTimeout(total=None, connect=10, sock_read=10),
            ) as session:
                await _serve(session, url, config, port)
                backoff = 2
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            code = _error_code(exc)
            state.update(stage="retrying", last_error=code)
            if code.startswith("registration_refused") or code == "relay_refused_401":
                registered = False
            _logger.warning("federation relay connector failed: %s", code)
        await asyncio.sleep(backoff)
        backoff = min(60, backoff * 2)


def _same_pin(running: str | None, wanted: str | None) -> bool:
    return (running or "").lower() == (wanted or "").lower()


async def _reconcile(port: int) -> None:
    wanted = await asyncio.to_thread(custom_relays)
    for url in list(_tasks):
        if (
            url not in wanted
            or _tasks[url].done()
            or not _same_pin(_pins.get(url), wanted[url])
        ):
            task = _tasks.pop(url)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            STATE.pop(url, None)
            _pins.pop(url, None)
    for url, pin in wanted.items():
        if url not in _tasks:
            _pins[url] = pin
            _tasks[url] = asyncio.create_task(run_relay(url, pin, port))


async def run_manager(port: int, interval: float = 30.0) -> None:
    while True:
        try:
            await _reconcile(port)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            _logger.warning("federation relay manager: %s", type(exc).__name__)
        await asyncio.sleep(interval)


def start(port: int) -> None:
    global _manager
    if _manager is None or _manager.done():
        _manager = asyncio.create_task(run_manager(port))


async def stop() -> None:
    global _manager
    tasks = [t for t in (_manager, *_tasks.values()) if t is not None]
    for task in tasks:
        task.cancel()
    with contextlib.suppress(Exception):
        await asyncio.gather(*tasks, return_exceptions=True)
    _tasks.clear()
    _pins.clear()
    STATE.clear()
    _manager = None
