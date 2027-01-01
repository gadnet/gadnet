from __future__ import annotations

import asyncio
import contextlib
import hashlib
import re
import secrets
import ssl
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from .remote_config import TRANSPORT_KEY, registration_url

_logger = get_module_logger(__name__)
_lock = asyncio.Lock()
_MAX_EXTRA_CLIENTS = 2112
RELAY_REFUSAL_REASONS = frozenset(
    {
        "device_key_changed",
        "channel_taken",
        "network_quota",
        "fleet_quota",
        "relay_full",
        "relay_not_granted",
    }
)


class RegistrationRefused(ConnectionError):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _fresh(channel: str | None = None) -> dict:
    return {
        "channel": channel or secrets.token_urlsafe(24),
        "client_secret": secrets.token_urlsafe(32),
        "connector_secret": secrets.token_urlsafe(32),
    }


def role_digests(
    config: dict,
    extra_client_digests: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    digests: dict[str, Any] = {
        role: hashlib.sha256(config[role + "_secret"].encode()).hexdigest()
        for role in ("client", "connector")
    }
    if extra_client_digests:
        extras = sorted(
            {
                d
                for d in extra_client_digests
                if isinstance(d, str)
                and re.fullmatch(r"[0-9a-f]{64}", d)
                and d not in (digests["connector"], digests["client"])
            }
        )
        if len(extras) > _MAX_EXTRA_CLIENTS:
            _logger.warning(
                "relay extra client digests truncated from %d to %d",
                len(extras),
                _MAX_EXTRA_CLIENTS,
            )
            extras = extras[:_MAX_EXTRA_CLIENTS]
        if extras:
            digests["clients"] = extras
    return digests


async def ensure_transport() -> dict:
    from ..core.database import db

    async with _lock:
        config = await db.get(TRANSPORT_KEY)
        if not config:
            config = _fresh()
            await db.set(TRANSPORT_KEY, config)
        return config


async def rotate_transport() -> dict:
    from ..core.database import db

    async with _lock:
        current = await db.get(TRANSPORT_KEY)
        config = _fresh(current["channel"] if current else None)
        await db.set(TRANSPORT_KEY, config)
        return config


def relay_tls_context() -> ssl.SSLContext:
    from ..certificates.ssl_manager import STRICT_TLS_GROUPS

    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.hostname_checks_common_name = False
    with contextlib.suppress(Exception):
        context.set_groups(STRICT_TLS_GROUPS)
    return context


def pinned_tls_context() -> ssl.SSLContext:
    from ..certificates.ssl_manager import STRICT_TLS_GROUPS

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with contextlib.suppress(Exception):
        context.set_groups(STRICT_TLS_GROUPS)
    return context


def peer_matches_pin(ssl_object: object, pin: str) -> bool:
    import hmac

    getter = getattr(ssl_object, "getpeercert", None)
    der = getter(True) if getter else None
    if not der:
        return False
    return hmac.compare_digest(hashlib.sha256(der).hexdigest(), pin.lower())


def relay_connector(
    pin: str | None = None, *, ssl_context: ssl.SSLContext | None = None
) -> Any:
    import aiohttp

    if not pin:
        return aiohttp.TCPConnector(ssl=ssl_context or relay_tls_context())

    expected_pin = pin.lower()

    class _PinnedTLSConnector(aiohttp.TCPConnector):
        def __init__(self) -> None:
            super().__init__(ssl=ssl_context or pinned_tls_context())
            self._pin = expected_pin

        async def _wrap_create_connection(
            self, *args: Any, **kwargs: Any
        ) -> tuple[Any, Any]:
            transport, proto = await super()._wrap_create_connection(*args, **kwargs)
            ssl_object = transport.get_extra_info("ssl_object")
            if not peer_matches_pin(ssl_object, self._pin):
                transport.close()
                err = ssl.SSLError("Relay certificate pin mismatch")
                req = kwargs.get("req")
                if req is not None:
                    raise aiohttp.ClientConnectorSSLError(
                        req.connection_key, err
                    ) from err
                raise err
            return transport, proto

    return _PinnedTLSConnector()


async def register_transport(
    config: dict,
    relay: str | None = None,
    pin: str | None = None,
    extra_client_digests: list[str] | tuple[str, ...] | None = None,
) -> None:
    import aiohttp

    from ..core.config import get_config

    settings = get_config().updates
    context = pinned_tls_context() if pin else relay_tls_context()
    context.load_cert_chain(settings.DEVICE_CERT_PATH, settings.DEVICE_KEY_PATH)
    body = {
        "channel": config["channel"],
        "roles": role_digests(config, extra_client_digests),
    }
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=15)
    ) as session:
        async with session.post(
            registration_url(relay),
            json=body,
            ssl=context,
            allow_redirects=False,
        ) as response:
            if pin:
                transport = response.connection and response.connection.transport
                ssl_object = (
                    transport.get_extra_info("ssl_object") if transport else None
                )
                if not peer_matches_pin(ssl_object, pin):
                    raise RegistrationRefused("relay_pin_mismatch")
            if response.status in (200, 201):
                return
            payload = None
            if response.status in (403, 409, 429, 503):
                with contextlib.suppress(Exception):
                    payload = await response.json(content_type=None)
            raise RegistrationRefused(refusal_code(response.status, payload))


def refusal_code(status: int, payload) -> str:
    reason = payload.get("error") if isinstance(payload, dict) else None
    if status in (403, 409, 429, 503) and reason in RELAY_REFUSAL_REASONS:
        return f"registration_refused_{reason}"
    return f"registration_refused_{status}"
