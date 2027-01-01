#!/usr/bin/env python3

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from ....infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

AUTH_PROTOCOLS: dict[str, str] = {
    "sha": "USM_AUTH_HMAC96_SHA",
    "sha224": "USM_AUTH_HMAC128_SHA224",
    "sha256": "USM_AUTH_HMAC192_SHA256",
    "sha384": "USM_AUTH_HMAC256_SHA384",
    "sha512": "USM_AUTH_HMAC384_SHA512",
}
PRIV_PROTOCOLS: dict[str, str] = {
    "aes128": "USM_PRIV_CFB128_AES",
    "aes192": "USM_PRIV_CFB192_AES_BLUMENTHAL",
    "aes256": "USM_PRIV_CFB256_AES_BLUMENTHAL",
    "aes192c": "USM_PRIV_CFB192_AES",
    "aes256c": "USM_PRIV_CFB256_AES",
}

OCTETS = "octets"
INTEGER = "integer"
UNSIGNED = "unsigned"


class SnmpError(Exception):
    pass


@dataclass(frozen=True)
class SnmpV3Settings:

    ip: str
    username: str
    auth_protocol: str
    auth_key: str
    priv_protocol: str
    priv_key: str
    port: int = 161
    timeout: float = 3.0
    retries: int = 1


class SnmpV3Client:

    def __init__(self, settings: SnmpV3Settings) -> None:
        if settings.auth_protocol not in AUTH_PROTOCOLS:
            raise ValueError(f"unsupported auth protocol {settings.auth_protocol!r}")
        if settings.priv_protocol not in PRIV_PROTOCOLS:
            raise ValueError(f"unsupported privacy protocol {settings.priv_protocol!r}")
        self._settings = settings
        self._engine: Any = None
        self._target: Any = None

    async def _context(self) -> tuple[Any, Any, Any, Any]:
        from pysnmp.hlapi.v3arch import asyncio as hlapi

        s = self._settings
        if self._engine is None:
            self._engine = hlapi.SnmpEngine()
        if self._target is None:
            transport = (
                hlapi.Udp6TransportTarget
                if ipaddress.ip_address(s.ip).version == 6
                else hlapi.UdpTransportTarget
            )
            self._target = await transport.create(
                (s.ip, s.port), timeout=s.timeout, retries=s.retries
            )
        user = hlapi.UsmUserData(
            s.username,
            authKey=s.auth_key,
            privKey=s.priv_key,
            authProtocol=getattr(hlapi, AUTH_PROTOCOLS[s.auth_protocol]),
            privProtocol=getattr(hlapi, PRIV_PROTOCOLS[s.priv_protocol]),
        )
        return self._engine, user, self._target, hlapi.ContextData()

    async def get(self, *oids: str) -> dict[str, Any]:
        from pysnmp.hlapi.v3arch import asyncio as hlapi

        engine, user, target, ctx = await self._context()
        err_ind, err_status, err_index, var_binds = await hlapi.get_cmd(
            engine,
            user,
            target,
            ctx,
            *(hlapi.ObjectType(hlapi.ObjectIdentity(o)) for o in oids),
            lookupMib=False,
        )
        _raise_on_error(err_ind, err_status, err_index)
        return {str(name): _to_python(value) for name, value in var_binds}

    async def walk(self, oid: str) -> dict[str, Any]:
        from pysnmp.hlapi.v3arch import asyncio as hlapi

        engine, user, target, ctx = await self._context()
        out: dict[str, Any] = {}
        prefix = oid.rstrip(".") + "."
        async for err_ind, err_status, err_index, var_binds in hlapi.walk_cmd(
            engine,
            user,
            target,
            ctx,
            hlapi.ObjectType(hlapi.ObjectIdentity(oid)),
            lexicographicMode=False,
            lookupMib=False,
        ):
            _raise_on_error(err_ind, err_status, err_index)
            for name, value in var_binds:
                text = str(name)
                if text.startswith(prefix):
                    converted = _to_python(value)
                    if converted is not None:
                        out[text[len(prefix) :]] = converted
        return out

    async def set(self, *items: tuple[str, str, Any]) -> None:
        from pysnmp.hlapi.v3arch import asyncio as hlapi
        from pysnmp.proto import rfc1902

        kinds = {
            OCTETS: rfc1902.OctetString,
            INTEGER: rfc1902.Integer32,
            UNSIGNED: rfc1902.Unsigned32,
        }
        engine, user, target, ctx = await self._context()
        err_ind, err_status, err_index, _binds = await hlapi.set_cmd(
            engine,
            user,
            target,
            ctx,
            *(
                hlapi.ObjectType(hlapi.ObjectIdentity(oid), kinds[kind](value))
                for oid, kind, value in items
            ),
            lookupMib=False,
        )
        _raise_on_error(err_ind, err_status, err_index)

    def close(self) -> None:
        if self._engine is not None:
            try:
                self._engine.close_dispatcher()
            except Exception as e:  # noqa: BLE001
                _logger.debug(f"SNMP engine close failed: {e}")
        self._engine = None
        self._target = None


def _raise_on_error(err_ind: Any, err_status: Any, err_index: Any) -> None:
    if err_ind:
        raise SnmpError(str(err_ind))
    if err_status:
        raise SnmpError(f"{err_status.prettyPrint()} at varbind {int(err_index)}")


def _to_python(value: Any) -> Any:
    from pysnmp.proto import rfc1902, rfc1905

    if isinstance(value, rfc1905.NoSuchObject | rfc1905.NoSuchInstance):
        return None
    if isinstance(value, rfc1905.EndOfMibView):
        return None
    if isinstance(value, rfc1902.OctetString):
        return bytes(value.asOctets())
    if isinstance(value, rfc1902.ObjectName):
        return str(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return str(value)


__all__ = [
    "AUTH_PROTOCOLS",
    "INTEGER",
    "OCTETS",
    "PRIV_PROTOCOLS",
    "UNSIGNED",
    "SnmpError",
    "SnmpV3Client",
    "SnmpV3Settings",
]
