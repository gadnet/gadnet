#!/usr/bin/env python3

from .admin_registration import admin_registration_router
from .device_registration import device_registration_router

_certificate_setup_router = None
_core_router = None


def _get_certificate_setup_router():
    global _certificate_setup_router
    if _certificate_setup_router is None:
        from .certificate import certificate_setup_router as csr

        _certificate_setup_router = csr
    return _certificate_setup_router


def _get_core_router():
    global _core_router
    if _core_router is None:
        _core_router = _get_certificate_setup_router()
    return _core_router


def __getattr__(name):
    if name == "certificate_setup_router":
        return _get_certificate_setup_router()
    if name == "core_router":
        return _get_core_router()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "admin_registration_router",
    "certificate_setup_router",
    "core_router",
    "device_registration_router",
]
