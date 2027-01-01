#!/usr/bin/env python3

_certificate_setup_router = None


def _get_certificate_setup_router():
    global _certificate_setup_router
    if _certificate_setup_router is None:
        from .certificate import certificate_setup_router as csr

        _certificate_setup_router = csr
    return _certificate_setup_router


def __getattr__(name):
    if name == "certificate_setup_router":
        return _get_certificate_setup_router()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["certificate_setup_router"]
