#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from starlette.middleware.base import BaseHTTPMiddleware

from ..logging.logger_factory import get_module_logger
from .csrf.exempt import matches_path_prefix

if TYPE_CHECKING:
    from fastapi import Request


def _get_db():
    from ...core.database import db

    return db


_CSRF_PROTECTED_METHODS: frozenset[str] = frozenset({"POST", "PUT", "DELETE", "PATCH"})

_REPLAY_EXEMPT_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})


def _build_exempt_paths() -> tuple[frozenset[str], tuple[str, ...]]:
    from .csrf.middleware import CSRFProtectionMiddleware
    from .replay_protection import ReplayProtectionMiddleware

    csrf_inst = CSRFProtectionMiddleware(app=None)
    replay_inst = ReplayProtectionMiddleware(app=None)

    exact: set[str] = set()
    exact.update(csrf_inst.excluded_exact_paths)
    exact.update(csrf_inst.origin_only_paths)
    exact.update(replay_inst.exempt_paths)

    prefixes: list[str] = []
    prefixes.extend(csrf_inst.excluded_prefixes)
    prefixes.extend(csrf_inst.origin_only_prefixes)
    prefixes.extend(replay_inst.exempt_prefixes)

    return frozenset(exact), tuple(sorted(set(prefixes)))


def _is_valid_nonce_format(nonce: str) -> bool:
    if not 16 <= len(nonce) <= 128:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in nonce)


class IntegrityPrefetchMiddleware(BaseHTTPMiddleware):

    def __init__(self, app):
        super().__init__(app)
        self._exempt_exact: frozenset[str] | None = None
        self._exempt_prefixes: tuple[str, ...] | None = None
        self._logger = get_module_logger(__name__)

    def _ensure_exempt_loaded(self) -> None:
        if self._exempt_exact is None or self._exempt_prefixes is None:
            self._exempt_exact, self._exempt_prefixes = _build_exempt_paths()

    def _is_exempt(self, path: str) -> bool:
        assert self._exempt_exact is not None
        assert self._exempt_prefixes is not None
        if path.removesuffix("/") in self._exempt_exact:
            return True
        return matches_path_prefix(path, self._exempt_prefixes)

    async def dispatch(self, request: Request, call_next):
        try:
            self._ensure_exempt_loaded()

            request.state.integrity_prefetch = {}

            method = request.method
            keys: list[str] = []
            if not self._is_exempt(request.url.path):
                if method in _CSRF_PROTECTED_METHODS:
                    header_token = (
                        request.headers.get("X-CSRF-Token", "")
                        or request.headers.get("X-CSRFToken", "")
                        or request.headers.get("Csrf-Token", "")
                    )
                    if header_token:
                        keys.append(f"csrf_token:{header_token}")

                if method not in _REPLAY_EXEMPT_METHODS:
                    nonce = request.headers.get("X-Request-Nonce", "")
                    if nonce and _is_valid_nonce_format(nonce):
                        keys.append(f"request_nonce:{nonce}")

            if keys:
                db = _get_db()
                results = await asyncio.gather(
                    *(db.get(k) for k in keys),
                    return_exceptions=True,
                )
                prefetch: dict[str, Any] = {}
                for key, result in zip(keys, results, strict=True):
                    if isinstance(result, BaseException):
                        continue
                    prefetch[key] = result
                request.state.integrity_prefetch = prefetch

        except Exception as exc:
            self._logger.warning(
                "IntegrityPrefetchMiddleware: prefetch failed (proceeding "
                "without prefetch): %s",
                type(exc).__name__,
            )
            request.state.integrity_prefetch = {}

        return await call_next(request)


__all__ = ["IntegrityPrefetchMiddleware"]
