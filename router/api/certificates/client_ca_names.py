from __future__ import annotations

import ctypes
import ctypes.util
import os
import ssl
import sys

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)


def _libssl() -> ctypes.CDLL | None:
    if os.name != "posix":
        return None
    major = ssl.OPENSSL_VERSION_INFO[0]
    for name in (f"libssl.so.{major}", ctypes.util.find_library("ssl")):
        if not name:
            continue
        try:
            return ctypes.CDLL(name)
        except OSError:
            continue
    return None


def _ssl_ctx_pointer(context: ssl.SSLContext) -> int | None:
    if sys.implementation.name != "cpython":
        return None
    return ctypes.c_void_p.from_address(id(context) + object.__basicsize__).value


def advertise_client_ca_names(context: ssl.SSLContext, ca_file: str) -> bool:
    try:
        lib = _libssl()
        pointer = _ssl_ctx_pointer(context)
        if lib is None or not pointer or not os.path.isfile(ca_file):
            return False

        lib.SSL_CTX_get_verify_mode.argtypes = [ctypes.c_void_p]
        lib.SSL_CTX_get_verify_mode.restype = ctypes.c_int
        lib.SSL_CTX_get_options.argtypes = [ctypes.c_void_p]
        lib.SSL_CTX_get_options.restype = ctypes.c_uint64
        lib.SSL_load_client_CA_file.argtypes = [ctypes.c_char_p]
        lib.SSL_load_client_CA_file.restype = ctypes.c_void_p
        lib.SSL_CTX_set_client_CA_list.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.SSL_CTX_set_client_CA_list.restype = None

        if lib.SSL_CTX_get_verify_mode(pointer) != int(context.verify_mode):
            _logger.warning("client CA names not set: SSL_CTX verify mode mismatch")
            return False
        if lib.SSL_CTX_get_options(pointer) != int(context.options):
            _logger.warning("client CA names not set: SSL_CTX options mismatch")
            return False

        names = lib.SSL_load_client_CA_file(os.fsencode(ca_file))
        if not names:
            _logger.warning("client CA names not set: no certificate in %s", ca_file)
            return False
        lib.SSL_CTX_set_client_CA_list(pointer, names)
        return True
    except Exception as exc:  # noqa: BLE001
        _logger.warning("client CA names not set: %s", exc)
        return False
