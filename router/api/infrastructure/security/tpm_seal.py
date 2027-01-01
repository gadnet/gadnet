#!/usr/bin/env python3

from __future__ import annotations

import getpass
import hashlib
import secrets
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from api.infrastructure.logging.logger_factory import get_module_logger

from .hkdf import HkdfInfo, derive

_audit_silent_logger = get_module_logger(__name__)
if TYPE_CHECKING:
    from collections.abc import Iterator


_MAGIC = b"GSK1"
_BACKEND_SOFTWARE = 0x01
_BACKEND_TPM = 0x02
_RESERVED = b"\x00\x00\x00"
_HEADER_LEN = len(_MAGIC) + 1 + len(_RESERVED)
_NONCE_LEN = 12
_TAG_LEN = 16

_MACHINE_ID_PATH = Path("/etc/machine-id")
_CPUINFO_PATH = Path("/proc/cpuinfo")
_TPM_DEVICE_PATH = Path("/dev/tpmrm0")


def _read_machine_id() -> bytes:
    try:
        if _MACHINE_ID_PATH.exists():
            data = _MACHINE_ID_PATH.read_bytes().strip()
            if data:
                return data
    except OSError as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    try:
        user = getpass.getuser()
    except (OSError, KeyError):
        user = "unknown"
    fallback = f"gadnet-dev-fallback/{user}".encode()
    return hashlib.sha256(fallback).digest()


def _read_cpu_serial() -> bytes:
    try:
        if _CPUINFO_PATH.exists():
            text = _CPUINFO_PATH.read_text(encoding="utf-8", errors="ignore")
            for line in text.splitlines():
                key, _, value = line.partition(":")
                if key.strip().lower() == "serial":
                    return value.strip().encode("utf-8")
            return hashlib.sha256(text.encode("utf-8")).digest()
    except OSError as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    return b"gadnet-no-cpu-serial"


def _hardware_seed(key_store_path: Path) -> bytes:
    parts: list[bytes] = []
    parts.append(b"gadnet/tpm_seal/sw_seed/v1")
    parts.append(_read_machine_id())
    parts.append(_read_cpu_serial())
    try:
        st = key_store_path.stat()
        parts.append(str(st.st_dev).encode("ascii"))
    except OSError:
        parts.append(b"no-stat")
    return hashlib.sha256(b"\x00".join(parts)).digest()


def _derive_software_wrapping_key(key_store_path: Path) -> bytes:
    seed = _hardware_seed(key_store_path)
    return derive(
        ikm=b"gadnet/tpm_seal/wrapping_key/ikm/v1",
        info=HkdfInfo.TPM_UNSEAL_DERIVE,
        length=32,
        salt=seed,
    )


def _tpm_available() -> bool:
    if not _TPM_DEVICE_PATH.exists():
        return False
    try:
        import importlib.util

        return importlib.util.find_spec("tpm2_pytss") is not None
    except ImportError:
        return False


def _seal_software(plaintext: bytes, key_store_path: Path) -> bytes:
    wrapping_key = _derive_software_wrapping_key(key_store_path)
    nonce = secrets.token_bytes(_NONCE_LEN)
    aesgcm = AESGCM(wrapping_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    del wrapping_key
    return _MAGIC + bytes([_BACKEND_SOFTWARE]) + _RESERVED + nonce + ciphertext


def _unseal_software(blob: bytes, key_store_path: Path) -> bytearray:
    if len(blob) < _HEADER_LEN + _NONCE_LEN + _TAG_LEN:
        raise ValueError("Sealed blob truncated (software backend)")
    nonce = blob[_HEADER_LEN : _HEADER_LEN + _NONCE_LEN]
    ciphertext = blob[_HEADER_LEN + _NONCE_LEN :]
    wrapping_key = _derive_software_wrapping_key(key_store_path)
    try:
        aesgcm = AESGCM(wrapping_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    finally:
        del wrapping_key
    out = bytearray(plaintext)
    del plaintext
    return out


def is_sealed_blob(blob: bytes) -> bool:
    return len(blob) >= len(_MAGIC) and blob[: len(_MAGIC)] == _MAGIC


def seal(plaintext: bytes, key_store_path: Path) -> bytes:
    if _tpm_available():  # pragma: no cover
        pass
    return _seal_software(plaintext, key_store_path)


def unseal(blob: bytes, key_store_path: Path) -> bytearray:
    if not is_sealed_blob(blob):
        raise ValueError(
            "Not a sealed blob (missing GSK1 magic). Use is_sealed_blob() to "
            "detect legacy plaintext during one-time migration."
        )
    backend = blob[len(_MAGIC)]
    if backend == _BACKEND_SOFTWARE:
        return _unseal_software(blob, key_store_path)
    if backend == _BACKEND_TPM:  # pragma: no cover
        raise NotImplementedError(
            "TPM-sealed blob found but TPM backend not yet implemented "
            "(COMM-KEY-02 software fallback only on RPi5 today)"
        )
    raise ValueError(f"Unknown sealed-blob backend tag: 0x{backend:02x}")


def zeroize(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


@contextmanager
def unsealed_context(blob: bytes, key_store_path: Path) -> Iterator[bytearray]:
    buf = unseal(blob, key_store_path)
    try:
        yield buf
    finally:
        zeroize(buf)


__all__ = [
    "is_sealed_blob",
    "seal",
    "unseal",
    "unsealed_context",
    "zeroize",
]
