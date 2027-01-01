#!/usr/bin/env python3

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.hashes import HashAlgorithm


class HkdfInfo(StrEnum):

    SESSION_TOKEN = "gadnet/session_token/v1"

    TPM_UNSEAL_DERIVE = "gadnet/tpm_unseal/derive/v1"

    X3DH_DH1 = "gadnet/e2ee/x3dh/dh1/v1"

    X3DH_DH2 = "gadnet/e2ee/x3dh/dh2/v1"

    X3DH_DH3 = "gadnet/e2ee/x3dh/dh3/v1"

    X3DH_DH4 = "gadnet/e2ee/x3dh/dh4/v1"

    X3DH_ROOT = "gadnet/e2ee/x3dh/root/v1"

    DR_ROOT_CHAIN = "gadnet/e2ee/dr/root/v1"

    DR_SENDING_CHAIN = "gadnet/e2ee/dr/sending/v1"

    DR_RECEIVING_CHAIN = "gadnet/e2ee/dr/receiving/v1"

    X3DH_DH1_HYBRID = "gadnet/e2ee/x3dh/dh1/v2"

    X3DH_DH2_HYBRID = "gadnet/e2ee/x3dh/dh2/v2"

    X3DH_DH3_HYBRID = "gadnet/e2ee/x3dh/dh3/v2"

    X3DH_DH4_HYBRID = "gadnet/e2ee/x3dh/dh4/v2"

    X3DH_ROOT_HYBRID = "gadnet/e2ee/x3dh/root/v2"

    DR_ROOT_CHAIN_HYBRID = "gadnet/e2ee/dr/root/v2"

    DR_SENDING_CHAIN_HYBRID = "gadnet/e2ee/dr/sending/v2"

    DR_RECEIVING_CHAIN_HYBRID = "gadnet/e2ee/dr/receiving/v2"

    DR_PQ_RATCHET_HYBRID = "gadnet/e2ee/dr/pq_ratchet/v2"

    WEB_PUSH_CEK = "gadnet/webpush/cek/v1"

    CSRF_STATELESS_SIGNING = "gadnet/csrf/stateless/v1"

    REQUEST_INTEGRITY_SIGNING = "gadnet/request/integrity/v1"

    DSAR_EXPORT_INTEGRITY = "gadnet/gdpr/dsar_export/v1"

    DSAR_PSEUDONYM = "gadnet/gdpr/dsar_pseudonym/v2"

    AT_REST_REDIS = "gadnet/at-rest/redis/v2"


_RFC5869_MAX_LENGTH_FACTOR = 255


def _resolve_hash(hash_algorithm: HashAlgorithm | None) -> HashAlgorithm:
    return hash_algorithm if hash_algorithm is not None else hashes.SHA256()


def _validate_length(length: int, hash_algorithm: HashAlgorithm) -> None:
    if length <= 0:
        raise ValueError("HKDF output length must be positive")
    max_length = _RFC5869_MAX_LENGTH_FACTOR * hash_algorithm.digest_size
    if length > max_length:
        raise ValueError(
            f"HKDF output length {length} exceeds RFC 5869 §2.3 maximum "
            f"of 255 * HashLen = {max_length} bytes for "
            f"{hash_algorithm.name}"
        )


def _validate_info(info: HkdfInfo) -> bytes:
    if not isinstance(info, HkdfInfo):
        raise TypeError(
            "HKDF `info` must be an `HkdfInfo` enum member (per RFC 5869 §3.1 "
            "registry policy); got "
            f"{type(info).__name__}. Add a new `HkdfInfo` member instead of "
            "inlining a literal at the call site."
        )
    return info.value.encode("utf-8")


def derive(
    ikm: bytes,
    *,
    info: HkdfInfo,
    length: int = 32,
    salt: bytes | None = None,
    hash_algorithm: HashAlgorithm | None = None,
) -> bytes:
    info_bytes = _validate_info(info)
    algorithm = _resolve_hash(hash_algorithm)
    _validate_length(length, algorithm)
    kdf = HKDF(
        algorithm=algorithm,
        length=length,
        salt=salt,
        info=info_bytes,
    )
    return kdf.derive(ikm)


def derive_extract_only(
    ikm: bytes,
    salt: bytes,
    *,
    hash_algorithm: HashAlgorithm | None = None,
) -> bytes:
    algorithm = _resolve_hash(hash_algorithm)
    import hmac

    hash_name = algorithm.name
    return hmac.new(salt, ikm, hash_name).digest()


def derive_expand_only(
    prk: bytes,
    info: HkdfInfo,
    length: int = 32,
    *,
    hash_algorithm: HashAlgorithm | None = None,
) -> bytes:
    info_bytes = _validate_info(info)
    algorithm = _resolve_hash(hash_algorithm)
    _validate_length(length, algorithm)
    kdf = HKDFExpand(
        algorithm=algorithm,
        length=length,
        info=info_bytes,
    )
    return kdf.derive(prk)


def derive_purpose_key(
    secret: str | bytes, info: HkdfInfo, *, length: int = 32
) -> bytes:
    ikm = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not ikm:
        raise ValueError("derive_purpose_key: empty secret")
    return derive(ikm, info=info, length=length, salt=None)


__all__ = [
    "HkdfInfo",
    "derive",
    "derive_extract_only",
    "derive_expand_only",
    "derive_purpose_key",
]
