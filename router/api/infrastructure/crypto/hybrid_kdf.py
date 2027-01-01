from __future__ import annotations

from api.infrastructure.security.hkdf import HkdfInfo, derive

_X25519_SHARED_SECRET_LEN = 32
_MLKEM768_SHARED_SECRET_LEN = 32


_HYBRID_V2_SLOTS: frozenset[HkdfInfo] = frozenset(
    {
        HkdfInfo.X3DH_DH1_HYBRID,
        HkdfInfo.X3DH_DH2_HYBRID,
        HkdfInfo.X3DH_DH3_HYBRID,
        HkdfInfo.X3DH_DH4_HYBRID,
        HkdfInfo.X3DH_ROOT_HYBRID,
        HkdfInfo.DR_ROOT_CHAIN_HYBRID,
        HkdfInfo.DR_SENDING_CHAIN_HYBRID,
        HkdfInfo.DR_RECEIVING_CHAIN_HYBRID,
        HkdfInfo.DR_PQ_RATCHET_HYBRID,
    }
)


def derive_hybrid_session_key(
    *,
    x25519_shared: bytes,
    mlkem_shared: bytes,
    info: HkdfInfo,
    salt: bytes | None = None,
    length: int = 32,
) -> bytes:
    if info not in _HYBRID_V2_SLOTS:
        raise ValueError(
            "derive_hybrid_session_key requires a /v2 (hybrid) HkdfInfo slot; "
            f"got {info!r}. Add a new HkdfInfo /v2 member to the registry "
            "before calling here."
        )
    if len(x25519_shared) != _X25519_SHARED_SECRET_LEN:
        raise ValueError(
            f"x25519_shared must be {_X25519_SHARED_SECRET_LEN} bytes "
            f"(RFC 7748 §5); got {len(x25519_shared)}"
        )
    if len(mlkem_shared) != _MLKEM768_SHARED_SECRET_LEN:
        raise ValueError(
            f"mlkem_shared must be {_MLKEM768_SHARED_SECRET_LEN} bytes "
            f"(FIPS 203 §4.2); got {len(mlkem_shared)}"
        )
    combined = x25519_shared + mlkem_shared
    return derive(combined, info=info, length=length, salt=salt)


__all__ = ["derive_hybrid_session_key"]
