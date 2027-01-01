from __future__ import annotations

import pytest

from api.infrastructure.crypto.hybrid_kdf import derive_hybrid_session_key
from api.infrastructure.security.hkdf import HkdfInfo

_X25519_TEST_SECRET = bytes.fromhex(
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
)
_MLKEM_TEST_SECRET = bytes.fromhex(
    "1111111122222222333333334444444455555555666666667777777788888888"
)


def test_combiner_returns_32_bytes_by_default() -> None:
    out = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_DH1_HYBRID,
    )
    assert len(out) == 32


def test_combiner_respects_length_kwarg() -> None:
    out = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_ROOT_HYBRID,
        length=64,
    )
    assert len(out) == 64


def test_combiner_deterministic_for_fixed_inputs() -> None:
    first = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_DH1_HYBRID,
    )
    second = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_DH1_HYBRID,
    )
    assert first == second


def test_combiner_refuses_v1_slot() -> None:
    with pytest.raises(ValueError, match=r"/v2 \(hybrid\) HkdfInfo slot"):
        derive_hybrid_session_key(
            x25519_shared=_X25519_TEST_SECRET,
            mlkem_shared=_MLKEM_TEST_SECRET,
            info=HkdfInfo.X3DH_DH1,
        )


def test_combiner_refuses_unrelated_v1_slot() -> None:
    with pytest.raises(ValueError, match=r"/v2 \(hybrid\) HkdfInfo slot"):
        derive_hybrid_session_key(
            x25519_shared=_X25519_TEST_SECRET,
            mlkem_shared=_MLKEM_TEST_SECRET,
            info=HkdfInfo.WEB_PUSH_CEK,
        )


def test_combiner_accepts_all_x3dh_v2_slots() -> None:
    for slot in (
        HkdfInfo.X3DH_DH1_HYBRID,
        HkdfInfo.X3DH_DH2_HYBRID,
        HkdfInfo.X3DH_DH3_HYBRID,
        HkdfInfo.X3DH_DH4_HYBRID,
        HkdfInfo.X3DH_ROOT_HYBRID,
    ):
        out = derive_hybrid_session_key(
            x25519_shared=_X25519_TEST_SECRET,
            mlkem_shared=_MLKEM_TEST_SECRET,
            info=slot,
        )
        assert len(out) == 32


def test_combiner_accepts_all_double_ratchet_v2_slots() -> None:
    for slot in (
        HkdfInfo.DR_ROOT_CHAIN_HYBRID,
        HkdfInfo.DR_SENDING_CHAIN_HYBRID,
        HkdfInfo.DR_RECEIVING_CHAIN_HYBRID,
        HkdfInfo.DR_PQ_RATCHET_HYBRID,
    ):
        out = derive_hybrid_session_key(
            x25519_shared=_X25519_TEST_SECRET,
            mlkem_shared=_MLKEM_TEST_SECRET,
            info=slot,
        )
        assert len(out) == 32


def test_combiner_rejects_short_x25519_secret() -> None:
    with pytest.raises(ValueError, match="x25519_shared must be 32 bytes"):
        derive_hybrid_session_key(
            x25519_shared=b"\x00" * 16,
            mlkem_shared=_MLKEM_TEST_SECRET,
            info=HkdfInfo.X3DH_DH1_HYBRID,
        )


def test_combiner_rejects_long_x25519_secret() -> None:
    with pytest.raises(ValueError, match="x25519_shared must be 32 bytes"):
        derive_hybrid_session_key(
            x25519_shared=b"\x00" * 64,
            mlkem_shared=_MLKEM_TEST_SECRET,
            info=HkdfInfo.X3DH_DH1_HYBRID,
        )


def test_combiner_rejects_short_mlkem_secret() -> None:
    with pytest.raises(ValueError, match="mlkem_shared must be 32 bytes"):
        derive_hybrid_session_key(
            x25519_shared=_X25519_TEST_SECRET,
            mlkem_shared=b"\x00" * 16,
            info=HkdfInfo.X3DH_DH1_HYBRID,
        )


def test_combiner_order_discipline_is_load_bearing() -> None:

    canonical = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_ROOT_HYBRID,
    )
    swapped = derive_hybrid_session_key(
        x25519_shared=_MLKEM_TEST_SECRET,
        mlkem_shared=_X25519_TEST_SECRET,
        info=HkdfInfo.X3DH_ROOT_HYBRID,
    )
    assert canonical != swapped


def test_combiner_domain_separation_across_slots() -> None:
    k1 = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_DH1_HYBRID,
    )
    k2 = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_DH2_HYBRID,
    )
    assert k1 != k2


def test_combiner_salt_changes_output() -> None:
    k_no_salt = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_ROOT_HYBRID,
    )
    k_with_salt = derive_hybrid_session_key(
        x25519_shared=_X25519_TEST_SECRET,
        mlkem_shared=_MLKEM_TEST_SECRET,
        info=HkdfInfo.X3DH_ROOT_HYBRID,
        salt=b"some-salt-bytes",
    )
    assert k_no_salt != k_with_salt


def test_combiner_rejects_raw_bytes_info() -> None:
    with pytest.raises((TypeError, ValueError)):
        derive_hybrid_session_key(
            x25519_shared=_X25519_TEST_SECRET,
            mlkem_shared=_MLKEM_TEST_SECRET,
            info=b"gadnet/e2ee/x3dh/root/v2",  # type: ignore[arg-type]
        )
