from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

from api.registration.certificate._helpers.csr_parser import validate_client_public_key

_ROUTES = (
    Path(__file__).resolve().parents[3] / "router/api" / "registration" / "certificate"
)


@pytest.mark.parametrize("bits", [2048, 3072])
def test_rsa_at_or_above_2048_is_accepted(bits: int) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    assert validate_client_public_key(key) is None


def test_rsa_below_2048_is_rejected() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key()
    assert "2048" in (validate_client_public_key(key) or "")


@pytest.mark.parametrize("curve", [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()])
def test_nist_p_curves_are_accepted(curve) -> None:
    key = ec.generate_private_key(curve).public_key()
    assert validate_client_public_key(key) is None


def test_secp256k1_is_rejected() -> None:
    key = ec.generate_private_key(ec.SECP256K1()).public_key()
    assert "curve" in (validate_client_public_key(key) or "")


def test_ed25519_and_dsa_are_rejected() -> None:
    assert validate_client_public_key(ed25519.Ed25519PrivateKey.generate().public_key())
    assert validate_client_public_key(dsa.generate_private_key(2048).public_key())


@pytest.mark.parametrize("route_file", ["core_routes.py", "mobile_routes.py"])
def test_both_enrolment_routes_call_the_gate(route_file: str) -> None:
    text = (_ROUTES / route_file).read_text(encoding="utf-8")
    assert "validate_client_public_key(public_key)" in text, route_file
    assert 'hasattr(public_key, "key_size")' not in text, route_file
    assert "validity_days=365" not in text, "lifetime comes from system.conf now"
