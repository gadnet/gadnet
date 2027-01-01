import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from py_vapid import Vapid as VapidSigner

from api.infrastructure.crypto import vapid as vapid_mod
from api.infrastructure.notifications import push_worker as pw

_PROD_SUB = "mailto:admin@gadnet.local"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


@pytest.fixture
def keypair():
    return vapid_mod._generate()


def test_worker_signer_accepts_the_stored_pkcs8_pem(keypair):
    signer = pw._vapid_signer(keypair)
    assert isinstance(signer, VapidSigner)

    headers = signer.sign({"aud": "https://push.example.com", "sub": _PROD_SUB})
    auth = headers["Authorization"]
    assert auth.startswith("vapid ")
    assert f"k={keypair.public_b64url}" in auth


def test_pem_armor_is_not_something_from_string_can_eat(keypair):
    with pytest.raises(Exception):
        VapidSigner.from_string(keypair.private_pem)


def test_signer_is_cached_and_rotation_invalidates_it(keypair):
    first = pw._vapid_signer(keypair)
    assert pw._vapid_signer(keypair) is first

    rotated = vapid_mod._generate()
    assert pw._vapid_signer(rotated) is not first


def test_pywebpush_accepts_the_signer_object(keypair):
    receiver = ec.generate_private_key(ec.SECP256R1())
    p256dh = _b64url(
        receiver.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
    )

    captured = {}

    class _FakeResponse:
        status_code = 201
        ok = True
        text = ""
        headers: dict[str, str] = {}

    class _FakeSession:
        def post(self, endpoint, **kwargs):
            captured["endpoint"] = endpoint
            captured["headers"] = kwargs.get("headers", {})
            return _FakeResponse()

    from pywebpush import webpush

    response = webpush(
        subscription_info={
            "endpoint": "https://push.example.com/send/abc",
            "keys": {"p256dh": p256dh, "auth": _b64url(b"0123456789abcdef")},
        },
        data='{"title":"x"}',
        vapid_private_key=pw._vapid_signer(keypair),
        vapid_claims={"sub": _PROD_SUB},
        requests_session=_FakeSession(),
    )

    assert response.status_code == 201
    assert captured["headers"]["Authorization"].startswith("vapid ")
    assert f"k={keypair.public_b64url}" in captured["headers"]["Authorization"]
