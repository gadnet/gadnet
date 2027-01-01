import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from api.infrastructure.crypto import vapid as vapid_mod
from api.infrastructure.notifications import push_worker as pw

_WNS_ENDPOINT = "https://wns2-by3p.notify.windows.com/w/?token=AQ%3a%3aFAKE"
_FCM_ENDPOINT = "https://fcm.googleapis.com/fcm/send/FAKE"
_MOZILLA_ENDPOINT = "https://updates.push.services.mozilla.com/wpush/v2/FAKE"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _lower(headers) -> dict[str, str]:
    return {str(k).lower(): v for k, v in dict(headers).items()}


@pytest.fixture
def keypair():
    return vapid_mod._generate()


class TestServiceHeaders:
    def test_wns_gets_a_cache_policy_matching_the_ttl(self):
        assert _lower(pw._service_headers(_WNS_ENDPOINT, 86400)) == {
            "x-wns-cache-policy": "cache"
        }
        assert _lower(pw._service_headers(_WNS_ENDPOINT, 0)) == {
            "x-wns-cache-policy": "no-cache"
        }

    def test_other_services_get_nothing_extra(self):
        assert pw._service_headers(_FCM_ENDPOINT, 86400) == {}
        assert pw._service_headers(_MOZILLA_ENDPOINT, 0) == {}

    def test_suffix_match_is_label_bounded(self):
        assert (
            pw._service_headers("https://notify.windows.com.evil.example/w/", 60) == {}
        )
        assert pw._service_headers("https://notify.windows.com/w/", 60)
        assert pw._service_headers(_WNS_ENDPOINT.replace("wns2-by3p", "wns2-am3p"), 60)


class TestPushTtl:
    def test_default_is_not_zero(self, monkeypatch):
        from api.core import config as config_mod

        monkeypatch.setattr(
            config_mod, "_get_system_value", lambda key, default=None: default
        )
        assert pw._push_ttl_seconds() == 86400

    @pytest.mark.parametrize("raw", ["not-a-number", "", None, "-5"])
    def test_unusable_values_never_raise(self, monkeypatch, raw):
        from api.core import config as config_mod

        monkeypatch.setattr(
            config_mod, "_get_system_value", lambda key, default=None: raw
        )
        assert pw._push_ttl_seconds() >= 0

    def test_operator_value_is_honoured(self, monkeypatch):
        from api.core import config as config_mod

        monkeypatch.setattr(
            config_mod, "_get_system_value", lambda key, default=None: "600"
        )
        assert pw._push_ttl_seconds() == 600


def _send(endpoint: str, keypair, ttl: int) -> dict[str, str]:
    receiver = ec.generate_private_key(ec.SECP256R1())
    p256dh = _b64url(
        receiver.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
    )
    captured: dict[str, object] = {}

    class _FakeResponse:
        status_code = 201
        ok = True
        text = ""
        headers: dict[str, str] = {}

    class _FakeSession:
        def post(self, url, **kwargs):
            captured["headers"] = kwargs.get("headers", {})
            return _FakeResponse()

    from pywebpush import webpush

    webpush(
        subscription_info={
            "endpoint": endpoint,
            "keys": {"p256dh": p256dh, "auth": _b64url(b"0123456789abcdef")},
        },
        data='{"title":"x"}',
        vapid_private_key=pw._vapid_signer(keypair),
        vapid_claims={"sub": "mailto:admin@gadnet.local"},
        ttl=ttl,
        headers=pw._service_headers(endpoint, ttl),
        requests_session=_FakeSession(),
    )
    return _lower(captured["headers"])


class TestOnTheWire:
    def test_wns_request_carries_ttl_and_cache_policy_together(self, keypair):
        headers = _send(_WNS_ENDPOINT, keypair, 86400)
        assert headers["ttl"] == "86400"
        assert headers["x-wns-cache-policy"] == "cache"

    def test_fcm_request_carries_the_ttl_and_no_wns_header(self, keypair):
        headers = _send(_FCM_ENDPOINT, keypair, 86400)
        assert headers["ttl"] == "86400"
        assert "x-wns-cache-policy" not in headers


class TestFailureDetail:
    def test_wns_header_reason_survives_an_empty_body(self):
        from pywebpush import WebPushException

        class _Response:
            status_code = 400
            reason = "Bad Request"
            text = ""
            headers = {
                "x-wns-error-description": (
                    "Ttl value conflicts with X-WNS-Cache-Policy."
                ),
                "x-wns-status": "dropped",
            }

        detail = pw._failure_detail(
            WebPushException(
                "Push failed: 400 Bad Request\nResponse body:", _Response()
            )
        )
        assert "Ttl value conflicts" in detail
        assert "x-wns-status=dropped" in detail

    def test_a_response_without_headers_is_not_a_crash(self):
        from pywebpush import WebPushException

        assert pw._failure_detail(WebPushException("boom", None))
