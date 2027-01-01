import base64
import json
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pywebpush import WebPusher

from api.infrastructure.notifications import push_worker as pw


def _subscription() -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    raw = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    return {
        "endpoint": "https://fcm.googleapis.com/fcm/send/FAKE",
        "keys": {"p256dh": b64(raw), "auth": b64(os.urandom(16))},
    }


def _payload(body: str, title: str = "Alert") -> dict:
    return {
        "title": title,
        "body": body,
        "tag": "t-1",
        "receipt_id": "r" * 32,
        "actions": [{"action": "view", "title": "Zobacz szczegóły"}],
        "data": {"url": "/admin/security", "level": "alert"},
    }


def test_short_payload_is_unchanged_and_not_ascii_escaped():
    text = pw._serialize_push_payload(_payload("Zażółć gęślą jaźń"))
    assert "Zażółć gęślą jaźń" in text
    assert "\\u" not in text
    assert json.loads(text)["body"] == "Zażółć gęślą jaźń"


@pytest.mark.parametrize("unit", ["ż", "a", "\U0001f512", '"'])
def test_long_body_is_trimmed_to_one_record(unit):
    text = pw._serialize_push_payload(_payload(unit * 5000))
    assert len(text.encode("utf-8")) <= pw._PUSH_PLAINTEXT_MAX_OCTETS
    parsed = json.loads(text)
    assert parsed["body"].endswith("…")
    assert parsed["body"].startswith(unit)
    assert parsed["tag"] == "t-1" and parsed["data"]["url"] == "/admin/security"


def test_trimmed_payload_encrypts_to_a_single_aes128gcm_record():
    text = pw._serialize_push_payload(_payload("ą" * 4000, title="Ł" * 300))
    encoded = WebPusher(_subscription()).encode(
        text.encode("utf-8"), content_encoding="aes128gcm"
    )
    assert len(encoded["body"]) <= 4096


def test_title_is_trimmed_when_the_body_alone_is_not_enough():
    text = pw._serialize_push_payload(_payload("", title="T" * 6000))
    assert len(text.encode("utf-8")) <= pw._PUSH_PLAINTEXT_MAX_OCTETS
    assert json.loads(text)["title"].endswith("…")


def test_payload_that_cannot_fit_raises_instead_of_splitting():
    payload = _payload("x")
    payload["data"]["url"] = "/" + "a" * 5000
    with pytest.raises(ValueError):
        pw._serialize_push_payload(payload)


@pytest.mark.parametrize(
    ("configured", "expected"),
    [
        ("https://example.org/contact", "https://example.org/contact"),
        ("mailto:ops@example.org", "mailto:ops@example.org"),
        ("admin@gadnet.lan", pw._VAPID_SUBJECT_DEFAULT),
        ("https://", pw._VAPID_SUBJECT_DEFAULT),
        ("mailto:nobody", pw._VAPID_SUBJECT_DEFAULT),
        ("", pw._VAPID_SUBJECT_DEFAULT),
    ],
)
def test_vapid_subject_is_an_https_or_mailto_contact(monkeypatch, configured, expected):
    from api.core import config

    monkeypatch.setattr(
        config,
        "_get_system_value",
        lambda key, default=None, **kw: (
            configured if key == "PUSH_VAPID_SUBJECT" else default
        ),
    )
    assert pw._vapid_subject() == expected


def test_default_vapid_subject_is_not_the_private_router_name():
    assert pw._VAPID_SUBJECT_DEFAULT.startswith("https://")
    assert ".lan" not in pw._VAPID_SUBJECT_DEFAULT


def test_urgency_high_only_for_alert_level():
    assert pw._urgency_headers({"level": "alert"}) == {"Urgency": "high"}
    assert pw._urgency_headers({"level": "info"}) == {}
    assert pw._urgency_headers({}) == {}
