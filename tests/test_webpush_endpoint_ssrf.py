#!/usr/bin/env python3

import pytest
from pydantic import ValidationError

from api.routes.webpush import PushSubscribeRequest

_VALID_KEYS = {"p256dh": "x", "auth": "y"}


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://fcm.googleapis.com/abc",
        "https://127.0.0.1:6379/",
        "https://169.254.169.254/latest/meta-data/",
        "https://192.168.1.1/admin",
        "https://10.0.0.5/",
        "https://localhost/x",
        "https://[::1]/x",
    ],
)
def test_ssrf_endpoints_rejected(endpoint):
    with pytest.raises(ValidationError):
        PushSubscribeRequest(endpoint=endpoint, keys=_VALID_KEYS)


def test_legitimate_https_endpoint_accepted():
    req = PushSubscribeRequest(
        endpoint="https://fcm.googleapis.com/fcm/send/abc123",
        keys=_VALID_KEYS,
    )
    assert req.endpoint.startswith("https://fcm.googleapis.com/")
