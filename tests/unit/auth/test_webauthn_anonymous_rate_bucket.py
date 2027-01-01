from api.auth.webauthn.manager import _anonymous_rate_identifier
from api.infrastructure.middleware.correlation import client_ip_var


def test_anonymous_bucket_is_per_client_address():
    token = client_ip_var.set("10.0.0.31")
    try:
        a = _anonymous_rate_identifier()
    finally:
        client_ip_var.reset(token)
    token = client_ip_var.set("10.0.0.32")
    try:
        b = _anonymous_rate_identifier()
    finally:
        client_ip_var.reset(token)
    assert a == "anonymous:10.0.0.31"
    assert a != b


def test_without_request_context_the_old_bucket_remains():
    assert _anonymous_rate_identifier() == "anonymous"
