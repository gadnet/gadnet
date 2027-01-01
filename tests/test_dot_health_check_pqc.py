from __future__ import annotations

import ssl

from api.certificates.ssl_manager import (
    STRICT_TLS13_CIPHERSUITES,
    apply_strict_tls_options,
)


def test_apply_strict_tls_options_is_idempotent_on_client_context():
    ctx = ssl.create_default_context()
    apply_strict_tls_options(ctx)
    apply_strict_tls_options(ctx)
    assert ctx.options & ssl.OP_NO_TICKET
    assert ctx.options & ssl.OP_NO_COMPRESSION


def test_strict_tls_options_set_no_ticket_on_client_context():
    ctx = ssl.create_default_context()
    apply_strict_tls_options(ctx)
    assert ctx.options & ssl.OP_NO_TICKET


def test_strict_tls_options_set_no_compression_on_client_context():
    ctx = ssl.create_default_context()
    apply_strict_tls_options(ctx)
    assert ctx.options & ssl.OP_NO_COMPRESSION


def test_strict_tls_options_pins_tls13_ciphersuites_on_client():
    ctx = ssl.create_default_context()
    apply_strict_tls_options(ctx)
    ciphers = {c["name"] for c in ctx.get_ciphers()}
    for declared in STRICT_TLS13_CIPHERSUITES.split(":"):
        assert (
            declared in ciphers
        ), f"Expected TLS 1.3 cipher {declared} on client ctx, missing"


def test_dot_health_check_imports_apply_strict_tls_options():
    import importlib
    import inspect

    dpm_module = importlib.import_module("api.network.dns_filter.dns_protocol_manager")
    src = inspect.getsource(dpm_module.DNSProtocolManager.check_resolver_health)
    assert "apply_strict_tls_options" in src
