from __future__ import annotations

from fastapi import FastAPI

from api.startup import middleware_config as mc

REJECTING = [
    "_configure_authentication",
    "_configure_admin_certificate",
    "_configure_csrf_protection",
    "_configure_rate_limiting",
    "_configure_replay_protection",
    "_configure_domain_routing",
    "_configure_trusted_hosts",
]


def test_access_logging_is_registered_outside_the_rejecting_layers(monkeypatch) -> None:
    order: list[str] = []
    for name in dir(mc):
        if name.startswith("_configure_"):
            monkeypatch.setattr(mc, name, lambda *a, _n=name, **k: order.append(_n))
    monkeypatch.setattr(mc, "_import_middleware_components", lambda app: None)

    mc.configure_middleware(FastAPI())

    access = order.index("_configure_access_logging")
    for layer in REJECTING:
        assert order.index(layer) < access, f"{layer} still wraps the access log"
    assert access < order.index("_configure_correlation")
