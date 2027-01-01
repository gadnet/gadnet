from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_host_ipv6_state(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.network.ports import service

    monkeypatch.setattr(service, "addr_gen_mode", lambda name: None)
