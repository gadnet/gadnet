from __future__ import annotations

from api.network.p2p_block import _parse_ports


def test_parse_ports_validates():
    assert _parse_ports("6881:6889, 6969 ,") == ["6881:6889", "6969"]
