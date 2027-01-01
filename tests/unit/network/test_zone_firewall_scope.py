from types import SimpleNamespace

import pytest

from api.network.zones.services import firewall_nft
from api.network.zones.services.firewall_scope import validate_flat_zone_scopes


def zone(zone_id="trusted", **changes):
    values = {
        "zone_id": zone_id,
        "subnet": "192.168.1.0/24",
        "flat_mode_ip_start": "192.168.1.10",
        "flat_mode_ip_end": "192.168.1.20",
        "inter_zone_access": {},
    }
    values.update(changes)
    return SimpleNamespace(**values)


@pytest.mark.parametrize("scope", ["source", "target"])
@pytest.mark.parametrize(
    "start,end",
    [
        (None, None),
        (None, "192.168.1.20"),
        ("192.168.1.10", None),
        ("192.168.1.30", "192.168.1.20"),
        ("::1", "::2"),
        ("invalid", "192.168.1.20"),
    ],
)
def test_invalid_ranges_are_rejected(scope, start, end):
    source = zone(inter_zone_access={"guest": True})
    target = zone("guest")
    broken = source if scope == "source" else target
    broken.flat_mode_ip_start = start
    broken.flat_mode_ip_end = end
    with pytest.raises(ValueError, match="flat-mode scope"):
        validate_flat_zone_scopes(source, {"guest": target})


@pytest.mark.parametrize("allowed", [False, True])
def test_nft_renderer_rejects_incomplete_peer_instead_of_using_subnet(allowed):
    source = zone(inter_zone_access={"guest": allowed})
    peer = zone("guest", flat_mode_ip_end=None)
    with pytest.raises(ValueError, match="guest"):
        firewall_nft.zone_forward_rules(
            source,
            {"guest": peer},
            flat_mode=True,
            router_ip="192.168.1.1",
            router_ll=None,
            dot_reject=False,
            doh_reject=False,
        )


def test_unknown_and_unreferenced_peers_do_not_block_initialization():
    source = zone(
        flat_mode_ip_end="192.168.1.10", inter_zone_access={"not-created-yet": True}
    )
    validate_flat_zone_scopes(
        source, {"unrelated": zone("unrelated", flat_mode_ip_end=None)}
    )


def test_optional_peer_matrix_has_no_targets():
    validate_flat_zone_scopes(zone(inter_zone_access=None), {})
