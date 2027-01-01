from ipaddress import IPv4Address
from unittest.mock import AsyncMock

import pytest

from api.network.internet_access import observation
from api.network.netfilter import names

MAC = "02:aa:00:00:00:09"
OTHER_MAC = "02:aa:00:00:00:10"
BRIDGE = "br-guest"
ZONE = "ZONE_GUEST"
POLICY_ZONE = "GADNET_INET_Z_GUEST"
DEVICE = "GADNET_INET_DEV"
SOURCE = IPv4Address("192.0.2.9")


def _nft_rule(chain, *conditions, comment=""):
    return {
        "rule": {
            "chain": chain,
            "expr": [*conditions, {"counter": {"packets": 0, "bytes": 0}}],
            "comment": comment,
        }
    }


def _match(left, right):
    return {"match": {"left": left, "op": "==", "right": right}}


def _jump(target):
    return {"jump": {"target": target}}


def _nft_table(*, source_match, device=True, detached=False):
    rows = [
        {"chain": {"name": "forward", "hook": "forward", "type": "filter"}},
        *(
            {"chain": {"name": name}}
            for name in (names.ZONE_DISPATCH, ZONE, POLICY_ZONE, DEVICE)
        ),
        _nft_rule("forward", _jump(names.ZONE_DISPATCH)),
        _nft_rule(names.ZONE_DISPATCH, source_match, _jump(ZONE)),
        _nft_rule(
            ZONE,
            _match(
                observation._IP_SOURCE, {"prefix": {"addr": "192.0.2.0", "len": 24}}
            ),
            _jump(POLICY_ZONE),
        ),
        _nft_rule(
            DEVICE,
            _match(observation._MAC_SOURCE, OTHER_MAC),
            {"reject": None},
            comment="gadnet:inet:dev:other",
        ),
    ]
    if not detached:
        rows.append(_nft_rule(POLICY_ZONE, _jump(DEVICE)))
    rows.append(
        _nft_rule(POLICY_ZONE, {"accept": None}, comment="gadnet:inet:zone:private-id")
    )
    if device:
        rows.append(
            _nft_rule(
                DEVICE,
                _match(observation._MAC_SOURCE, MAC),
                {"reject": None},
                comment="gadnet:inet:dev:private-id",
            )
        )
    return {"nftables": rows}


@pytest.mark.parametrize(
    ("source_match", "device", "detached", "expected"),
    [
        (
            _match(observation._INGRESS, BRIDGE),
            True,
            False,
            ("attached", "device", 0, 1),
        ),
        (
            _match(observation._IP_SOURCE, {"range": ["192.0.2.2", "192.0.2.20"]}),
            False,
            False,
            ("attached", "zone", 1, 0),
        ),
        (
            _match(observation._INGRESS, "br-other"),
            True,
            False,
            ("incomplete", None, 0, 0),
        ),
        (
            _match({"meta": {"key": "oifname"}}, BRIDGE),
            True,
            False,
            ("incomplete", None, 0, 0),
        ),
        (_match(observation._INGRESS, BRIDGE), True, True, ("incomplete", None, 0, 0)),
    ],
)
async def test_nft_policy_observation_checks_ipv4_ingress_and_reports_tagged_verdicts(
    monkeypatch, source_match, device, detached, expected
):
    monkeypatch.setattr(observation.backend, "recorded_backend", lambda: "nftables")
    read = AsyncMock(
        return_value=_nft_table(
            source_match=source_match, device=device, detached=detached
        )
    )
    monkeypatch.setattr(observation.nft, "list_table", read)

    answer = await observation.observe_ipv4_policy(MAC.upper(), SOURCE, BRIDGE, "guest")

    assert (
        tuple(answer[key] for key in ("path", "scope", "accept_rules", "reject_rules"))
        == expected
    )
    assert "private-id" not in repr(answer) and MAC not in repr(answer)
    read.assert_awaited_once_with(terse=True)
