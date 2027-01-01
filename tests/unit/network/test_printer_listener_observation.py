from unittest.mock import AsyncMock, Mock

import pytest

from api.network.printing import listener_observation as listener


@pytest.mark.parametrize(
    ("payload", "observed"),
    [(b"missing\n", "missing"), (b"", ()), (b"6\n4\n6\n", (4, 6))],
)
async def test_socket_reader_preserves_helper_results(monkeypatch, payload, observed):
    helper = AsyncMock(return_value=payload)
    monkeypatch.setattr(listener, "priv_ipp_listener_async", helper)
    assert await listener.observe_proxy_socket(8631) == observed
    helper.assert_awaited_once_with(8631)


async def test_socket_reader_refuses_unrecognized_helper_output(monkeypatch):
    monkeypatch.setattr(
        listener, "priv_ipp_listener_async", AsyncMock(return_value=b"ipv4 port open")
    )
    with pytest.raises(ValueError, match="Invalid IPP listener status"):
        await listener.observe_proxy_socket(8631)


def _nft_item(kind, **fields):
    return {kind: {"family": "inet", "table": "gadnet", **fields}}


def _match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def _nft_table(bridge="br-admin", port=8631, defect=None):
    hook = "output" if defect == "wrong_hook" else "input"
    jump = [{"jump": {"target": "PRINTER_LISTEN"}}]
    bridge_match = _match({"meta": {"key": "iifname"}}, {"set": ["br-lan", bridge]})
    if defect == "conditional_jump":
        jump.insert(0, bridge_match)
    rules = [
        _nft_item("chain", name="input", hook=hook, type="filter"),
        _nft_item("chain", name="PRINTER_LISTEN"),
        _nft_item("rule", chain="input", expr=jump),
    ]
    expressions = [
        bridge_match,
        _match({"payload": {"protocol": "tcp", "field": "dport"}}, port),
        _match(
            {"ct": {"key": "state"}},
            ["new"] if defect == "wrong_states" else ["established", "new"],
            "in",
        ),
        {"counter": {"packets": 0, "bytes": 0}},
        {"accept": None},
    ]
    if defect == "extra_condition":
        expressions.insert(0, _match({"meta": {"key": "mark"}}, 1))
    rules.append(
        _nft_item(
            "rule",
            chain="PRINTER_LISTEN",
            comment="gadnet:printer_listen" if defect != "wrong_tag" else "manual",
            expr=expressions,
        )
    )
    return {"nftables": rules}


@pytest.mark.parametrize(
    ("defect", "state"),
    [
        (None, "linked_rule"),
        ("wrong_hook", "unavailable"),
        ("conditional_jump", "detached"),
        ("wrong_states", "missing_rule"),
        ("extra_condition", "missing_rule"),
        ("wrong_tag", "missing_rule"),
    ],
)
def test_nft_input_observes_only_a_linked_standard_rule(defect, state):
    table = _nft_table(defect=defect)
    assert listener.nft_listener_rule(table, "br-admin", 8631) == state
    if defect is None:
        assert listener.nft_listener_rule(table, "br-guest", 8631) == "missing_rule"
        assert listener.nft_listener_rule(table, "br-admin", 631) == "missing_rule"


@pytest.mark.parametrize("switched", [False, True])
async def test_live_reader_uses_kernel_and_discards_backend_change(
    monkeypatch, switched
):
    backend = Mock(side_effect=["nftables", "iptables" if switched else "nftables"])
    listing = AsyncMock(return_value=_nft_table())
    monkeypatch.setattr(listener.backend, "recorded_backend", backend)
    monkeypatch.setattr(listener.nft, "list_table", listing)

    observation = await listener.observe_listener("br-admin", 8631)

    listing.assert_awaited_once_with(terse=True)
    assert observation == (
        None
        if switched
        else listener.ListenerObservation("nftables", "linked_rule", "linked_rule")
    )
