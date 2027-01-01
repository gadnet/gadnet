from __future__ import annotations

from api.network.netfilter import names, nft
from api.network.netfilter.expr import comment, ifname, mac, ports


async def replace_chain_with_sets() -> None:
    before = nft.NftScript().add_set(
        "G_COND_V4_deadbeef", "ipv4_addr", flags=("interval",)
    )
    await nft.replace_chain(
        names.PUSH_EGRESS,
        [
            f"ether saddr {mac('AA:BB:CC:DD:EE:01')} ip daddr @{names.PUSH_SET_V4} "
            f"tcp dport {ports(['443', '5223,5228'])} counter accept "
            f"{comment('gadnet:push:test')}",
            f"iifname {ifname('br-lan')} ip daddr @G_COND_V4_deadbeef counter drop",
        ],
        before=before,
    )


async def set_elements() -> None:
    await nft.replace_set(
        names.OS_ALLOW_SET_V4,
        "ipv4_addr",
        ["17.0.0.0/8", "192.0.2.7"],
        flags=("interval",),
    )
    await nft.add_elements(names.SETUP_PIN_SET, ["192.168.1.50"], timeout=3600)
    await nft.destroy_elements(names.SETUP_PIN_SET, ["192.168.1.51"])


SCENARIOS = [
    ("replace_chain_with_sets", replace_chain_with_sets),
    ("set_elements", set_elements),
]
