import json
import os
import subprocess

from api.monitoring.nft_state import TableView
from api.network.firewall_nft import DISPATCH, _dispatch_script
from api.network.firewall_order import mismatched_forward_owners
from api.network.netfilter import names, nft


def _apply(script: str) -> None:
    subprocess.run(
        ["nft", "-f", "-"],
        input=script + "\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )


def _snapshot() -> TableView:
    result = subprocess.run(
        ["nft", "-j", "list", "table", "inet", "gadnet"],
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )
    data = json.loads(result.stdout)
    return TableView(
        chains=[
            entry["chain"]["name"] for entry in data["nftables"] if "chain" in entry
        ],
        rules=nft.rules_from(data),
    )


def run_probe() -> None:
    if os.environ.get("GADNET_FIREWALL_TEST_NAMESPACE") != "1":
        raise RuntimeError("A disposable test network namespace is required")
    _apply("add table inet gadnet\n" + _dispatch_script().render())
    try:
        assert mismatched_forward_owners(_snapshot()) == []
        owner = names.FW_FORWARD_EARLY
        _apply(
            f"flush chain inet gadnet {owner}\n"
            + "\n".join(
                f"add rule inet gadnet {owner} jump {target}"
                for target in reversed(DISPATCH[owner])
            )
        )
        assert mismatched_forward_owners(_snapshot()) == [owner]
        _apply(_dispatch_script().render())
        _apply(f"insert rule inet gadnet {names.FW_FORWARD} accept")
        assert mismatched_forward_owners(_snapshot()) == [names.FW_FORWARD]
        print(
            json.dumps(
                {
                    "production_dispatch_matches": True,
                    "reordered_jumps_detected": True,
                    "early_accept_detected": True,
                }
            )
        )
    finally:
        _apply("delete table inet gadnet")


if __name__ == "__main__":
    run_probe()
