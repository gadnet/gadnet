import json
import os
import subprocess
from datetime import UTC, datetime
from typing import Any

from api.network.firewall_conditions import compare_rule_conditions
from api.network.firewall_models import FirewallRule
from api.network.firewall_nft import render_rule
from api.network.netfilter.nft import NftRule


def _probe_records() -> list[FirewallRule]:
    variants = [
        {},
        {"protocol": "udp", "dest_port": "53:53"},
        {"source_mac": "AA:BB:CC:DD:EE:01"},
        {
            "source_mac": "aa:bb:cc:dd:ee:01",
            "dest_ip": "192.0.2.20",
            "protocol": "tcp",
            "dest_port": "631",
        },
        {
            "source_ip": "192.0.2.2",
            "dest_ip": "192.0.2.20",
            "protocol": "udp",
            "source_port": "1000:2000",
            "dest_port": "53",
        },
        {
            "family": "ipv6",
            "source_ip": "2001:db8::2",
            "dest_ip": "2001:db8::20",
            "protocol": "tcp",
            "dest_port": "443",
        },
        {
            "family": "ipv6",
            "source_mac": "aa:bb:cc:dd:ee:01",
            "interface_in": "br-lan",
            "interface_out": "br-iot",
            "action": "DROP",
        },
        {"protocol": "icmp", "action": "REJECT"},
        {"protocol": "tcp", "action": "LOG"},
    ]
    return [
        FirewallRule(
            rule_id=f"probe_{index}",
            chain="FORWARD",
            created_at=datetime.now(UTC),
            created_by="test",
            **{"action": "ACCEPT", **variant},
        )
        for index, variant in enumerate(variants)
    ]


def _live_rule(entry: dict[str, Any]) -> NftRule:
    return NftRule(
        family=entry["family"],
        table=entry["table"],
        chain=entry["chain"],
        handle=entry["handle"],
        comment=entry["comment"],
        packets=0,
        bytes=0,
        expr=entry["expr"],
    )


def run_probe() -> None:
    if os.environ.get("GADNET_FIREWALL_TEST_NAMESPACE") != "1":
        raise RuntimeError("A disposable test network namespace is required")
    records = _probe_records()
    table = "gadnet_verify_probe"
    script = [f"add table inet {table}", f"add chain inet {table} probe"]
    script.extend(
        f"add rule inet {table} probe {render_rule(record, '')}" for record in records
    )
    subprocess.run(
        ["nft", "-f", "-"],
        input="\n".join(script) + "\n",
        text=True,
        check=True,
        capture_output=True,
        timeout=10,
    )
    try:
        result = subprocess.run(
            ["nft", "-j", "list", "table", "inet", table],
            text=True,
            capture_output=True,
            check=True,
            timeout=10,
        )
        live = [
            entry["rule"]
            for entry in json.loads(result.stdout)["nftables"]
            if "rule" in entry
        ]
        assert len(live) == len(records)
        for record, entry in zip(records, live, strict=True):
            rule = _live_rule(entry)
            status = compare_rule_conditions(record, rule)
            assert status == "matches", (record.rule_id, status, entry["expr"])
        changed = records[3].model_copy(update={"dest_port": "9100"})
        rule = _live_rule(live[3])
        assert compare_rule_conditions(changed, rule) == "mismatch"
        print(
            json.dumps(
                {"rendered_rules_checked": len(records), "changed_port_detected": True}
            )
        )
    finally:
        subprocess.run(
            ["nft", "delete", "table", "inet", table],
            check=True,
            capture_output=True,
            timeout=10,
        )


if __name__ == "__main__":
    run_probe()
