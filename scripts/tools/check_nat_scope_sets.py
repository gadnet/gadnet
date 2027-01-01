"""Check compact NAT rules on an isolated nft-capable test host.

Creates and removes only inet gadnet_scope_test. Never run against a router;
the live device check uses nft --check with its existing chains instead.
"""

import argparse
import importlib.util
import json
import socket
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-test-host", action="store_true", required=True)
    args = parser.parse_args()
    assert args.isolated_test_host
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location(
        "nat_check_benchmark", root / "scripts/tools/benchmark_nat_scan.py"
    )
    benchmark = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(benchmark)
    hairpin_source = root / "router/api/network/dynamic_hairpin.py"
    nat = benchmark.load_nat(hairpin_source)
    benchmark.definitions(hairpin_source, {"nft_rules_for"}, nat.__dict__)
    mappings = [
        nat.Mapping("tcp", "192.0.2.10", 1234, "203.0.113.1", 45000),
        nat.Mapping("udp", "192.0.2.20", 1235, "203.0.113.1", 45001),
    ]
    cases = [
        ["192.0.2.0/24", "198.51.100.0/24"],
        ["192.0.2.0/25", "192.0.2.128/25", "192.0.2.7/24"],
        [f"10.{i}.0.0/24" for i in range(36)],
    ]
    output = []
    for scopes in cases:
        pre, post = nat.nft_rules_for(mappings, scopes)
        script = "add table inet gadnet_scope_test\nadd chain inet gadnet_scope_test pre { type nat hook prerouting priority dstnat; }\nadd chain inet gadnet_scope_test post { type nat hook postrouting priority srcnat; }\n"
        script += "".join(
            f"add rule inet gadnet_scope_test {chain} {rule}\n"
            for chain, rules in [("pre", pre), ("post", post)]
            for rule in rules
        )
        try:
            subprocess.run(
                ["nft", "--check", "-f", "-"],
                input=script,
                text=True,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["nft", "-f", "-"],
                input=script,
                text=True,
                check=True,
                capture_output=True,
            )
            data = json.loads(
                subprocess.check_output(
                    ["nft", "-j", "list", "table", "inet", "gadnet_scope_test"]
                )
            )
            rules = [item["rule"] for item in data["nftables"] if "rule" in item]
            assert len(rules) == len(pre) + len(post)
            assert all(
                not any("accept" in expr for expr in rule["expr"]) for rule in rules
            )
            output.append(
                {
                    "scopes": len(scopes),
                    "rules": len(rules),
                    "check": "passed",
                    "apply": "passed",
                }
            )
        finally:
            subprocess.run(
                ["nft", "delete", "table", "inet", "gadnet_scope_test"],
                capture_output=True,
                check=False,
            )
    addresses = ["192.0.2.5", "192.0.2.20", "198.51.100.5", "198.18.0.5", "203.0.113.1"]
    for address in addresses:
        subprocess.run(
            ["ip", "addr", "add", address + "/32", "dev", "lo"],
            check=True,
            capture_output=True,
        )
    packet_results = []
    try:
        scopes = ["192.0.2.0/24", "198.51.100.0/24"]
        item = [nat.Mapping("udp", "192.0.2.20", 1235, "203.0.113.1", 45001)]
        for version in ("original", "compact"):
            pre, post = (
                nat.rules_for(item, scopes)[2:]
                if version == "original"
                else nat.nft_rules_for(item, scopes)
            )
            script = "add table inet gadnet_scope_test\nadd chain inet gadnet_scope_test pre { type nat hook output priority dstnat; }\nadd chain inet gadnet_scope_test post { type nat hook postrouting priority srcnat; }\n"
            script += "".join(
                f"add rule inet gadnet_scope_test {chain} {rule}\n"
                for chain, rules in [("pre", pre), ("post", post)]
                for rule in rules
            )
            subprocess.run(
                ["nft", "-f", "-"],
                input=script,
                text=True,
                check=True,
                capture_output=True,
            )
            try:
                with socket.socket(
                    socket.AF_INET, socket.SOCK_DGRAM
                ) as internal, socket.socket(
                    socket.AF_INET, socket.SOCK_DGRAM
                ) as external:
                    internal.bind(("192.0.2.20", 1235))
                    external.bind(("203.0.113.1", 45001))
                    internal.settimeout(2)
                    external.settimeout(2)
                    for source in ("192.0.2.5", "198.51.100.5", "198.18.0.5"):
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                            client.bind((source, 0))
                            client.settimeout(2)
                            client.sendto(b"scope-check", ("203.0.113.1", 45001))
                            server = external if source == "198.18.0.5" else internal
                            payload, peer = server.recvfrom(100)
                            assert payload == b"scope-check"
                            server.sendto(b"reply", peer)
                            reply, returned_from = client.recvfrom(100)
                            assert reply == b"reply" and returned_from == (
                                "203.0.113.1",
                                45001,
                            )
                            packet_results.append(
                                {
                                    "version": version,
                                    "source_class": (
                                        "outside" if server is external else "lan"
                                    ),
                                    "roundtrip": "passed",
                                }
                            )
            finally:
                subprocess.run(
                    ["nft", "delete", "table", "inet", "gadnet_scope_test"],
                    check=True,
                    capture_output=True,
                )
    finally:
        for address in addresses:
            subprocess.run(
                ["ip", "addr", "del", address + "/32", "dev", "lo"],
                check=False,
                capture_output=True,
            )
    print(
        json.dumps(
            {"kernel_checks": output, "udp_roundtrips": packet_results}, indent=2
        )
    )


if __name__ == "__main__":
    main()
