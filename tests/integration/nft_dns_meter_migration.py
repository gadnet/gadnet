from __future__ import annotations

import base64
import ctypes
import json
import os
import subprocess
import sys


def command(script: str, *, succeeds: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["nft", "-f", "-"], input=script, text=True, capture_output=True, check=False
    )
    if succeeds and result.returncode:
        raise RuntimeError(result.stderr)
    return result


def snapshot() -> bytes:
    return subprocess.check_output(["nft", "-j", "list", "table", "inet", "gadnet"])


def main() -> None:
    transactions = json.loads(base64.b64decode(sys.argv[1]))
    original_namespace = os.readlink("/proc/self/ns/net")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x40000000) != 0:
        raise OSError(ctypes.get_errno(), "Network namespace isolation failed")
    assert os.readlink("/proc/self/ns/net") != original_namespace
    results = {}
    for name, script in transactions.items():
        command("destroy table inet gadnet\nadd table inet gadnet\n")
        command(script)
        command("destroy table inet gadnet\nadd table inet gadnet\n")
        legacy = (
            "add chain inet gadnet GADNET_FW_INPUT_DNS\n"
            "add chain inet gadnet ZONE_GUEST\n"
            "add rule inet gadnet ZONE_GUEST counter drop\n"
            "add set inet gadnet other_owner { type ipv4_addr; }\n"
            "add element inet gadnet other_owner { 192.0.2.1 }\n"
        )
        for family, suffix in (("ip", ""), ("ip6", "v6_")):
            for protocol in ("udp", "tcp"):
                legacy += (
                    f"add rule inet gadnet GADNET_FW_INPUT_DNS {protocol} dport 5335 "
                    f"meter fw_dns_front_{suffix}{protocol} "
                    f"{{ {family} saddr limit rate 200/second burst 300 packets }} accept\n"
                )
        command(legacy)
        before = snapshot()
        unpatched = "\n".join(
            line for line in script.splitlines() if not line.startswith("destroy set ")
        )
        has_dns_rules = "meter fw_dns_front_" in script
        if has_dns_rules:
            failed = command(unpatched, succeeds=False)
            assert failed.returncode and "lacks timeout flag" in failed.stderr
            assert snapshot() == before
        command(script)
        command(script)
        document = json.loads(snapshot())["nftables"]
        meters = [
            item["set"]
            for item in document
            if "set" in item and item["set"]["name"].startswith("fw_dns_front_")
        ]
        expected = (4 if "ip6 saddr" in script else 2) if has_dns_rules else 0
        assert len(meters) == expected
        assert all("timeout" in meter.get("flags", []) for meter in meters)
        assert any(
            "set" in item and item["set"]["name"] == "other_owner" for item in document
        )
        assert any(
            "rule" in item
            and item["rule"]["chain"] == "ZONE_GUEST"
            and {"drop": None} in item["rule"]["expr"]
            for item in document
        )
        healthy = snapshot()
        failed = command(
            script + "add rule inet gadnet missing_chain counter accept\n",
            succeeds=False,
        )
        assert failed.returncode and snapshot() == healthy
        results[name] = {
            "fresh_boot": True,
            "legacy_timeout_conflict_reproduced": has_dns_rules,
            "migrated_meters": len(meters),
            "idempotent": True,
            "other_owner_preserved": True,
            "failed_transaction_preserves_firewall": True,
        }
    print(json.dumps({"isolated_network_namespace": True, "cases": results}))


if __name__ == "__main__":
    main()
