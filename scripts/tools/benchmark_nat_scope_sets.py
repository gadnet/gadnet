"""Render one live NAT snapshot and dry-check compact rules; never apply them.

Exports only counts and timings, never mappings, addresses or rule text.
Run before compaction: the snapshot must contain per-scope CIDR matches.
"""

import argparse
import importlib.util
import json
import re
import statistics
import subprocess
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--loader", type=Path, required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("scope_benchmark_loader", args.loader)
    benchmark = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(benchmark)
    nat = benchmark.load_nat(args.source)
    benchmark.definitions(args.source, {"nft_rules_for"}, nat.__dict__)
    data = json.loads(
        subprocess.check_output(
            ["nft", "-j", "list", "chain", "inet", "gadnet", "GADNET_HAIRPIN_DNAT"]
        )
    )
    scopes, mappings = set(), set()
    for item in data["nftables"]:
        if "rule" not in item:
            continue
        fields, target, protocol = {}, {}, None
        for expression in item["rule"]["expr"]:
            if "dnat" in expression:
                target = expression["dnat"]
            match = expression.get("match", {})
            left, right = match.get("left", {}), match.get("right")
            if "payload" in left:
                fields[left["payload"]["field"]] = right
                if left["payload"].get("protocol") in ("tcp", "udp"):
                    protocol = left["payload"]["protocol"]
            if left.get("meta", {}).get("key") == "l4proto":
                protocol = right
        source = fields["saddr"]
        if isinstance(source, str):
            scopes.add(source if "/" in source else source + "/32")
        else:
            scopes.add(f"{source['prefix']['addr']}/{source['prefix']['len']}")
        mappings.add(
            nat.Mapping(
                protocol,
                target["addr"],
                int(target["port"]),
                fields["daddr"],
                int(fields["dport"]),
            )
        )
    mappings, scopes = sorted(mappings), sorted(scopes)
    result = {"mappings": len(mappings), "scopes": len(scopes), "versions": []}
    for label, render in [
        ("original", lambda: nat.rules_for(mappings, scopes)[2:]),
        ("compact", lambda: nat.nft_rules_for(mappings, scopes)),
    ]:
        timings, cpu = [], []
        for _ in range(3):
            started, cstart = time.perf_counter(), time.process_time()
            pre, post = render()
            timings.append(time.perf_counter() - started)
            cpu.append(time.process_time() - cstart)
        script = "".join(
            f"add chain inet gadnet {chain}\nflush chain inet gadnet {chain}\n"
            + "".join(f"add rule inet gadnet {chain} {rule}\n" for rule in rules)
            for chain, rules in [
                ("GADNET_HAIRPIN_DNAT", pre),
                ("GADNET_HAIRPIN_SNAT", post),
            ]
        )
        started = time.perf_counter()
        proc = subprocess.run(
            ["nft", "--check", "-f", "-"],
            input=script,
            text=True,
            capture_output=True,
            timeout=30,
        )
        if proc.returncode:
            errors = [
                re.sub(
                    r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                    "<address>",
                    line.split("Error:", 1)[1],
                )
                for line in proc.stderr.splitlines()
                if "Error:" in line
            ]
            raise RuntimeError(f"{label} NAT dry-check failed: {errors[:3]}")
        result["versions"].append(
            {
                "version": label,
                "dnat_rules": len(pre),
                "snat_rules": len(post),
                "script_bytes": len(script.encode()),
                "render_median_seconds": statistics.median(timings),
                "render_cpu_median_seconds": statistics.median(cpu),
                "dry_check_seconds": time.perf_counter() - started,
                "dry_check": "passed",
            }
        )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
