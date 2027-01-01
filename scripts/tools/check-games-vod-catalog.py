#!/usr/bin/env python3
"""Offline catalog audit; optional bounded DNS checks, never run by the router.

python scripts/tools/check-games-vod-catalog.py --dns --report audit-reports/games-vod-dns.json
DNS checks prove name resolution, not authentication, DRM or video playback.
"""

from __future__ import annotations

import argparse
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]


def resolve(domain: str, *, resolver: str = "system") -> dict:
    if resolver == "system":
        try:
            addresses = {
                r[4][0]
                for r in socket.getaddrinfo(
                    domain, 443, socket.AF_INET, socket.SOCK_STREAM
                )
            }
            return {"domain": domain, "status": 0, "address_count": len(addresses)}
        except socket.gaierror as exc:
            return {"domain": domain, "status": "no_address", "error": str(exc)}
    url = "https://dns.google/resolve?" + urlencode({"name": domain, "type": "A"})
    try:
        with urlopen(
            Request(url, headers={"User-Agent": "GADNET-catalog-audit"}), timeout=5
        ) as response:
            answer = json.load(response)
        records = answer.get("Answer") or []
        return {
            "domain": domain,
            "status": answer.get("Status"),
            "address_count": sum(r.get("type") in (1, 28) for r in records),
            "cnames": [r["data"].rstrip(".") for r in records if r.get("type") == 5],
        }
    except Exception as exc:
        return {"domain": domain, "status": "error", "error": str(exc)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dns", action="store_true")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--resolver", choices=("system", "google"), default="system")
    args = parser.parse_args()
    doc = json.loads(
        (ROOT / "router/api/data/games_vod_services.json").read_text(encoding="utf-8")
    )
    services = doc["services"]
    ids = [s["id"] for s in services]
    assert len(ids) == len(set(ids)), "Duplicate services"
    for service in services:
        assert service["sources"] and all(
            s.startswith("https://") for s in service["sources"]
        )
        assert set(service.get("requires", [])).issubset(ids)
        assert service["domains"] and len(service["domains"]) == len(
            set(service["domains"])
        )
    domains = sorted({d for s in services for d in s["domains"]})
    report = {
        "catalog_version": doc["version"],
        "checked_at": datetime.now(UTC).isoformat(),
        "scope": "DNS name resolution only; no playback or account validation",
        "services": len([s for s in services if s["category"] != "system"]),
        "unique_domains": len(domains),
    }
    if args.dns:
        with ThreadPoolExecutor(max_workers=8) as pool:
            report["dns"] = list(
                pool.map(partial(resolve, resolver=args.resolver), domains)
            )
        unresolved = [r["domain"] for r in report["dns"] if not r.get("address_count")]
        print(
            "No A answer (may be a suffix containing working subdomains):",
            ", ".join(unresolved),
        )
        report["domains_with_a_answer"] = len(domains) - len(unresolved)
        resolved = {row["domain"] for row in report["dns"] if row.get("address_count")}
        report["service_probes"] = [
            {
                "id": service["id"],
                "resolved_hosts": [d for d in service["domains"] if d in resolved],
            }
            for service in services
            if service["category"] != "system"
        ]
        report["services_with_resolved_host"] = sum(
            bool(service["resolved_hosts"]) for service in report["service_probes"]
        )
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    print(
        json.dumps(
            {k: v for k, v in report.items() if k not in ("dns", "service_probes")},
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
