#!/usr/bin/env python3

import argparse
import csv
import io
import json
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

IEEE_OUI_CSV_URL = "https://standards-oui.ieee.org/oui/oui.csv"
DEFAULT_OUTPUT = (
    Path(__file__).resolve().parents[2] / "router/api/data/oui_vendors.json"
)


def download_oui_csv(url: str) -> str:
    print(f"Downloading IEEE OUI database from {url} ...")
    req = urllib.request.Request(
        url, headers={"User-Agent": "GADNET-OUI-Generator/1.0"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read().decode("utf-8")
    print(f"Downloaded {len(data):,} bytes")
    return data


def parse_oui_csv(csv_text: str) -> dict[str, str]:
    vendors = {}
    reader = csv.reader(io.StringIO(csv_text))

    header = next(reader, None)
    if not header or len(header) < 3:
        print("ERROR: Unexpected CSV format", file=sys.stderr)
        sys.exit(1)

    for row in reader:
        if len(row) < 3:
            continue
        assignment = row[1].strip()
        org_name = row[2].strip()
        if len(assignment) != 6 or not org_name:
            continue
        oui = f"{assignment[0:2]}:{assignment[2:4]}:{assignment[4:6]}".upper()
        vendors[oui] = org_name

    return vendors


def write_database(vendors: dict[str, str], output_path: Path) -> None:
    result = {
        "_metadata": {
            "source": "IEEE MA-L (OUI) Registry",
            "url": IEEE_OUI_CSV_URL,
            "generated": datetime.now(UTC).strftime("%Y-%m-%d"),
            "entries": len(vendors),
        }
    }
    for oui in sorted(vendors.keys()):
        result[oui] = vendors[oui]

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=None, separators=(",", ":"))

    size_mb = output_path.stat().st_size / (1024 * 1024)
    print(f"Written {len(vendors):,} OUI entries to {output_path} ({size_mb:.1f} MB)")


def main():
    parser = argparse.ArgumentParser(
        description="Generate OUI vendor database from IEEE registry"
    )
    parser.add_argument("--input", type=Path, help="Local CSV file (skip download)")
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT, help="Output JSON path"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Print stats without writing"
    )
    args = parser.parse_args()

    if args.input:
        print(f"Reading local file: {args.input}")
        csv_text = args.input.read_text(encoding="utf-8")
    else:
        csv_text = download_oui_csv(IEEE_OUI_CSV_URL)

    vendors = parse_oui_csv(csv_text)
    print(f"Parsed {len(vendors):,} OUI entries")

    test_oui = "08:BE:AC"
    if test_oui in vendors:
        print(f"  Verification: {test_oui} -> {vendors[test_oui]}")
    else:
        print(f"  Warning: {test_oui} not found in parsed data")

    if args.dry_run:
        from collections import Counter

        word_counts = Counter()
        for name in vendors.values():
            first_word = name.split()[0] if name else "?"
            word_counts[first_word] += 1
        print("\nTop 15 vendors by OUI count:")
        for word, count in word_counts.most_common(15):
            print(f"  {word}: {count}")
    else:
        write_database(vendors, args.output)


if __name__ == "__main__":
    main()
