#!/usr/bin/env python3
"""Read-only Linux router resource sample; no traffic generation or service changes.

Run on the router with Python 3, or stream this file to `ssh ... python3 -`.
Only explicitly selected configuration values are read. No keys, addresses,
packet payloads or process command lines are included in the output.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict


class ProcessSample(TypedDict):
    pid: int
    name: str
    one_core_cpu_percent: float


def read(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def config_values() -> dict[str, str]:
    wanted = {
        "BACKUP_STATUS_DIR",
        "BACKUP_PERSISTENT_ROOT",
        "NAT_DYNAMIC_HAIRPIN_ENABLED",
        "NAT_DYNAMIC_HAIRPIN_POLL_SECONDS",
        "NAT_DYNAMIC_HAIRPIN_MAX_FLOWS",
        "TRAFFIC_ACCT_POLL_INTERVAL_SECONDS",
        "FIREWALL_BACKEND",
    }
    values = {}
    for line in (read("/etc/gadnet/system.conf") or "").splitlines():
        key, sep, raw = line.removeprefix("export ").partition("=")
        if sep and key.strip() in wanted:
            try:
                tokens = shlex.split(raw, comments=True)
                if len(tokens) == 1:
                    values[key.strip()] = tokens[0]
            except ValueError:
                continue
    return values


def cpu_ticks() -> list[int]:
    first = (read("/proc/stat") or "").splitlines()[0].split()
    return [int(value) for value in first[1:9]]


def process_ticks() -> dict[int, tuple[str, int, int]]:
    result = {}
    for directory in Path("/proc").iterdir():
        if not directory.name.isdigit():
            continue
        raw = read(str(directory / "stat"))
        if not raw or ")" not in raw:
            continue
        head, _, tail = raw.rpartition(")")
        fields = tail.split()
        try:
            result[int(directory.name)] = (
                head.partition("(")[2],
                int(fields[19]),
                int(fields[11]) + int(fields[12]),
            )
        except (ValueError, IndexError):
            continue
    return result


def net_counters() -> dict:
    result = {}
    for link in Path("/sys/class/net").iterdir():
        row = {"state": read(str(link / "operstate"))}
        for key in (
            "rx_bytes",
            "tx_bytes",
            "rx_errors",
            "tx_errors",
            "rx_dropped",
            "tx_dropped",
        ):
            value = read(str(link / "statistics" / key))
            row[key] = int(value) if value and value.isdigit() else None
        speed = read(str(link / "speed"))
        row["speed_mbps"] = int(speed) if speed and speed.isdigit() else None
        result[link.name] = row
    return result


def collect(sample_seconds: float = 3.0) -> dict:
    if platform.system() != "Linux":
        raise SystemExit("This passive collector requires Linux")
    config = config_values()
    statuses = {}
    status_dir = Path(config.get("BACKUP_STATUS_DIR", "/var/lib/gadnet/backup-status"))
    for name in ("nightly", "nightly-progress", "restore-test"):
        try:
            data = json.loads((status_dir / f"{name}.json").read_text())
            statuses[name] = {
                key: data[key]
                for key in (
                    "ok",
                    "at",
                    "detail",
                    "phase",
                    "running",
                    "completed",
                    "total",
                )
                if key in data
            }
        except (OSError, ValueError, TypeError):
            statuses[name] = {"status": "unavailable"}
    before_cpu, before_net, before_processes = (
        cpu_ticks(),
        net_counters(),
        process_ticks(),
    )
    started = time.monotonic()
    time.sleep(sample_seconds)
    elapsed = time.monotonic() - started
    after_cpu, after_net, after_processes = cpu_ticks(), net_counters(), process_ticks()
    delta = [end - start for start, end in zip(before_cpu, after_cpu, strict=True)]
    total = sum(delta)
    processes: list[ProcessSample] = []
    ticks_per_second = os.sysconf("SC_CLK_TCK")
    for pid, (name, birth, ticks) in after_processes.items():
        previous_process = before_processes.get(pid)
        if previous_process and previous_process[1] == birth:
            percent = (
                100 * max(0, ticks - previous_process[2]) / ticks_per_second / elapsed
            )
            processes.append(
                {"pid": pid, "name": name, "one_core_cpu_percent": round(percent, 2)}
            )
    processes.sort(key=lambda row: row["one_core_cpu_percent"], reverse=True)
    for name, row in after_net.items():
        previous = before_net.get(name, {})
        for key in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped"):
            old, new = previous.get(key), row.get(key)
            row[f"{key}_sample_delta"] = (
                max(0, new - old)
                if isinstance(old, int) and isinstance(new, int)
                else None
            )
        for direction in ("rx", "tx"):
            key = f"{direction}_bytes"
            old, new = previous.get(key), row.get(key)
            row[f"{direction}_sample_mbps"] = (
                round(max(0, new - old) * 8 / elapsed / 1_000_000, 4)
                if isinstance(old, int) and isinstance(new, int)
                else None
            )
    memory = {}
    for line in (read("/proc/meminfo") or "").splitlines():
        key, _, value = line.partition(":")
        if key in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
            memory[f"{key}_kib"] = int(value.split()[0])
    root = config.get("BACKUP_PERSISTENT_ROOT", "/var/backups/gadnet")
    backup: dict[str, object] = {"path": root}
    if Path(root).is_dir():
        usage = shutil.disk_usage(root)
        backup.update(total_bytes=usage.total, free_bytes=usage.free)
        for name in ("MANIFEST.json", "MANIFEST.json.slhdsa.sig"):
            path = Path(root) / name
            backup[name] = {"present": path.is_file()}
    conntrack = shutil.which("conntrack")
    count = None
    if conntrack:
        count_result = subprocess.run(
            [conntrack, "-C"], capture_output=True, text=True, timeout=5, check=False
        )
        if count_result.returncode == 0 and count_result.stdout.strip().isdigit():
            count = int(count_result.stdout.strip())
    result = {
        "created_utc": datetime.now(UTC).isoformat(),
        "scope": "passive resource sample; not a throughput benchmark",
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "model": (read("/proc/device-tree/model") or "unknown").rstrip("\x00"),
        "logical_cpus": os.cpu_count(),
        "load_average": os.getloadavg(),
        "uptime_seconds": float((read("/proc/uptime") or "0").split()[0]),
        "sample_seconds": round(elapsed, 3),
        "top_processes": processes[:8],
        "cpu_busy_percent": (
            round(100 * (total - delta[3] - delta[4]) / total, 2) if total else None
        ),
        "cpu_iowait_percent": round(100 * delta[4] / total, 2) if total else None,
        "temperature_millicelsius": read("/sys/class/thermal/thermal_zone0/temp"),
        "memory": memory,
        "conntrack_count": count,
        "conntrack_max": read("/proc/sys/net/netfilter/nf_conntrack_max"),
        "interfaces": after_net,
        "selected_config": config,
        "backup_status": statuses,
        "backup_storage": backup,
    }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=1)
    parser.add_argument("--seconds", type=float, default=3.0)
    args = parser.parse_args()
    if not 1 <= args.samples <= 120 or not 1 <= args.seconds <= 30:
        parser.error("Use 1..120 samples of 1..30 seconds each")
    if args.samples * args.seconds > 600:
        parser.error("The passive collection window cannot exceed 600 seconds")
    if args.samples == 1:
        result = collect(args.seconds)
    else:
        result = {
            "scope": "repeated passive resource samples; not a throughput benchmark",
            "requested_samples": args.samples,
            "requested_seconds_per_sample": args.seconds,
            "samples": [collect(args.seconds) for _ in range(args.samples)],
        }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
