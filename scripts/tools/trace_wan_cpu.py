#!/usr/bin/env python3
"""Aggregate skb drop reasons and process lifetimes in a private tracefs instance.

Requires root and mounted tracefs. No packet data, addresses, command arguments
or raw kernel pointers are exported. Only this tool's trace instance is changed.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import select
import signal
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path


def read(path: Path) -> str:
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def parent_chain(pid: int) -> list[dict]:
    rows = []
    for _ in range(5):
        raw = read(Path(f"/proc/{pid}/stat"))
        head, _, tail = raw.rpartition(")")
        fields = tail.split()
        if len(fields) < 2:
            break
        row = {"pid": pid, "name": head.partition("(")[2]}
        argv = read(Path(f"/proc/{pid}/cmdline")).split("\x00")
        labels = [
            word.removeprefix("/opt/gadnet/")
            for word in argv
            if word.startswith("/opt/gadnet/") and word.endswith(".py")
        ]
        labels += [
            word
            for word in argv
            if word in {"api.main", "api.worker", "api.enforcer", "--worker"}
        ]
        labels += [
            word
            for word in argv
            if (word.startswith("/opt/gadnet/scripts/") and word.endswith(".sh"))
            or word.startswith("/etc/init.d/")
        ]
        row["gadnet_labels"] = labels
        rows.append(row)
        pid = int(fields[1])
        if pid <= 1:
            break
    return rows


def nft_operation(pid: int) -> str:
    argv = read(Path(f"/proc/{pid}/cmdline")).split("\x00")[1:]
    if "list" in argv:
        return "list"
    if "-c" in argv or "--check" in argv:
        return "check"
    if "-f" in argv or "--file" in argv:
        return "apply"
    return "unknown"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--exec-only", action="store_true")
    parser.add_argument("--time-nft", action="store_true")
    parser.add_argument("--record-python-exec", action="store_true")
    args = parser.parse_args()
    if not 5 <= args.seconds <= 600:
        parser.error("Use a tracing window of 5..600 seconds")
    root = Path("/sys/kernel/tracing")
    instance = root / "instances" / f"gadnet-diag-{uuid.uuid4().hex[:12]}"
    dropped_path = Path("/sys/class/net/eth0/statistics/rx_dropped")
    events = (
        "skb/kfree_skb",
        "net/netif_receive_skb",
        "sched/sched_process_exec",
        "sched/sched_process_exit",
    )
    if args.exec_only:
        events = events[2:]
    drops: collections.Counter = collections.Counter()
    execs: collections.Counter = collections.Counter()
    checks = {}
    completed = []
    nft_pending = {}
    nft_completed = []
    python_executions = []
    received: collections.OrderedDict = collections.OrderedDict()
    fd = None
    before = int(read(dropped_path))
    started_utc = datetime.now(UTC).isoformat()

    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    instance.mkdir()
    try:
        (instance / "buffer_size_kb").write_text("256")
        for event in events:
            (instance / "events" / event / "enable").write_text("1")
        fd = os.open(instance / "trace_pipe", os.O_RDONLY | os.O_NONBLOCK)
        (instance / "tracing_on").write_text("1")
        deadline = time.monotonic() + args.seconds
        pending = ""
        while time.monotonic() < deadline:
            ready, _, _ = select.select(
                [fd], [], [], min(0.5, max(0, deadline - time.monotonic()))
            )
            if not ready:
                continue
            pending += os.read(fd, 65536).decode("utf-8", "replace")
            lines = pending.split("\n")
            pending = lines.pop()
            for line in lines:
                match = re.search(r"\s(\d+\.\d+): (\w+): (.*)", line)
                if not match:
                    continue
                stamp, event, body = match.groups()
                if event == "kfree_skb":
                    detail = re.search(
                        r"protocol=(\d+) location=(\S+) reason: (\S+)", body
                    )
                    if detail:
                        protocol, location, reason = detail.groups()
                        location = location.split("+")[0]
                        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", location):
                            location = "unresolved"
                        address = re.search(r"skbaddr=(\S+)", body)
                        arrival = received.pop(address[1], None) if address else None
                        interface = (
                            arrival[0]
                            if arrival and 0 <= float(stamp) - arrival[1] < 1
                            else "unknown"
                        )
                        drops[(reason, int(protocol), location, interface)] += 1
                elif event == "netif_receive_skb":
                    arrival = re.search(r"dev=(\S+) skbaddr=(\S+)", body)
                    if arrival:
                        device, address = arrival.groups()
                        received[address] = (device, float(stamp))
                        received.move_to_end(address)
                        if len(received) > 16384:
                            received.popitem(last=False)
                elif event == "sched_process_exec":
                    detail = re.search(r"filename=(\S+) pid=(\d+)", body)
                    if detail:
                        filename, pid_text = detail.groups()
                        name, pid = Path(filename).name, int(pid_text)
                        execs[name] += 1
                        if args.record_python_exec and name.startswith("python"):
                            row = {"pid": pid, "parent_chain": parent_chain(pid)}
                            argv = read(Path(f"/proc/{pid}/cmdline")).split("\x00")
                            if "-c" in argv and argv.index("-c") + 1 < len(argv):
                                row["inline_code_sha256"] = hashlib.sha256(
                                    argv[argv.index("-c") + 1].encode()
                                ).hexdigest()
                            python_executions.append(row)
                        if args.time_nft and name == "nft":
                            nft_pending[pid] = {
                                "started": float(stamp),
                                "operation": nft_operation(pid),
                                "parent_chain": parent_chain(pid),
                            }
                        if name == "unbound-checkconf":
                            checks[pid] = {
                                "started": float(stamp),
                                "parent_chain": parent_chain(pid),
                            }
                elif event == "sched_process_exit":
                    detail = re.search(r"\bpid=(\d+)", body)
                    if detail and int(detail[1]) in nft_pending:
                        entry = nft_pending.pop(int(detail[1]))
                        entry["wall_seconds"] = round(
                            float(stamp) - entry.pop("started"), 4
                        )
                        nft_completed.append(entry)
                    if detail and int(detail[1]) in checks:
                        entry = checks.pop(int(detail[1]))
                        entry["wall_seconds"] = round(
                            float(stamp) - entry.pop("started"), 4
                        )
                        completed.append(entry)
        (instance / "tracing_on").write_text("0")
        overrun = 0
        for stats in (instance / "per_cpu").glob("cpu*/stats"):
            match = re.search(r"^overrun:\s*(\d+)", read(stats), re.MULTILINE)
            if match:
                overrun += int(match[1])
        report = {
            "started_utc": started_utc,
            "duration_seconds": args.seconds,
            "wan_rx_dropped_delta": int(read(dropped_path)) - before,
            "scope": (
                "process executions only; packet trace events disabled"
                if args.exec_only
                else "drop reasons correlated with last observed receive interface, no packet content"
            ),
            "trace_overruns": overrun,
            "drop_reasons": [
                {
                    "reason": key[0],
                    "ethertype": key[1],
                    "location": key[2],
                    "last_receive_interface": key[3],
                    "count": value,
                }
                for key, value in drops.most_common()
            ],
            "process_exec_counts": dict(execs.most_common()),
            "unbound_checks_completed": completed,
            "unbound_checks_still_running": len(checks),
            "nft_processes_completed": nft_completed,
            "nft_processes_still_running": len(nft_pending),
            "python_executions": python_executions,
        }
        print(json.dumps(report, indent=2))
    finally:
        (instance / "tracing_on").write_text("0")
        if fd is not None:
            os.close(fd)
        for event in events:
            (instance / "events" / event / "enable").write_text("0")
        instance.rmdir()


if __name__ == "__main__":
    main()
