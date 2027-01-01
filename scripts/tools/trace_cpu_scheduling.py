"""Account scheduled CPU time, including short-lived tasks, in a private trace.

Only task names, known service roles, aggregate timing and executable basenames
are exported. No command arguments, packet data or database contents are saved.
Scheduled time includes interrupts while a task was selected; it is not an
exclusive userspace CPU measurement. The collector's own CPU is reported.
"""

import argparse
import collections
import json
import os
import re
import signal
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path


def task_role(pid):
    if pid == 0:
        return "idle"
    if pid == os.getpid():
        return "diagnostic_collector"
    try:
        status = Path(f"/proc/{pid}/status").read_text()
        tgid = int(re.search(r"^Tgid:\s*(\d+)", status, re.MULTILINE)[1])
        argv = Path(f"/proc/{tgid}/cmdline").read_bytes().split(b"\0")
        for role in ("api.main", "api.worker", "api.enforcer"):
            if role.encode() in argv:
                return role
        if any(
            word.startswith(b"/opt/gadnet/") and word.endswith(b".sh") for word in argv
        ):
            return "gadnet_shell"
    except (OSError, TypeError, ValueError):
        pass
    return "other"


def add_interval(buckets, started, ended, key, origin, seconds):
    start, end = max(0.0, started - origin), min(float(seconds), ended - origin)
    while start < end:
        bucket = int(start)
        edge = min(end, bucket + 1.0)
        buckets[bucket][key] += edge - start
        start = edge


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=120)
    args = parser.parse_args()
    if not 5 <= args.seconds <= 300:
        parser.error("Use 5..300 seconds")
    root = Path("/sys/kernel/tracing/instances") / (
        "gadnet-cpu-" + uuid.uuid4().hex[:12]
    )
    root.mkdir()
    fd = None
    event = re.compile(r"\[(\d+)\].*?\s(\d+\.\d+): (\w+): (.*)")
    switch = re.compile(
        r"prev_comm=(.*?) prev_pid=(\d+).*?next_comm=(.*?) next_pid=(\d+)"
    )
    cpus, roles = {}, {}
    buckets = [collections.Counter() for _ in range(args.seconds)]
    executions = collections.Counter()
    gaps = 0
    count = 0
    interrupted = False
    started_utc = datetime.now(UTC).isoformat()
    origin, own_cpu = time.monotonic(), time.process_time()

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    try:
        (root / "trace_clock").write_text("mono")
        (root / "buffer_size_kb").write_text("1024")
        for name in ("sched_switch", "sched_process_exec"):
            (root / "events/sched" / name / "enable").write_text("1")
        fd = os.open(root / "trace_pipe", os.O_RDONLY | os.O_NONBLOCK)
        origin, own_cpu = time.monotonic(), time.process_time()
        started_utc = datetime.now(UTC).isoformat()
        (root / "tracing_on").write_text("1")
        pending = ""
        while time.monotonic() < origin + args.seconds:
            time.sleep(min(0.25, max(0, origin + args.seconds - time.monotonic())))
            chunks = []
            for _ in range(256):
                try:
                    chunks.append(os.read(fd, 262144).decode(errors="replace"))
                except BlockingIOError:
                    break
            pending += "".join(chunks)
            lines = pending.split("\n")
            pending = lines.pop()
            for line in lines:
                match = event.search(line)
                if not match:
                    continue
                cpu, stamp, kind, body = match.groups()
                stamp = float(stamp)
                if kind == "sched_process_exec":
                    detail = re.search(r"filename=(\S+) pid=(\d+)", body)
                    if detail:
                        executions[Path(detail[1]).name] += 1
                        roles[int(detail[2])] = task_role(int(detail[2]))
                    continue
                detail = switch.search(body)
                if not detail:
                    continue
                prev_name, prev, next_name, following = detail.groups()
                prev, following = int(prev), int(following)
                old = cpus.get(cpu)
                if old is not None:
                    if old[1] == prev and stamp >= old[0]:
                        role = (
                            roles.setdefault(prev, task_role(prev))
                            if prev not in roles
                            else roles[prev]
                        )
                        add_interval(
                            buckets,
                            old[0],
                            stamp,
                            (prev_name, role),
                            origin,
                            args.seconds,
                        )
                    else:
                        gaps += 1
                cpus[cpu] = (stamp, following)
                if following not in roles:
                    roles[following] = task_role(following)
                count += 1
            elapsed = time.monotonic() - origin
            if elapsed > 10 and time.process_time() - own_cpu > elapsed * 0.08:
                interrupted = True
                break
    except KeyboardInterrupt:
        interrupted = True
    finally:
        (root / "tracing_on").write_text("0")
        overruns = sum(
            int(re.search(r"^overrun:\s*(\d+)", p.read_text(), re.MULTILINE)[1])
            for p in (root / "per_cpu").glob("cpu*/stats")
        )
        if fd is not None:
            os.close(fd)
        for name in ("sched_switch", "sched_process_exec"):
            (root / "events/sched" / name / "enable").write_text("0")
        root.rmdir()
    totals = sum(buckets, collections.Counter())
    logical = os.cpu_count()
    rows = []
    for number, bucket in enumerate(buckets):
        busy = sum(v for (name, role), v in bucket.items() if role != "idle")
        rows.append(
            {
                "offset_seconds": number,
                "busy_percent": round(100 * busy / logical, 3),
                "top": [
                    {"name": k[0], "role": k[1], "scheduled_seconds": round(v, 6)}
                    for k, v in bucket.most_common(8)
                    if k[1] != "idle"
                ],
            }
        )
    print(
        json.dumps(
            {
                "started_utc": started_utc,
                "seconds": args.seconds,
                "logical_cpus": logical,
                "scope": __doc__,
                "interrupted": interrupted,
                "switch_events": count,
                "trace_overruns": overruns,
                "accounting_gaps": gaps,
                "collector_cpu_seconds": time.process_time() - own_cpu,
                "executions": dict(executions.most_common()),
                "totals": [
                    {"name": k[0], "role": k[1], "scheduled_seconds": round(v, 6)}
                    for k, v in totals.most_common()
                    if k[1] != "idle"
                ],
                "samples": rows,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
