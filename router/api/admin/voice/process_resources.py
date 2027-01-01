import asyncio
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_runtime_record

_PROC_STAT = Path("/proc/stat")
_PROC_VMSTAT = Path("/proc/vmstat")
_KERNEL_SAMPLE_SECONDS = 0.25

_MODULES = {
    "gadnet": ("api.main", "GADNET_PID_FILE"),
    "gadnet-worker": ("api.worker", "GADNET_WORKER_PID_FILE"),
    "gadnet-enforcer": ("api.enforcer", "GADNET_ENFORCER_PID_FILE"),
    "gadnet-browser-gateway": ("api.browser.gateway", "GADNET_GATEWAY_PID_FILE"),
}
_ALIASES = {
    "api": "gadnet",
    "gadnet api": "gadnet",
    "gadnet-api": "gadnet",
    "api gadnet": "gadnet",
    "worker": "gadnet-worker",
    "gadnet worker": "gadnet-worker",
    "enforcer": "gadnet-enforcer",
    "gadnet enforcer": "gadnet-enforcer",
    "browser gateway": "gadnet-browser-gateway",
    "gadnet browser gateway": "gadnet-browser-gateway",
    "brama gadnet browser": "gadnet-browser-gateway",
}
_PID_RECORD = re.compile(rb"([1-9][0-9]{0,9})\n?")
_PYTHON = re.compile(r"python(?:3(?:\.[0-9]+)?)?")


def memory_service(value: str) -> str | None:
    name = " ".join(value.strip(' «»“”"').casefold().split())
    return name if name in _MODULES else _ALIASES.get(name)


def _read_pid(path: Path) -> int | None:
    match = read_runtime_record(path, _PID_RECORD)
    if match is None:
        return None
    pid = int(match[1])
    return pid if 1 < pid <= 2**31 - 1 else None


def _is_service_process(process, module: str, uid: int) -> bool:
    argv = process.cmdline()
    return bool(
        argv
        and _PYTHON.fullmatch(Path(argv[0]).name)
        and argv[-2:] == ["-m", module]
        and process.uids().effective == uid
    )


def _service_rss(service: str) -> int | None:
    import psutil

    module, pid_env = _MODULES[service]
    directory = Path(os.environ.get("GADNET_RUN_DIR", "/run/gadnet"))
    path = Path(os.environ.get(pid_env) or (directory / f"{service}.pid"))
    try:
        pid = _read_pid(path)
        if pid is None:
            return None
        root = psutil.Process(pid)
        uid = os.geteuid()
        if _is_service_process(root, module, uid):
            process = root
        else:
            argv = root.cmdline()
            if not (
                len(argv) >= 2
                and Path(argv[0]).name == "supervise-daemon"
                and argv[1] == service
                and root.uids().effective == 0
            ):
                return None
            matches = [
                child
                for child in root.children()
                if _is_service_process(child, module, uid)
            ]
            if len(matches) != 1:
                return None
            process = matches[0]
        rss = process.memory_info().rss
        if (
            rss > 0
            and process.is_running()
            and root.is_running()
            and (process is root or process.ppid() == root.pid)
            and _read_pid(path) == pid
        ):
            return rss
    except (OSError, psutil.Error):
        return None
    return None


def _snapshot(services: tuple[str, ...]) -> dict[str, int | None]:
    return {service: _service_rss(service) for service in services}


async def gadnet_process_memory(
    language: str, target: str | None = None
) -> ExecutionResult:
    operation = "get_gadnet_process_memory"
    en = language == "en"
    selected = memory_service(target) if target is not None else None
    if target is not None and selected is None:
        message = (
            "Choose API, gadnet-worker, gadnet-enforcer or gadnet-browser-gateway."
            if en
            else "Wskaż API, gadnet-worker, gadnet-enforcer lub gadnet-browser-gateway."
        )
        return ExecutionResult(
            success=False,
            action=operation,
            message=message,
            speech_text=message,
        )
    services = (selected,) if selected is not None else tuple(_MODULES)
    sample = await optional_read(asyncio.to_thread(_snapshot, services), timeout=1.0)
    rows = []
    title = "Resident RAM by GADNET process" if en else "Pamięć RAM procesów GADNET"
    lines = [f"{title} (RSS)."]
    for service in services:
        rss = sample.get(service) if sample is not None else None
        rows.append({"service": service, "rss_bytes": rss})
        value = (
            f"{rss / 1024**2:.1f} MiB"
            if rss is not None
            else ("unavailable" if en else "odczyt niedostępny")
        )
        lines.append(f"{service} — {value}.")
    if sample and any(rss is not None for rss in sample.values()):
        lines.append(
            "Shared pages may appear in more than one process."
            if en
            else "Strony współdzielone mogą być ujęte w odczycie kilku procesów."
        )
    message = "\n".join(lines)
    return ExecutionResult(
        success=any(row["rss_bytes"] is not None for row in rows),
        action=operation,
        message=message,
        speech_text=message,
        details={"basis": "linux_process_rss", "processes": rows},
    )


@dataclass(frozen=True)
class _KernelCounters:
    cpu_ticks: tuple[int, ...] | None
    running: int | None
    blocked_io: int | None
    oom_kills: int | None
    allocation_stalls: int | None


def _counter_rows(path: Path) -> dict[str, list[str]]:
    try:
        with path.open(encoding="ascii") as source:
            data = source.read(65537)
    except (OSError, UnicodeError):
        return {}
    if len(data) > 65536:
        return {}
    rows: dict[str, list[str]] = {}
    for line in data.splitlines():
        if parts := line.split():
            key, *values = parts
            rows[key] = [] if key in rows else values
    return rows


def _decimal_fields(fields: list[str], count: int) -> tuple[int, ...] | None:
    if len(fields) != count or not all(
        re.fullmatch(r"[0-9]{1,20}", field) for field in fields
    ):
        return None
    return tuple(int(field) for field in fields)


def _counter(rows: dict[str, list[str]], key: str) -> int | None:
    fields = _decimal_fields(rows.get(key, []), 1)
    return fields[0] if fields else None


def _read_kernel_counters() -> _KernelCounters:
    stat, vmstat = _counter_rows(_PROC_STAT), _counter_rows(_PROC_VMSTAT)
    stalls = _counter(vmstat, "allocstall")
    if "allocstall" not in vmstat:
        by_zone = [
            _counter(vmstat, key) for key in vmstat if key.startswith("allocstall_")
        ]
        if by_zone and all(value is not None for value in by_zone):
            stalls = sum(value for value in by_zone if value is not None)
    return _KernelCounters(
        cpu_ticks=_decimal_fields(stat.get("cpu", [])[:8], 8),
        running=_counter(stat, "procs_running"),
        blocked_io=_counter(stat, "procs_blocked"),
        oom_kills=_counter(vmstat, "oom_kill"),
        allocation_stalls=stalls,
    )


def _cpu_busy_between(before: _KernelCounters, after: _KernelCounters) -> float | None:
    if before.cpu_ticks is None or after.cpu_ticks is None:
        return None
    ticks = [
        end - start
        for start, end in zip(before.cpu_ticks, after.cpu_ticks, strict=True)
    ]
    total = sum(ticks)
    if total <= 0 or min(ticks) < 0:
        return None
    active = sum(ticks[index] for index in (0, 1, 2, 5, 6))
    return round(active * 100 / total, 1)


def _counter_delta(before: int | None, after: int | None) -> int | None:
    if before is None or after is None or after < before:
        return None
    return after - before


async def router_load_status(language: str) -> ExecutionResult:
    en = language == "en"
    started = time.monotonic()
    before = await optional_read(asyncio.to_thread(_read_kernel_counters), timeout=0.4)
    await asyncio.sleep(_KERNEL_SAMPLE_SECONDS)
    after = await optional_read(asyncio.to_thread(_read_kernel_counters), timeout=0.4)
    elapsed_ms = round((time.monotonic() - started) * 1000)
    busy = _cpu_busy_between(before, after) if before and after else None
    stalls = (
        _counter_delta(before.allocation_stalls, after.allocation_stalls)
        if before and after
        else None
    )
    running = after.running if after else None
    blocked = after.blocked_io if after else None
    oom_kills = after.oom_kills if after else None
    data = {
        "basis": "linux_kernel_counters",
        "sample_ms": elapsed_ms,
        "cpu_busy_percent": busy,
        "runnable_tasks": running,
        "tasks_waiting_for_io": blocked,
        "allocation_stalls_in_sample": stalls,
        "oom_kills_since_boot": oom_kills,
    }
    labels = (
        (
            ("CPU in the sample", "CPU w próbce"),
            busy,
            f"{busy:g}%" if busy is not None else "",
        ),
        (
            ("Running or runnable tasks", "Zadania wykonywane lub gotowe"),
            running,
            str(running),
        ),
        (("Tasks waiting for I/O", "Zadania czekające na I/O"), blocked, str(blocked)),
        (
            (
                "Memory allocation stalls in the sample",
                "Wstrzymane przydziały pamięci w próbce",
            ),
            stalls,
            str(stalls),
        ),
        (
            (
                "Kernel OOM kills since boot",
                "Procesy zakończone przez jądro z braku RAM od startu",
            ),
            oom_kills,
            str(oom_kills),
        ),
    )
    unavailable = "unavailable" if en else "odczyt niedostępny"
    readings = "\n".join(
        f"{label[en]} — {formatted if value is not None else unavailable}."
        for label, value, formatted in labels
    )
    title = (
        f"System sample ({elapsed_ms} ms)."
        if en
        else f"Próbka obciążenia systemu ({elapsed_ms} ms)."
    )
    message = f"{title}\n{readings}"
    return ExecutionResult(
        action="get_router_load_status",
        success=any(value is not None for _, value, _ in labels),
        message=message,
        speech_text=message,
        details=data,
    )
