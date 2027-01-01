"""Temporary Python 3.14 remote-exec probe for one normal sync/backup cycle.

Execute only in an already initialized, authorized router process. Records
counts and timings, never keys, values, secrets or exception messages. Original
bound methods are restored in finally. No application startup or scheduler
configuration is performed. Output directory must be prepared by the operator.
"""


def _gadnet_measure_cycle():
    import asyncio
    import collections
    import contextvars
    import functools
    import json
    import sys
    import threading
    import time
    import types
    from datetime import UTC, datetime
    from pathlib import Path

    name = "_gadnet_database_cycle_probe"
    if name in sys.modules:
        return
    module = sys.modules.get("api.core.database")
    if module is None or module._db_instance is None:
        raise RuntimeError("Database is not initialized")
    db = module._db_instance
    state = types.ModuleType(name)
    sys.modules[name] = state
    state.phase = "waiting"
    state.metrics = collections.defaultdict(
        lambda: {"calls": 0, "wall_seconds": 0.0, "thread_cpu_seconds": 0.0}
    )
    state.report = {
        "scope": __doc__,
        "started_utc": datetime.now(UTC).isoformat(),
        "phases": [],
        "samples": [],
    }
    context = contextvars.ContextVar("gadnet_cycle_measurement", default=None)
    originals = []
    metric_lock = threading.Lock()
    output = Path("/run/gadnet-cycle-diag/results/cycle.json")

    def flush():
        state.report["status"] = state.phase
        with metric_lock:
            state.report["metrics"] = {
                key: dict(value) for key, value in state.metrics.items()
            }
        temporary = output.with_suffix(".new")
        temporary.write_text(json.dumps(state.report, indent=2))
        temporary.replace(output)

    def record(label, started, cpu=0):
        phase = context.get()
        if phase is None:
            return
        with metric_lock:
            row = state.metrics[phase + ":" + label]
            row["calls"] += 1
            row["wall_seconds"] += time.perf_counter() - started
            row["thread_cpu_seconds"] += cpu

    def wrap(obj, attribute, label, synchronous=False):
        if not hasattr(obj, attribute):
            return
        original = getattr(obj, attribute)
        present = attribute in obj.__dict__
        saved = obj.__dict__.get(attribute)
        if synchronous:

            @functools.wraps(original)
            def wrapped(*args, **kwargs):
                if context.get() is None:
                    return original(*args, **kwargs)
                started, cpu = time.perf_counter(), time.thread_time()
                try:
                    return original(*args, **kwargs)
                finally:
                    record(label, started, time.thread_time() - cpu)

        else:

            @functools.wraps(original)
            async def wrapped(*args, **kwargs):
                if context.get() is None:
                    return await original(*args, **kwargs)
                started = time.perf_counter()
                try:
                    return await original(*args, **kwargs)
                finally:
                    record(label, started)

        setattr(obj, attribute, wrapped)
        originals.append((obj, attribute, present, saved, wrapped))

    for attribute in (
        "_sync_redis_to_file",
        "_sync_file_to_redis",
        "_migrate_bytes_serialization_once",
        "_purge_resurrected_ephemera_once",
        "_verify_redis_data_integrity",
        "_create_encrypted_backup",
        "_redis_key_meta",
    ):
        wrap(db, attribute, "db." + attribute)
    wrap(db, "_serialize_and_encrypt", "db.serialize_encrypt", True)
    for attribute in (
        "keys",
        "get",
        "get_with_ttl",
        "set",
        "set_if_changed",
        "ttl_seconds",
        "_load_encrypted_file",
        "_save_encrypted_file",
        "_unlink_guarded",
    ):
        wrap(db.file_backend, attribute, "file." + attribute)
    for attribute in (
        "_read_decrypt_file_sync",
        "_decrypt_data_sync",
        "_encrypt_data_sync",
        "_get_file_path",
        "_write_atomic_sync",
    ):
        wrap(db.file_backend, attribute, "file." + attribute, True)
    for attribute in ("keys", "get", "type_and_pttl_many"):
        wrap(db.redis_backend, attribute, "redis." + attribute)

    def active_operation():
        for task in asyncio.all_tasks():
            if task is asyncio.current_task():
                continue
            current, seen = task.get_coro(), set()
            while current is not None and id(current) not in seen:
                seen.add(id(current))
                code = getattr(current, "cr_code", getattr(current, "gi_code", None))
                if code is not None and code.co_name in {
                    "perform_full_sync",
                    "backup_to_file",
                }:
                    return True
                current = getattr(
                    current, "cr_await", getattr(current, "gi_yieldfrom", None)
                )
        return False

    def cpu_ticks():
        values = list(
            map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:])
        )
        return sum(values[:8]), values[3] + values[4]

    async def sample():
        last_wall, last_cpu, last_ticks = (
            time.monotonic(),
            time.process_time(),
            cpu_ticks(),
        )
        while True:
            await asyncio.sleep(1)
            wall, cpu, ticks = time.monotonic(), time.process_time(), cpu_ticks()
            elapsed, total = wall - last_wall, ticks[0] - last_ticks[0]
            if len(state.report["samples"]) < 1200:
                state.report["samples"].append(
                    {
                        "at_utc": datetime.now(UTC).isoformat(),
                        "phase": state.phase,
                        "elapsed_seconds": elapsed,
                        "loop_delay_seconds": max(0.0, elapsed - 1),
                        "process_cpu_seconds": cpu - last_cpu,
                        "host_busy_percent": (
                            100 * (1 - (ticks[1] - last_ticks[1]) / total)
                            if total
                            else None
                        ),
                    }
                )
            last_wall, last_cpu, last_ticks = wall, cpu, ticks
            if len(state.report["samples"]) % 5 == 0:
                flush()

    async def run():
        sampler = asyncio.create_task(sample(), name="gadnet_cycle_sampler")
        try:
            while active_operation():
                await asyncio.sleep(1)
            for phase, method in [
                ("sync", lambda: db.perform_full_sync("bidirectional")),
                ("backup", db.backup_to_file),
            ]:
                state.phase = phase
                token = context.set(phase)
                started, cpu = time.monotonic(), time.process_time()
                entry = {"phase": phase, "started_utc": datetime.now(UTC).isoformat()}
                state.report["phases"].append(entry)
                flush()
                try:
                    value = await method()
                    entry["result"] = (
                        (
                            {
                                key: value.get(key)
                                for key in (
                                    "success",
                                    "keys_synced",
                                    "conflicts_resolved",
                                )
                            }
                            | {"error_count": len(value.get("errors", []))}
                        )
                        if isinstance(value, dict)
                        else bool(value)
                    )
                except Exception as error:
                    entry["error_type"] = type(error).__name__
                    raise
                finally:
                    entry.update(
                        wall_seconds=time.monotonic() - started,
                        process_cpu_seconds=time.process_time() - cpu,
                        finished_utc=datetime.now(UTC).isoformat(),
                    )
                    context.reset(token)
                    flush()
            state.phase = "completed"
        except BaseException as error:
            state.phase = "failed"
            state.report["error_type"] = type(error).__name__
        finally:
            for obj, attribute, present, saved, wrapped in reversed(originals):
                if getattr(obj, attribute) is wrapped:
                    if present:
                        setattr(obj, attribute, saved)
                    else:
                        delattr(obj, attribute)
            sampler.cancel()
            try:
                await sampler
            except asyncio.CancelledError:
                pass
            except Exception as error:
                state.report["sampler_error_type"] = type(error).__name__
            state.report["methods_restored"] = True
            state.report["finished_utc"] = datetime.now(UTC).isoformat()
            flush()

    state.task = asyncio.create_task(run(), name="gadnet_measured_sync_backup_cycle")
    flush()


_gadnet_measure_cycle()
del _gadnet_measure_cycle
