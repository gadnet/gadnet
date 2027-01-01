import threading
import time

from ..infrastructure.logging.logger_factory import get_module_logger


class BackgroundCPUMonitor:

    def __init__(self):
        self._cpu_percent: float = 0.0
        self._running: bool = False
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()
        get_module_logger(__name__).debug("BackgroundCPUMonitor started")

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _monitor_loop(self) -> None:
        try:
            import psutil

            while self._running:
                cpu = psutil.cpu_percent(interval=1)
                with self._lock:
                    self._cpu_percent = cpu
        except ImportError:
            get_module_logger(__name__).warning(
                "psutil not available in BackgroundCPUMonitor"
            )
        except Exception as e:
            get_module_logger(__name__).error(f"BackgroundCPUMonitor error: {e}")

    def get_cpu_percent(self) -> float:
        with self._lock:
            return self._cpu_percent

    @property
    def is_running(self) -> bool:
        return self._running


_cpu_monitor = BackgroundCPUMonitor()


class SystemStatusMonitor:

    def __init__(self):
        self.start_time = time.time()
        self._metrics_cache = {}
        self._cache_timeout = 30

    async def _get_cpu_usage(self) -> float:
        global _cpu_monitor
        try:
            import psutil

            if not _cpu_monitor.is_running:
                _cpu_monitor.start()
                cpu_percent = psutil.cpu_percent(interval=None) or 0.0
                get_module_logger(__name__).debug(
                    f"CPU usage (initial): {cpu_percent}%"
                )
                return cpu_percent

            cpu_percent = _cpu_monitor.get_cpu_percent()
            get_module_logger(__name__).debug(f"CPU usage: {cpu_percent}%")
            return cpu_percent

        except ImportError:
            get_module_logger(__name__).warning(
                "psutil not available, using fallback CPU measurement"
            )
            try:
                with open("/proc/stat") as f:
                    line = f.readline()
                    cpu_times = [int(x) for x in line.split()[1:]]
                    idle_time = cpu_times[3]
                    total_time = sum(cpu_times)
                    cpu_usage = 100.0 * (total_time - idle_time) / total_time
                    return min(100.0, max(0.0, cpu_usage))
            except Exception as fallback_error:
                get_module_logger(__name__).warning(
                    f"Fallback CPU measurement failed: {fallback_error}"
                )
                return 25.0
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting CPU usage: {e}")
            return 0.0


system_status_monitor = SystemStatusMonitor()
