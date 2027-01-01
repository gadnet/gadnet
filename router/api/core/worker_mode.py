from collections.abc import Mapping

from api.core.config import _get_system_value

WORKER_MODE_IN_PROCESS = "in_process"
WORKER_MODE_SEPARATE = "separate_process"
_VALID_MODES = frozenset({WORKER_MODE_IN_PROCESS, WORKER_MODE_SEPARATE})


def validate_web_worker_environment(environ: Mapping[str, str]) -> None:
    for name in ("WEB_CONCURRENCY", "GUNICORN_WORKERS"):
        raw = environ.get(name)
        if raw is None:
            continue
        try:
            count = int(raw)
        except ValueError:
            count = 0
        if count != 1:
            raise RuntimeError(
                "AP-P1-012: GADNET admin tier requires single-worker mode "
                f"({name}={raw!r}); set {name}=1. "
                "In-memory rate-limit caches require one HTTP process."
            )


def get_worker_mode() -> str:
    mode = _get_system_value("GADNET_WORKER_MODE", WORKER_MODE_IN_PROCESS, str)
    return mode if mode in _VALID_MODES else WORKER_MODE_IN_PROCESS


def is_separate_worker_mode() -> bool:
    return get_worker_mode() == WORKER_MODE_SEPARATE


def scheduler_runs_in_web() -> bool:
    return not is_separate_worker_mode()
