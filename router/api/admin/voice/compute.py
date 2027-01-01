import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from threading import RLock
from typing import Any, ParamSpec, TypeVar

voice_compute = RLock()
_launcher = ThreadPoolExecutor(max_workers=1, thread_name_prefix="gadnet-voice")
P = ParamSpec("P")
R = TypeVar("R")


def spawn_voice_child(command: list[str], **kwargs: Any) -> subprocess.Popen:
    if sys.platform == "linux":
        return _launcher.submit(subprocess.Popen, command, **kwargs).result()
    return subprocess.Popen(command, **kwargs)


def serialized_voice_compute(function: Callable[P, R]) -> Callable[P, R]:
    @wraps(function)
    def run(*args: P.args, **kwargs: P.kwargs) -> R:
        with voice_compute:
            return function(*args, **kwargs)

    return run
