from __future__ import annotations

import functools
import shutil
import subprocess


@functools.cache
def posix_sh() -> list[str]:
    sh = shutil.which("sh")
    if sh:
        probe = subprocess.run(
            [sh, "-c", "set -o pipefail"], capture_output=True, check=False
        )
        if probe.returncode == 0:
            return [sh]
    bash = shutil.which("bash")
    if bash:
        return [bash, "--posix"]
    return [sh or "sh"]


def path_without(tool: str, path: str | None = None) -> str:
    import os

    dirs = (path if path is not None else os.environ.get("PATH", "")).split(os.pathsep)
    return os.pathsep.join(
        d for d in dirs if d and not os.access(os.path.join(d, tool), os.X_OK)
    )
