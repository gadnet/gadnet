from __future__ import annotations

import os
import sys

WEB_ROLE = "gadnet"
WORKER_ROLE = "gadnet-worker"
ENFORCER_ROLE = "gadnet-enforcer"

_ARGV_ROLES = {
    "enforcer.py": ENFORCER_ROLE,
    "worker.py": WORKER_ROLE,
}

_explicit_role: str | None = None


def set_process_role(role: str) -> None:
    global _explicit_role
    _explicit_role = role or None


def get_process_role() -> str:
    if _explicit_role:
        return _explicit_role

    env_role = os.environ.get("GADNET_PROCESS_ROLE", "").strip()
    if env_role:
        return env_role

    argv0 = os.path.basename(sys.argv[0]) if sys.argv else ""
    return _ARGV_ROLES.get(argv0, WEB_ROLE)


def log_file_for_role(api_log_path: str, role: str | None = None) -> str:
    role = role or get_process_role()
    if role == WEB_ROLE:
        return api_log_path

    suffix = role.removeprefix("gadnet-")
    if api_log_path.endswith(".log"):
        return f"{api_log_path[:-len('.log')]}-{suffix}.log"
    return f"{api_log_path}-{suffix}"
