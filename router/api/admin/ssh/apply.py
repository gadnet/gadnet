from __future__ import annotations

import asyncio
import math
import os
from dataclasses import dataclass
from pathlib import Path

from ...core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

HELPER = "/opt/gadnet/scripts/security/gadnet-ssh-apply.sh"
REQUEST_PATH = "/run/gadnet/ssh-apply.request"
HELPER_OVERHEAD_SECONDS = 60.0


def _helper_timeout_seconds() -> float:
    try:
        commit_timeout = float(_get_system_value("LBU_COMMIT_TIMEOUT", 300))
        if not math.isfinite(commit_timeout) or commit_timeout <= 0:
            commit_timeout = 300.0
    except (TypeError, ValueError):
        commit_timeout = 300.0
    return commit_timeout + HELPER_OVERHEAD_SECONDS


_lock = asyncio.Lock()


class SshApplyError(RuntimeError):

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class ApplyResult:
    detail: str
    executed: bool


def _parse_output(out: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in out.decode("utf-8", "replace").splitlines():
        key, sep, value = raw.partition("=")
        if sep and key in ("RESULT", "DETAIL"):
            result[key] = value.strip()[:200]
    return result


def _write_request(body: str) -> None:
    path = Path(REQUEST_PATH)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(body)
    os.replace(tmp, path)


async def run_apply(lines: list[str]) -> ApplyResult:
    for line in lines:
        if "\n" in line or "\r" in line:
            raise SshApplyError("a request line contains a line break")
    body = "\n".join(lines) + "\n"
    if IS_WINDOWS or IS_DEVELOPMENT:
        logger.info("SSH apply (dev, not executed): %d request lines", len(lines))
        return ApplyResult(detail="not executed (development)", executed=False)

    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    async with _lock:
        try:
            _write_request(body)
        except OSError as exc:
            raise SshApplyError(f"cannot write the request: {exc}") from exc
        rc, out, err = await run_command_with_timeout(
            ["doas", "/bin/sh", HELPER], timeout=_helper_timeout_seconds()
        )
    parsed = _parse_output(out)
    if rc == 0 and parsed.get("RESULT") == "ok":
        return ApplyResult(detail=parsed.get("DETAIL", "applied"), executed=True)
    detail = parsed.get("DETAIL") or err.decode("utf-8", "replace").strip()[:200]
    logger.warning("SSH apply failed (rc=%s): %s", rc, detail)
    raise SshApplyError(detail or f"helper exit {rc}")


__all__ = ["HELPER", "REQUEST_PATH", "ApplyResult", "SshApplyError", "run_apply"]
