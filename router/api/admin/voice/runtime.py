#!/usr/bin/env python3

from __future__ import annotations

import atexit
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from threading import Event
from typing import Any

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from .compute import serialized_voice_compute, spawn_voice_child

MAX_RESPONSE_BYTES = 65536
_CONTEXT_TOKENS = 16384
logger = get_module_logger(__name__)


def runtime_path() -> Path:
    return Path(
        _get_system_value(
            "VOICE_ASSISTANT_RUNTIME_PATH", "/usr/local/bin/llama-server", str
        )
    )


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))


def _voice_process_options(
    model_path: Path, socket_path: Path
) -> tuple[list[str], dict[str, str]]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("LLAMA_", "GGML_"))
    }
    threads = max(1, min(3, _get_system_value("VOICE_ASSISTANT_THREADS", 3, int)))
    environment["OPENBLAS_NUM_THREADS"] = str(threads)
    command = [
        str(runtime_path()),
        "--model",
        str(model_path),
        "--host",
        str(socket_path),
        "--ctx-size",
        str(_CONTEXT_TOKENS),
        "--threads",
        str(threads),
        "--threads-batch",
        str(threads),
        "--parallel",
        "1",
        "--no-webui",
        "--no-agent",
        "--no-ui-mcp-proxy",
        "--no-slots",
        "--cache-prompt",
        "--cache-ram",
        str(_get_system_value("VOICE_ASSISTANT_PROMPT_CACHE_MB", 192, int)),
        "--kv-unified",
        "--cache-idle-slots",
        "--no-warmup",
        "--reasoning",
        "off",
        "--reasoning-budget",
        "0",
    ]
    return command, environment


class NativeVoiceRuntime:
    def __init__(self, model_path: Path) -> None:
        self.model_path = model_path
        self.process: subprocess.Popen | None = None
        self.directory: tempfile.TemporaryDirectory | None = None
        self.socket_path: Path | None = None
        self.planner_cached = False

    def is_planner_warm(self) -> bool:
        process = self.process
        return self.planner_cached and process is not None and process.poll() is None

    def _request(
        self, path: str, payload: dict | None = None, *, timeout: float | None = None
    ) -> dict[str, Any]:
        if self.socket_path is None:
            raise RuntimeError("Voice runtime is not started")
        if timeout is None:
            timeout = _get_system_value("VOICE_ASSISTANT_INFERENCE_TIMEOUT", 120, int)
        connection = UnixHTTPConnection(self.socket_path, timeout=max(0.01, timeout))
        try:
            body = json.dumps(payload) if payload is not None else None
            connection.request(
                "POST" if payload is not None else "GET",
                path,
                body=body,
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            data = response.read(MAX_RESPONSE_BYTES + 1)
            if response.status != 200 or len(data) > MAX_RESPONSE_BYTES:
                if path != "/health":
                    logger.warning(
                        "Voice runtime rejected request: status=%s response_bytes=%s",
                        response.status,
                        len(data),
                    )
                raise RuntimeError("Invalid voice runtime response")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise ValueError("Invalid voice runtime JSON")
            return result
        finally:
            connection.close()

    @serialized_voice_compute
    def start(self) -> None:
        if self.process is not None and self.process.poll() is None:
            return
        self.close()
        started = time.monotonic()
        logger.info("Voice runtime starting: model=%s", self.model_path.name)
        try:
            self.directory = tempfile.TemporaryDirectory(prefix="gadnet-voice-")
            self.socket_path = Path(self.directory.name) / "inference.sock"
            command, environment = _voice_process_options(
                self.model_path, self.socket_path
            )
            if sys.platform == "linux":
                command = [
                    sys.executable,
                    str(Path(__file__).with_name("child_launcher.py")),
                    str(os.getpid()),
                    str(
                        Path(_get_system_value("GADNET_RUN_DIR", "/run/gadnet", str))
                        / "voice-llm.lock"
                    ),
                    *command,
                ]
            self.process = spawn_voice_child(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=self.directory.name,
                env=environment,
            )
            if sys.platform == "linux" and isinstance(self.process.pid, int):
                niceness = max(
                    0, min(19, _get_system_value("VOICE_ASSISTANT_NICE", 10, int))
                )
                try:
                    os.setpriority(
                        os.PRIO_PROCESS,
                        self.process.pid,
                        max(
                            niceness, os.getpriority(os.PRIO_PROCESS, self.process.pid)
                        ),
                    )
                except OSError as exc:
                    logger.warning(
                        "Cannot lower voice runtime scheduling priority: %s", exc
                    )
            atexit.register(self.close)
            timeout = _get_system_value("VOICE_ASSISTANT_STARTUP_TIMEOUT", 60, int)
            deadline = time.monotonic() + max(1, timeout)
            while time.monotonic() < deadline:
                exit_code = self.process.poll()
                if exit_code is not None:
                    logger.warning(
                        "Voice runtime exited during startup: exit_code=%s", exit_code
                    )
                    raise RuntimeError("Voice runtime exited during startup")
                try:
                    if (
                        self._request(
                            "/health",
                            timeout=min(1, max(0.01, deadline - time.monotonic())),
                        ).get("status")
                        == "ok"
                    ):
                        self.socket_path.chmod(0o600)
                        logger.info(
                            "Voice runtime ready: elapsed_seconds=%.3f",
                            time.monotonic() - started,
                        )
                        return
                except (OSError, RuntimeError, ValueError, http.client.HTTPException):
                    pass
                time.sleep(0.1)
            raise TimeoutError("Voice runtime startup timed out")
        except BaseException:
            self.close()
            raise

    @serialized_voice_compute
    def create_chat_completion(
        self, *, cancel_event: Event | None = None, **payload: Any
    ) -> dict[str, Any]:
        started = time.monotonic()
        try:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("Assistant measurement cancelled")
            self.start()
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("Assistant measurement cancelled")
            result = self._request(
                "/v1/chat/completions",
                {**payload, "cache_prompt": True, "stream": False},
            )
            usage = result.get("usage") or {}
            timings = result.get("timings") or {}
            logger.info(
                "Voice inference completed: elapsed_seconds=%.3f prompt_tokens=%s cached_tokens=%s completion_tokens=%s prompt_ms=%s generation_ms=%s",
                time.monotonic() - started,
                usage.get("prompt_tokens"),
                (usage.get("prompt_tokens_details") or {}).get("cached_tokens"),
                usage.get("completion_tokens"),
                timings.get("prompt_ms"),
                timings.get("predicted_ms"),
            )
            return result
        except Exception as exc:
            logger.warning(
                "Voice inference failed: error_type=%s elapsed_seconds=%.3f",
                type(exc).__name__,
                time.monotonic() - started,
            )
            self.close()
            raise

    @serialized_voice_compute
    def close(self) -> None:
        atexit.unregister(self.close)
        self.planner_cached = False
        if self.process is not None:
            process, self.process = self.process, None
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        if self.directory is not None:
            directory, self.directory = self.directory, None
            directory.cleanup()
        self.socket_path = None
