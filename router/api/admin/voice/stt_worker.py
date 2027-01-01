from __future__ import annotations

import atexit
import os
import select
import struct
import subprocess
import sys
import time
from pathlib import Path

from ...core.config import _get_system_value
from .compute import spawn_voice_child


class WhisperWorker:
    def __init__(self) -> None:
        self.process: subprocess.Popen | None = None
        self.identity: tuple | None = None

    def _read(self, length: int, deadline: float) -> bytes:
        assert self.process is not None and self.process.stdout is not None
        descriptor = self.process.stdout.fileno()
        result = bytearray()
        while len(result) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([descriptor], [], [], remaining)[0]:
                raise TimeoutError("Speech worker timed out")
            chunk = os.read(descriptor, length - len(result))
            if not chunk:
                raise RuntimeError("Speech worker exited")
            result.extend(chunk)
        return bytes(result)

    def _write(self, data: bytes, deadline: float) -> None:
        assert self.process is not None and self.process.stdin is not None
        descriptor = self.process.stdin.fileno()
        view = memoryview(data)
        while view:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([], [descriptor], [], remaining)[1]:
                raise TimeoutError("Speech worker timed out")
            size = os.write(descriptor, view[:4096])
            if size <= 0:
                raise RuntimeError("Speech worker pipe closed")
            view = view[size:]

    def transcribe(
        self, model: Path, identity: tuple, pcm: bytes, language: str
    ) -> str:
        timeout = max(1, _get_system_value("VOICE_STT_TIMEOUT", 90, int))
        deadline = time.monotonic() + timeout
        try:
            if (
                self.process is None
                or self.process.poll() is not None
                or self.identity != identity
            ):
                self.close()
                binary = _get_system_value(
                    "VOICE_STT_RUNTIME_PATH",
                    "/usr/local/bin/gadnet-whisper-worker",
                    str,
                )
                command = [binary, str(model)]
                if sys.platform == "linux":
                    command = [
                        sys.executable,
                        str(Path(__file__).with_name("child_launcher.py")),
                        str(os.getpid()),
                        str(
                            Path(
                                _get_system_value("GADNET_RUN_DIR", "/run/gadnet", str)
                            )
                            / "voice-stt.lock"
                        ),
                        *command,
                    ]
                self.process = spawn_voice_child(
                    command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    bufsize=0,
                )
                atexit.register(self.close)
                if self._read(4, deadline) != b"RDY1":
                    raise ValueError("Invalid speech worker handshake")
                self.identity = identity
            self._write(
                struct.pack("<I", len(pcm)) + language.encode("ascii") + pcm, deadline
            )
            size = struct.unpack("<I", self._read(4, deadline))[0]
            if size > 16384:
                raise ValueError("Speech worker response too large")
            return self._read(size, deadline).decode("utf-8", errors="strict")
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        atexit.unregister(self.close)
        process, self.process = self.process, None
        self.identity = None
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            for stream in (process.stdin, process.stdout):
                if stream is not None:
                    stream.close()
