from __future__ import annotations

import base64
import hashlib
import re
import subprocess
import tempfile
import time
import wave
from pathlib import Path
from typing import Literal

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from .compute import voice_compute
from .stt_worker import WhisperWorker

logger = get_module_logger(__name__)
MODEL_SHA256 = "60ed5bc3dd14eea856493d334349b405782ddcaf0028d4b5df4088345fba2efe"
PCM_SAMPLE_RATE = 16000
PCM_BYTES_PER_SECOND = PCM_SAMPLE_RATE * 2
MAX_PCM_BYTES = PCM_BYTES_PER_SECOND * 30
SHORT_AUDIO_MAX_BYTES = PCM_BYTES_PER_SECOND * 10
SHORT_AUDIO_CONTEXT = 768


_ADDRESS_TRANSCRIPT_CORRECTIONS = {
    "pl": (
        (
            re.compile(
                r"(?:jak(?:i|im) mam adre[sz] apie|jak im mam adres ap)[.!?]?",
                re.IGNORECASE,
            ),
            "Jaki mam adres IP?",
        ),
        (
            re.compile(
                r"jak(?:i|ie)? jest (?:adre[sz]|address) wł(?:ań|alen)[.!?]?",
                re.IGNORECASE,
            ),
            "Jaki jest adres WAN?",
        ),
    ),
    "en": (
        (
            re.compile(r"what is the (?:w ?a ?n ?i ?p|wadnip)[.!?]?", re.IGNORECASE),
            "What is the WAN IP?",
        ),
    ),
}


def clean_transcript(text: str, language: str = "") -> str:
    text = " ".join(text.split())[:4096]
    if re.fullmatch(
        r"(?:\[(?:audio|blank_audio|silence|music|noise|no speech)\]\s*)+",
        text,
        re.IGNORECASE,
    ):
        return ""
    for pattern, correction in _ADDRESS_TRANSCRIPT_CORRECTIONS.get(language, ()):
        if pattern.fullmatch(text):
            return correction
    return text


class WhisperSTT:
    def __init__(self):
        self.binary = Path("/usr/local/bin/whisper-cli")
        self.model = Path("/data/models/whisper/ggml-base.bin")
        self._verified = None
        self.worker = WhisperWorker()

    def worker_ready(self):
        return Path(
            _get_system_value(
                "VOICE_STT_RUNTIME_PATH", "/usr/local/bin/gadnet-whisper-worker", str
            )
        ).is_file()

    def available_runtime(self) -> Literal["worker", "cli"] | None:
        if self.worker_ready():
            return "worker"
        return "cli" if self.binary.is_file() else None

    def is_ready(self):
        return self.available_runtime() is not None and self.model.is_file()

    def transcribe(self, audio_base64: str, language: str) -> str:
        return self.transcribe_pcm(
            base64.b64decode(audio_base64, validate=True), language
        )

    def transcribe_pcm(self, pcm: bytes, language: str) -> str:
        with voice_compute:
            try:
                return self._transcribe_pcm(pcm, language)
            finally:
                if not _get_system_value("VOICE_ASSISTANT_KEEP_IN_MEMORY", True, bool):
                    self.worker.close()

    def _transcribe_pcm(self, pcm: bytes, language: str) -> str:
        if language not in {"pl", "en"}:
            raise ValueError("Unsupported speech language")
        if not pcm or len(pcm) > MAX_PCM_BYTES or len(pcm) % 2:
            raise ValueError("Expected at most 30 seconds of mono PCM16 at 16 kHz")
        if not self.is_ready():
            raise RuntimeError("Local speech recognition is unavailable")
        started = time.monotonic()
        audio_context = SHORT_AUDIO_CONTEXT if len(pcm) <= SHORT_AUDIO_MAX_BYTES else 0
        info = self.model.stat()
        identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        if self._verified != identity:
            with self.model.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != MODEL_SHA256:
                    raise ValueError("Whisper model checksum mismatch")
            self._verified = identity
        if self.worker_ready():
            result = self.worker.transcribe(self.model, identity, pcm, language)
            logger.info(
                "Resident speech decoded: audio_seconds=%.3f elapsed_seconds=%.3f",
                len(pcm) / PCM_BYTES_PER_SECOND,
                time.monotonic() - started,
            )
            return clean_transcript(result, language)
        with tempfile.TemporaryDirectory(prefix="gadnet-speech-") as folder:
            path = Path(folder)
            with wave.open(str(path / "input.wav"), "wb") as wav:
                wav.setnchannels(1)
                wav.setsampwidth(2)
                wav.setframerate(PCM_SAMPLE_RATE)
                wav.writeframes(pcm.ljust(PCM_BYTES_PER_SECOND, b"\0"))
            subprocess.run(
                [
                    str(self.binary),
                    "--model",
                    str(self.model),
                    "--file",
                    str(path / "input.wav"),
                    "--language",
                    language,
                    "--threads",
                    "3",
                    "--audio-ctx",
                    str(audio_context),
                    "--no-gpu",
                    "--no-prints",
                    "--no-timestamps",
                    "--output-txt",
                    "--output-file",
                    str(path / "transcript"),
                    "--best-of",
                    "1",
                    "--beam-size",
                    "1",
                    "--no-fallback",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=90,
            )
            result = (path / "transcript.txt").read_text(encoding="utf-8")
            logger.info(
                "Local speech decoded: audio_seconds=%.3f audio_context=%s elapsed_seconds=%.3f",
                len(pcm) / PCM_BYTES_PER_SECOND,
                audio_context,
                time.monotonic() - started,
            )
            return clean_transcript(result, language)


whisper_stt = WhisperSTT()
