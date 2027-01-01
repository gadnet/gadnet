#!/usr/bin/env python3

from __future__ import annotations

import array
import base64
import io
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
import wave
from pathlib import Path
from typing import Literal

from api.infrastructure.logging.logger_factory import get_module_logger
from api.project_paths import PROJECT_ROOT

from .compute import serialized_voice_compute, voice_compute

logger = get_module_logger(__name__)
MAX_TTS_LENGTH = 320
VoiceLanguage = Literal["pl", "en"]
VoiceProbe = Literal[
    "busy", "missing_runtime", "runtime_not_executable", "missing_model", "failed", "ok"
]
PiperRuntime = Literal["missing", "not_executable", "executable"]
_VOICE_LANGUAGES: tuple[VoiceLanguage, ...] = ("pl", "en")
_DEFAULT_VOICE_IDS = {"pl": "darkman", "en": "lessac"}

AVAILABLE_VOICES = {
    "darkman": {
        "name": "Darkman",
        "gender": "male",
        "file": "pl_PL-darkman-medium.onnx",
        "language": "pl",
    },
    "gosia": {
        "name": "Gosia",
        "gender": "female",
        "file": "pl_PL-gosia-medium.onnx",
        "language": "pl",
    },
    "mc_speech": {
        "name": "MC Speech",
        "gender": "male",
        "file": "pl_PL-mc_speech-medium.onnx",
        "language": "pl",
    },
    "lessac": {
        "name": "Lessac",
        "gender": "female",
        "file": "en_US-lessac-medium.onnx",
        "language": "en",
    },
}

_POLISH_PRONUNCIATIONS = {
    "youtube": "Jutjub",
    "wireguard": "Łajergard",
    "nftables": "en ef tejbels",
    "dns": "de en es",
    "xbox": "Iksboks",
    "playstation": "Plejstejszyn",
    "wi-fi": "łaj faj",
}
_POLISH_NAMES = re.compile(
    r"(?<!\w)(?:" + "|".join(map(re.escape, _POLISH_PRONUNCIATIONS)) + r")(?!\w)",
    re.IGNORECASE,
)


def prepare_speech(text: str, language: str) -> str:
    cleaned = " ".join(text.split())
    if language == "pl":
        return _POLISH_NAMES.sub(
            lambda match: _POLISH_PRONUNCIATIONS[match[0].lower()], cleaned
        )
    return cleaned


def normalize_wav(data: bytes) -> bytes:
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise wave.Error("Invalid Piper WAV")
    offset, fmt = 12, None
    while offset + 8 <= len(data):
        kind = data[offset : offset + 4]
        size = struct.unpack_from("<I", data, offset + 4)[0]
        offset += 8
        if kind == b"fmt ":
            if size < 16 or offset + size > len(data):
                raise wave.Error("Invalid WAV format chunk")
            fmt = struct.unpack_from("<HHIIHH", data, offset)
        elif kind == b"data":
            if fmt is None:
                raise wave.Error("Missing WAV format")
            if fmt[0] != 3:
                return data
            _, channels, rate, byte_rate, alignment, bits = fmt
            if (
                channels != 1
                or bits != 32
                or alignment != 4
                or byte_rate != rate * 4
                or not 8000 <= rate <= 192000
            ):
                raise wave.Error("Unsupported float WAV format")
            available = len(data) - offset
            if size > available and size != 0x7FFFF000:
                raise wave.Error("Truncated WAV samples")
            samples = data[offset : offset + min(size, available)]
            if not samples or len(samples) % 4:
                raise wave.Error("Invalid float WAV samples")
            pcm = array.array("h")
            for (sample,) in struct.iter_unpack("<f", samples):
                if not math.isfinite(sample):
                    raise wave.Error("Non-finite WAV sample")
                pcm.append(round(max(-1.0, min(1.0, sample)) * 32767))
            if sys.byteorder != "little":
                pcm.byteswap()
            output = io.BytesIO()
            with wave.open(output, "wb") as wav:
                wav.setnchannels(1)
                wav.setsampwidth(2)
                wav.setframerate(rate)
                wav.writeframes(pcm.tobytes())
            return output.getvalue()
        if offset + size > len(data):
            raise wave.Error("Truncated WAV chunk")
        offset += size + size % 2
    raise wave.Error("Missing WAV samples")


class PiperTTS:
    def __init__(self, binary_path: str | Path | None = None) -> None:
        self.root = PROJECT_ROOT
        self._binary_path = Path(binary_path) if binary_path else None

    @property
    def binary_path(self) -> Path:
        if self._binary_path is not None:
            return self._binary_path
        if sys.platform == "win32":
            return self.root / "data" / "piper" / "piper" / "piper.exe"
        candidates = [
            Path("/usr/bin/piper"),
            Path("/usr/local/bin/piper"),
            Path("/opt/piper/piper"),
        ]
        present = [path for path in candidates if path.is_file()]
        return next(
            (path for path in present if os.access(path, os.X_OK)),
            present[0] if present else candidates[0],
        )

    def runtime_status(self) -> PiperRuntime:
        binary = self.binary_path
        if not binary.is_file():
            return "missing"
        return "executable" if os.access(binary, os.X_OK) else "not_executable"

    def get_voice_path(
        self, voice_id: str | None = None, *, language: str = "pl"
    ) -> Path | None:
        voice = AVAILABLE_VOICES.get(
            voice_id or _DEFAULT_VOICE_IDS.get(language, "darkman")
        )
        if voice is None or voice["language"] != language:
            return None
        if sys.platform == "linux":
            roots = (Path("/data/models/piper"), Path("/etc/gadnet/models/piper"))
        else:
            roots = (self.root / "data" / "models" / "piper",)
        for root in roots:
            model = root / voice["file"]
            if all(
                path.is_file() and os.access(path, os.R_OK)
                for path in (model, model.with_suffix(".onnx.json"))
            ):
                return model
        return None

    def list_available_voices(self) -> list[dict[str, str | bool]]:
        runtime_detected = self.binary_path.is_file()
        return [
            {
                "id": voice_id,
                **voice,
                "default": voice_id == _DEFAULT_VOICE_IDS[voice["language"]],
                "installed": runtime_detected
                and self.get_voice_path(voice_id, language=voice["language"])
                is not None,
            }
            for voice_id, voice in AVAILABLE_VOICES.items()
        ]

    def is_ready(self, voice_id: str | None = None, *, language: str = "pl") -> bool:
        return (
            self.runtime_status() == "executable"
            and self.get_voice_path(voice_id, language=language) is not None
        )

    def ready_languages(self) -> list[VoiceLanguage]:
        return [
            language
            for language in _VOICE_LANGUAGES
            if self.is_ready(language=language)
        ]

    def probe(self, language: VoiceLanguage) -> VoiceProbe:
        runtime = self.runtime_status()
        if runtime == "missing":
            return "missing_runtime"
        if runtime == "not_executable":
            return "runtime_not_executable"
        if self.get_voice_path(language=language) is None:
            return "missing_model"
        if not voice_compute.acquire(blocking=False):
            return "busy"
        try:
            sample = (
                "To jest próba głosu." if language == "pl" else "This is a voice test."
            )
            return "ok" if self.synthesize_wav(sample, language=language) else "failed"
        finally:
            voice_compute.release()

    @serialized_voice_compute
    def synthesize_wav(
        self, text: str, voice_id: str | None = None, *, language: str = "pl"
    ) -> bytes:
        if not text.strip() or len(text) > MAX_TTS_LENGTH:
            return b""
        model = self.get_voice_path(voice_id, language=language)
        binary = self.binary_path
        if model is None or not binary.is_file() or not os.access(binary, os.X_OK):
            return b""

        try:
            with tempfile.TemporaryDirectory(prefix="gadnet-voice-") as tempdir:
                output = Path(tempdir) / "speech.wav"
                subprocess.run(
                    [str(binary), "--model", str(model), "--output_file", str(output)],
                    input=(prepare_speech(text, language) + "\n").encode("utf-8"),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    timeout=10,
                )
                if output.stat().st_size > 2_000_000:
                    return b""
                audio = normalize_wav(output.read_bytes())
                with wave.open(io.BytesIO(audio), "rb") as wav:
                    if wav.getnframes() == 0:
                        return b""
                return audio
        except (
            OSError,
            ValueError,
            EOFError,
            wave.Error,
            subprocess.SubprocessError,
        ) as exc:
            logger.warning("Piper synthesis failed: %s", type(exc).__name__)
            return b""

    def synthesize_base64(
        self, text: str, voice_id: str | None = None, *, language: str = "pl"
    ) -> str | None:
        wav = self.synthesize_wav(text, voice_id, language=language)
        return base64.b64encode(wav).decode("ascii") if wav else None


piper_tts = PiperTTS()
