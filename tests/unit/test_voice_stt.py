import base64
import hashlib
import wave
from pathlib import Path

import pytest

from api.admin.voice import stt


@pytest.mark.parametrize("text", ["[audio]", "[BLANK_AUDIO]", "[silence] [noise]"])
def test_non_speech_labels_are_not_commands(text):
    assert stt.clean_transcript(text) == ""


def test_transcript_preserves_spoken_words_and_literal_brackets():
    assert stt.clean_transcript("  Show   [audio] settings ") == "Show [audio] settings"


@pytest.mark.parametrize(
    ("text", "language", "expected"),
    [
        ("Jakim mam adres apie?", "pl", "Jaki mam adres IP?"),
        ("Jak im mam adres AP?", "pl", "Jaki mam adres IP?"),
        ("Jaki mam adres AP?", "pl", "Jaki mam adres AP?"),
        ("Jak jest Adres Włań?", "pl", "Jaki jest adres WAN?"),
        ("Jakie jest adres włań?", "pl", "Jaki jest adres WAN?"),
        ("Jakie jest Adrez Włań?", "pl", "Jaki jest adres WAN?"),
        ("Jakie jest address włalen?", "pl", "Jaki jest adres WAN?"),
        ("What is the WANIP?", "en", "What is the WAN IP?"),
        ("What is the WA NIP?", "en", "What is the WAN IP?"),
        ("What is the WADNIP?", "en", "What is the WAN IP?"),
        ("Jaki jest adres WLAN?", "pl", "Jaki jest adres WLAN?"),
        ("Zmień adres Włań.", "pl", "Zmień adres Włań."),
        (
            "Jak jest Adres Włań? Wyłącz Wi-Fi.",
            "pl",
            "Jak jest Adres Włań? Wyłącz Wi-Fi.",
        ),
        ("What is the WANIP?", "pl", "What is the WANIP?"),
    ],
)
def test_transcript_corrections_only_match_complete_address_reads(
    text, language, expected
):
    assert stt.clean_transcript(text, language) == expected


@pytest.fixture(autouse=True)
def use_cli_backend(monkeypatch):
    monkeypatch.setattr(stt.WhisperSTT, "worker_ready", lambda self: False)


def test_local_transcription_and_private_cleanup(tmp_path, monkeypatch):
    engine = stt.WhisperSTT()
    engine.binary = tmp_path / "whisper-cli"
    engine.binary.write_bytes(b"binary")
    engine.model = tmp_path / "model.bin"
    engine.model.write_bytes(b"model")
    monkeypatch.setattr(stt, "MODEL_SHA256", hashlib.sha256(b"model").hexdigest())
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        output = Path(command[command.index("--output-file") + 1] + ".txt")
        output.write_text("Sprawdź   internet.\n", encoding="utf-8")

    monkeypatch.setattr(stt.subprocess, "run", run)
    assert (
        engine.transcribe(base64.b64encode(b"\0\0" * 16000).decode(), "pl")
        == "Sprawdź internet."
    )
    command, kwargs = calls[0]
    assert "--no-gpu" in command
    assert command[command.index("--language") + 1] == "pl"
    assert not Path(command[command.index("--file") + 1]).exists()
    assert kwargs["timeout"] == 90
    engine.model.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="checksum"):
        engine.transcribe(base64.b64encode(b"\0\0" * 16000).decode(), "pl")
    assert len(calls) == 1


@pytest.mark.parametrize(
    "audio",
    [
        "invalid$",
        base64.b64encode(b"x").decode(),
        base64.b64encode(b"x" * (stt.MAX_PCM_BYTES + 2)).decode(),
    ],
)
def test_invalid_or_oversized_audio_is_rejected(audio):
    with pytest.raises(ValueError):
        stt.WhisperSTT().transcribe(audio, "pl")


@pytest.mark.parametrize(
    ("frames", "context"),
    [(16000, "768"), (160000, "768"), (160001, "0"), (480000, "0")],
)
def test_encoder_window_preserves_every_sample_and_keeps_full_window_for_long_audio(
    tmp_path, monkeypatch, frames, context
):
    engine = stt.WhisperSTT()
    engine.binary = tmp_path / "whisper-cli"
    engine.binary.write_bytes(b"binary")
    engine.model = tmp_path / "model.bin"
    engine.model.write_bytes(b"model")
    monkeypatch.setattr(stt, "MODEL_SHA256", hashlib.sha256(b"model").hexdigest())
    pcm = b"\x01\x00" * frames

    def run(command, **kwargs):
        assert command[command.index("--audio-ctx") + 1] == context
        with wave.open(command[command.index("--file") + 1], "rb") as source:
            assert source.getnframes() == frames
            assert source.readframes(frames) == pcm
        Path(command[command.index("--output-file") + 1] + ".txt").write_text("Text")

    monkeypatch.setattr(stt.subprocess, "run", run)
    assert engine.transcribe_pcm(pcm, "pl") == "Text"
