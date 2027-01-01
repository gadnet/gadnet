import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from api.admin.voice import stt_worker

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Native speech worker uses Linux pipes"
)


@pytest.fixture
def worker(monkeypatch):
    spawn = subprocess.Popen
    processes = []
    program = """
import sys, struct
sys.stdout.buffer.write(b'RDY1'); sys.stdout.buffer.flush()
while True:
    header = sys.stdin.buffer.read(4)
    if not header: break
    size, = struct.unpack('<I', header)
    language = sys.stdin.buffer.read(2)
    data = sys.stdin.buffer.read(size)
    result = language + b':' + str(len(data)).encode()
    sys.stdout.buffer.write(struct.pack('<I', len(result)) + result)
    sys.stdout.buffer.flush()
"""

    def start(command, **kwargs):
        process = spawn([sys.executable, "-u", "-c", program], **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(stt_worker.subprocess, "Popen", start)
    engine = stt_worker.WhisperWorker()
    yield engine, processes
    engine.close()


def test_resident_process_reuses_model_and_reads_large_pcm_without_deadlock(worker):
    engine, processes = worker
    pcm = b"\0\0" * 480000
    assert engine.transcribe(Path("model.bin"), (1,), pcm, "pl") == "pl:960000"
    assert engine.transcribe(Path("model.bin"), (1,), b"\0\0", "en") == "en:2"
    assert len(processes) == 1
    engine.transcribe(Path("model.bin"), (2,), b"\0\0", "pl")
    assert len(processes) == 2
    assert processes[0].poll() is not None
    engine.close()
    assert processes[-1].poll() is not None
    assert engine.process is None


def test_oversized_response_stops_worker(worker, monkeypatch):
    engine, processes = worker
    original_read = engine._read

    def read(length, deadline):
        result = original_read(length, deadline)
        return struct.pack("<I", 16385) if result != b"RDY1" and length == 4 else result

    monkeypatch.setattr(engine, "_read", read)
    with pytest.raises(ValueError, match="too large"):
        engine.transcribe(Path("model.bin"), (1,), b"\0\0", "pl")
    assert engine.process is None
    assert processes[0].poll() is not None


def test_timeout_stops_worker(worker, monkeypatch):
    engine, processes = worker
    engine.transcribe(Path("model.bin"), (1,), b"\0\0", "pl")

    def timeout(*args):
        raise TimeoutError("test")

    monkeypatch.setattr(engine, "_read", timeout)
    with pytest.raises(TimeoutError):
        engine.transcribe(Path("model.bin"), (1,), b"\0\0", "pl")
    assert engine.process is None
    assert processes[0].poll() is not None


@pytest.mark.skipif(
    not os.environ.get("GADNET_STT_WORKER_BINARY"),
    reason="Native speech worker not selected",
)
def test_native_whisper_model_is_reused_between_recordings(monkeypatch):
    import hashlib

    from api.admin.voice.stt import MODEL_SHA256

    binary = os.environ["GADNET_STT_WORKER_BINARY"]
    model = Path(__file__).resolve().parents[2] / "data/models/ggml-base.bin"
    with model.open("rb") as source:
        assert hashlib.file_digest(source, "sha256").hexdigest() == MODEL_SHA256
    monkeypatch.setattr(
        stt_worker,
        "_get_system_value",
        lambda key, default, kind: binary if key.endswith("PATH") else 90,
    )
    engine = stt_worker.WhisperWorker()
    try:
        assert isinstance(engine.transcribe(model, (1,), b"\0\0" * 16000, "pl"), str)
        assert engine.process is not None
        pid = engine.process.pid
        assert isinstance(engine.transcribe(model, (1,), b"\0\0" * 16000, "pl"), str)
        assert engine.process.pid == pid
    finally:
        engine.close()
