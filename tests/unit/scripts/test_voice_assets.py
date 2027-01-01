#!/usr/bin/env python3

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

HELPER = Path(__file__).resolve().parents[3] / "image/build-lib/voice-assets.py"
spec = importlib.util.spec_from_file_location("voice_assets", HELPER)
assert spec and spec.loader
assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assets)


def make_project(tmp_path, content=b"test model"):
    project = tmp_path / "project"
    engine = project / "router/api/admin/voice/engine.py"
    engine.parent.mkdir(parents=True)
    digest = hashlib.sha256(content).hexdigest()
    engine.write_text(
        f'MODEL_FILENAME = "model.gguf"\nMODEL_SHA256 = "{digest}"\n',
        encoding="utf-8",
    )
    model = project / "data/models/model.gguf"
    model.parent.mkdir(parents=True)
    model.write_bytes(content)
    (project / "data/private.json").write_text("private", encoding="utf-8")
    return project, model


def test_stages_only_verified_model_at_linux_runtime_path(tmp_path):
    project, source = make_project(tmp_path)
    image = tmp_path / "image"
    destination = assets.install_voice_model(project, image)
    assert destination == image / "data/models/model.gguf"
    assert destination.read_bytes() == source.read_bytes()
    assert destination.stat().st_mode & 0o777 == 0o644
    assert not (image / "data/private.json").exists()


def test_rejects_corrupt_model_before_writing_image(tmp_path):
    project, source = make_project(tmp_path)
    source.write_bytes(b"corrupted")
    image = tmp_path / "image"
    with pytest.raises(ValueError, match="digest"):
        assets.install_voice_model(project, image)
    assert not image.exists()


def test_missing_model_fails_build(tmp_path):
    project, source = make_project(tmp_path)
    source.unlink()
    with pytest.raises(FileNotFoundError):
        assets.install_voice_model(project, tmp_path / "image")


def test_piper_models_are_verified_before_staging(tmp_path):
    project, _ = make_project(tmp_path)
    voice_dir = project / "data/models/piper"
    voice_dir.mkdir()
    model = voice_dir / "pl_PL-darkman-medium.onnx"
    model.write_bytes(b"darkman")
    (project / "config").mkdir()
    pins = {"files": {model.name: hashlib.sha256(b"darkman").hexdigest()}}
    (project / "config/piper-voices.json").write_text(json.dumps(pins))
    image = tmp_path / "image"
    staged = assets.install_piper_models(project, image)
    assert staged[0].read_bytes() == b"darkman"
    assert staged[0].stat().st_mode & 0o777 == 0o644
    model.write_bytes(b"corrupted")
    with pytest.raises(ValueError, match="checksum"):
        assets.install_piper_models(project, tmp_path / "bad-image")
    assert not (tmp_path / "bad-image").exists()
