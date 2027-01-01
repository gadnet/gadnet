#!/usr/bin/env python3

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import sys
import urllib.request
from pathlib import Path


def _engine_constants(project_root: Path) -> dict:
    engine = project_root / "router/api/admin/voice/engine.py"
    constants = {}
    for node in ast.parse(engine.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in {
                    "MODEL_FILENAME",
                    "MODEL_SHA256",
                }:
                    constants[target.id] = ast.literal_eval(node.value)
    return constants


def _whisper_pins(project_root: Path) -> dict:
    return dict(
        line.split("=", 1)
        for line in (project_root / "config/whisper-runtime.conf")
        .read_text()
        .splitlines()
        if "=" in line and not line.startswith("#")
    )


def required_inputs(project_root: Path) -> list[str]:
    pins = json.loads((project_root / "config/piper-voices.json").read_text())
    return [
        f"data/models/{_engine_constants(project_root)['MODEL_FILENAME']}",
        *(f"data/models/piper/{name}" for name in pins["files"]),
        f"data/models/{_whisper_pins(project_root)['WHISPER_MODEL_FILENAME']}",
    ]


MODEL_BASE_URL = os.environ.get("GADNET_MODEL_BASE_URL", "https://huggingface.co")
QWEN_PATH = (
    "Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/91cad51170dc346986eccefdc2dd33a9da36ead9"
)
WHISPER_PATH = "ggerganov/whisper.cpp/resolve/5359861c739e955e79d9a303bcbc70fb988958b1"
PIPER_PATH = "rhasspy/piper-voices/resolve/v1.0.0"


def model_sources(project_root: Path) -> dict[str, tuple[str, str]]:
    engine = _engine_constants(project_root)
    whisper = _whisper_pins(project_root)
    pins = json.loads((project_root / "config/piper-voices.json").read_text())
    qwen, stt = engine["MODEL_FILENAME"], whisper["WHISPER_MODEL_FILENAME"]
    sources = {
        f"data/models/{qwen}": (f"{QWEN_PATH}/{qwen}", engine["MODEL_SHA256"]),
        f"data/models/{stt}": (
            f"{WHISPER_PATH}/{stt}",
            whisper["WHISPER_MODEL_SHA256"],
        ),
    }
    for name, digest in pins["files"].items():
        locale, voice, quality = name.split(".", 1)[0].split("-")
        folder = f"{PIPER_PATH}/{locale.split('_')[0]}/{locale}/{voice}/{quality}"
        remote = "MODEL_CARD" if name.endswith(".MODEL_CARD") else name
        sources[f"data/models/piper/{name}"] = (f"{folder}/{remote}", digest)
    return sources


def fetch_models(project_root: Path) -> None:
    for rel, (remote, expected) in model_sources(project_root).items():
        target = project_root / rel
        if target.exists():
            continue
        print(f"Downloading {rel}", flush=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        part = target.with_name(target.name + ".part")
        try:
            with (
                urllib.request.urlopen(
                    f"{MODEL_BASE_URL}/{remote}", timeout=60
                ) as response,
                part.open("wb") as stream,
            ):
                shutil.copyfileobj(response, stream, 1 << 20)
            with part.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                    raise ValueError(f"{rel}: unexpected SHA-256 of the download")
            part.replace(target)
        finally:
            part.unlink(missing_ok=True)


def install_voice_model(project_root: Path, image_root: Path) -> Path:
    constants = _engine_constants(project_root)
    filename = constants["MODEL_FILENAME"]
    if not isinstance(filename, str) or Path(filename).name != filename:
        raise ValueError("Invalid voice model filename")
    source = project_root / "data/models" / filename
    with source.open("rb") as model:
        digest = hashlib.file_digest(model, "sha256").hexdigest()
    if digest != constants["MODEL_SHA256"]:
        raise ValueError("Unexpected Qwen model digest; refusing to stage model")
    destination = image_root / "data/models" / filename
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(0o644)
    with destination.open("rb") as model:
        if hashlib.file_digest(model, "sha256").hexdigest() != digest:
            destination.unlink()
            raise ValueError("Voice model changed while staging")
    return destination


def install_piper_models(project_root: Path, image_root: Path) -> list[Path]:
    pins = json.loads((project_root / "config/piper-voices.json").read_text())
    sources = []
    for filename, digest in pins["files"].items():
        if Path(filename).name != filename:
            raise ValueError("Invalid Piper model filename")
        source = project_root / "data/models/piper" / filename
        with source.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Piper model checksum mismatch: {filename}")
        sources.append((source, digest))
    destinations = []
    for source, digest in sources:
        destination = image_root / "data/models/piper" / source.name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        destination.chmod(0o644)
        with destination.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                destination.unlink()
                raise ValueError("Piper model changed while staging")
        destinations.append(destination)
    return destinations


def install_whisper_model(project_root: Path, image_root: Path) -> Path:
    pins = _whisper_pins(project_root)
    filename = pins["WHISPER_MODEL_FILENAME"]
    if Path(filename).name != filename:
        raise ValueError("Invalid Whisper model filename")
    source = project_root / "data/models" / filename
    with source.open("rb") as stream:
        if (
            hashlib.file_digest(stream, "sha256").hexdigest()
            != pins["WHISPER_MODEL_SHA256"]
        ):
            raise ValueError("Whisper model checksum mismatch")
    destination = image_root / "data/models/whisper" / filename
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(0o644)
    with destination.open("rb") as stream:
        if (
            hashlib.file_digest(stream, "sha256").hexdigest()
            != pins["WHISPER_MODEL_SHA256"]
        ):
            destination.unlink()
            raise ValueError("Whisper model changed while staging")
    return destination


if __name__ == "__main__":
    if sys.argv[1] == "--list-inputs":
        print("\n".join(required_inputs(Path(sys.argv[2]))))
        sys.exit(0)
    if sys.argv[1] == "--fetch":
        try:
            fetch_models(Path(sys.argv[2]))
        except (OSError, ValueError) as exc:
            sys.exit(f"Voice models: {exc}")
        sys.exit(0)
    install_voice_model(Path(sys.argv[1]), Path(sys.argv[2]))
    install_piper_models(Path(sys.argv[1]), Path(sys.argv[2]))
    install_whisper_model(Path(sys.argv[1]), Path(sys.argv[2]))
