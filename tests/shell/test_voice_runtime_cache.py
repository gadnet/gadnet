from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CACHE_LIB = ROOT / "image" / "build-lib" / "voice-runtime-cache.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash"),
    reason="needs POSIX bash",
)


def _run_cache(
    tmp_path: Path,
    body: str,
    *,
    abi_output: str = "musl-1.2.5-r1\nlibstdc++-14.2.0-r0\n",
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    cache_dir = tmp_path / "cache"
    mount_dir = tmp_path / "mount"
    mount_dir.mkdir(parents=True, exist_ok=True)
    (mount_dir / "etc").mkdir(parents=True, exist_ok=True)
    (mount_dir / "etc" / "alpine-release").write_text("3.24.4\n", encoding="utf-8")
    script = "\n".join(
        [
            "set -euo pipefail",
            'log(){ echo "LOG $*"; }',
            'warn(){ echo "WARN $*"; }',
            f"PROJECT_ROOT='{tmp_path / 'proj'}'",
            f"CACHE_DIR='{cache_dir}'",
            f"MOUNT_DIR='{mount_dir}'",
            "ALPINE_ARCH='aarch64'",
            f"source '{CACHE_LIB}'",
            "voice_runtime_chroot() {",
            '    if [[ "${1:-}" != /* ]]; then',
            '        echo "NON_ABSOLUTE_CHROOT_CMD:${1:-}" >&2',
            "        return 1",
            "    fi",
            f'    printf "%s" "{abi_output}"',
            "}",
            body,
        ]
    )
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, env=env
    )


def _make_recipe(tmp_path: Path, content: str = "VER=1\n") -> Path:
    recipe = tmp_path / "runtime.conf"
    recipe.write_text(content, encoding="utf-8")
    return recipe


def test_cache_key_changes_with_abi_or_recipe(tmp_path):
    recipe = _make_recipe(tmp_path, "VER=1\n")
    k1 = _run_cache(
        tmp_path,
        f'voice_runtime_cache_key "llama-runtime" "musl libstdc++" "{recipe}"',
        abi_output="musl-1.2.5-r1\nlibstdc++-14.2.0-r0\n",
    )
    k_abi = _run_cache(
        tmp_path,
        f'voice_runtime_cache_key "llama-runtime" "musl libstdc++" "{recipe}"',
        abi_output="musl-1.2.5-r2\nlibstdc++-14.2.0-r0\n",
    )
    recipe.write_text("VER=2\n", encoding="utf-8")
    k_recipe = _run_cache(
        tmp_path,
        f'voice_runtime_cache_key "llama-runtime" "musl libstdc++" "{recipe}"',
        abi_output="musl-1.2.5-r1\nlibstdc++-14.2.0-r0\n",
    )
    assert k1.returncode == k_abi.returncode == k_recipe.returncode == 0
    assert k1.stdout.strip() != k_abi.stdout.strip()
    assert k1.stdout.strip() != k_recipe.stdout.strip()
    assert len(k1.stdout.strip()) == 64


def test_store_and_restore_preserve_bytes_and_modes(tmp_path):
    src_bin = tmp_path / "llama-server"
    src_lic = tmp_path / "LICENSE"
    src_bin.write_bytes(b"\x7fELFfake-arm64")
    src_lic.write_text("MIT\n", encoding="utf-8")
    key = "a" * 64
    res = _run_cache(
        tmp_path,
        "\n".join(
            [
                f'voice_runtime_cache_store "llama-runtime" "{key}" '
                f'"llama-server:{src_bin}" "LICENSE:{src_lic}"',
                f'voice_runtime_cache_restore "llama-runtime" "{key}" '
                '"llama-server:usr/local/bin/llama-server:755" '
                '"LICENSE:usr/local/share/licenses/llama.cpp/LICENSE:644"',
            ]
        ),
    )
    assert res.returncode == 0, res.stdout + res.stderr
    restored_bin = tmp_path / "mount/usr/local/bin/llama-server"
    restored_lic = tmp_path / "mount/usr/local/share/licenses/llama.cpp/LICENSE"
    assert restored_bin.read_bytes() == b"\x7fELFfake-arm64"
    assert restored_lic.read_text(encoding="utf-8") == "MIT\n"
    assert stat.S_IMODE(restored_bin.stat().st_mode) == 0o755
    assert stat.S_IMODE(restored_lic.stat().st_mode) == 0o644
    assert (tmp_path / f"cache/llama-runtime/prebuilt/{key}/SHA256SUMS").is_file()


def test_tampered_cache_invalidates_and_returns_nonzero(tmp_path):
    src_bin = tmp_path / "whisper-cli"
    src_bin.write_bytes(b"original")
    key = "b" * 64
    assert (
        _run_cache(
            tmp_path,
            f'voice_runtime_cache_store "whisper-runtime" "{key}" "whisper-cli:{src_bin}"',
        ).returncode
        == 0
    )
    entry = tmp_path / f"cache/whisper-runtime/prebuilt/{key}"
    (entry / "whisper-cli").write_bytes(b"corrupted")
    res = _run_cache(
        tmp_path,
        f'voice_runtime_cache_restore "whisper-runtime" "{key}" '
        '"whisper-cli:usr/local/bin/whisper-cli:755"',
    )
    assert res.returncode != 0
    assert "checksum mismatch" in res.stdout
    assert not entry.exists()


def test_rebuild_env_forces_cache_miss(tmp_path):
    src_bin = tmp_path / "piper"
    src_bin.write_bytes(b"piper-bin")
    key = "c" * 64
    assert (
        _run_cache(
            tmp_path,
            f'voice_runtime_cache_store "piper-runtime" "{key}" "piper:{src_bin}"',
        ).returncode
        == 0
    )
    res = _run_cache(
        tmp_path,
        f'voice_runtime_cache_restore "piper-runtime" "{key}" '
        '"piper:usr/local/bin/piper:755"',
        extra_env={"GADNET_REBUILD_VOICE_RUNTIMES": "1"},
    )
    assert res.returncode != 0
    assert "rebuilding piper-runtime" in res.stdout


def test_store_prunes_to_two_entries_and_mirrors_to_main_checkout(tmp_path):
    src_bin = tmp_path / "piper"
    src_bin.write_bytes(b"bin")
    main_checkout = tmp_path / "main-checkout"
    main_checkout.mkdir()
    for idx, key in enumerate(("1" * 64, "2" * 64, "3" * 64)):
        res = _run_cache(
            tmp_path,
            f'voice_runtime_cache_store "piper-runtime" "{key}" "piper:{src_bin}"',
            extra_env={"GADNET_MAIN_CHECKOUT": str(main_checkout)},
        )
        assert res.returncode == 0, res.stdout + res.stderr
        if idx < 2:
            time.sleep(0.05)
    local_entries = sorted(
        p.name for p in (tmp_path / "cache/piper-runtime/prebuilt").iterdir()
    )
    main_entries = sorted(
        p.name
        for p in (
            main_checkout / "scripts/deployment/.cache/piper-runtime/prebuilt"
        ).iterdir()
    )
    assert local_entries == ["2" * 64, "3" * 64]
    assert main_entries == ["2" * 64, "3" * 64]


def test_voice_runtime_chroot_rejects_relative_paths(tmp_path):
    script = "\n".join(
        [
            "set -euo pipefail",
            'warn(){ echo "WARN $*"; }',
            f"MOUNT_DIR='{tmp_path}'",
            f"source '{CACHE_LIB}'",
            "voice_runtime_chroot apk info -v",
        ]
    )
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert res.returncode != 0
    assert "absolute binary path" in res.stdout


def test_voice_runtime_scripts_always_use_absolute_chroot_paths():
    build_lib = ROOT / "image" / "build-lib"
    call_re = re.compile(
        r"(?:^\s*|[;&|(]\s*|!\s+|\bif\s+|\bthen\s+|\belse\s+)voice_runtime_chroot\s+([^\s;|&)]+)"
    )
    for name in (
        "voice-runtime-cache.sh",
        "llama-runtime.sh",
        "piper-runtime.sh",
        "whisper-runtime.sh",
    ):
        for line in (build_lib / name).read_text(encoding="utf-8").splitlines():
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            for match in call_re.finditer(line):
                arg = match.group(1).strip("\"'")
                assert arg.startswith("/") or arg.startswith(
                    "$@"
                ), f"{name}: voice_runtime_chroot called with non-absolute path {arg!r}"
