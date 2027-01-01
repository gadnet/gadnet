from __future__ import annotations

import importlib.util
import json
import tarfile
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "build_system_payload", Path("release/ota/build_system_payload.py")
)
assert _spec and _spec.loader
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

DB = """P:curl
V:8.23.0-r0
D:libcurl=8.23.0-r0 so:libc.musl-aarch64.so.1 !old

P:libcurl
V:8.23.0-r0
D:so:libz.so.1
p:so:libcurl.so.4=4.8.0

P:zlib
V:1.3-r0
p:so:libz.so.1=1.3

P:musl
V:1.2.6-r3
p:so:libc.musl-aarch64.so.1=1

P:busybox
V:1.37.0-r35

P:busybox-suid
V:1.37.0-r35
D:busybox=1.37.0-r35 so:libc.musl-aarch64.so.1

P:suid-extras
V:2-r0
D:busybox-suid=1.37.0-r35

P:linux-firmware-brcm
V:20260519-r0

P:redis
V:8.8.0-r0

P:openssh
V:10.3_p1-r2
D:so:libz.so.1 busybox>=1.28
"""


@pytest.fixture
def image(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    (root / "lib/apk/db").mkdir(parents=True)
    (root / "lib/apk/db/installed").write_text(DB)
    site = root / "opt/gadnet/venv/lib/python3.14/site-packages/pkg"
    (site / "__pycache__").mkdir(parents=True)
    (site / "a file.py").write_text("x = 1\n")
    (site / "__pycache__/a.pyc").write_bytes(b"no")
    (root / "opt/gadnet/venv/bin").mkdir()
    (root / "opt/gadnet/venv/bin/uvicorn").write_text("#!x\n")
    (root / "opt/gadnet/requirements.lock").write_bytes(b"lock\n")
    (tmp_path / "lock").write_bytes(b"lock\n")
    (tmp_path / "requires").write_text("curl>=8.0 # why\n~musl>=1\nabsent>=1\n")
    apks = tmp_path / "apks"
    apks.mkdir()
    for name in (
        "curl-8.23.0-r0",
        "libcurl-8.23.0-r0",
        "zlib-1.3-r0",
        "openssh-10.3_p1-r2",
    ):
        (apks / f"{name}.apk").write_text(name)
    (apks / "APKINDEX.tar.gz").write_text("index")
    return tmp_path


def _pack(image: Path, out: str = "out") -> dict:
    argv = ["pack", "--rootfs", image / "root", "--requires", image / "requires"]
    argv += ["--version", "1.2.3", "--lock", image / "lock"]
    argv += ["--apk-dir", image / "apks", "--output", image / out]
    assert tool.main([str(a) for a in argv]) == 0
    return json.loads((image / out / "gadnet-system-1.2.3.json").read_text())


def test_plan_is_the_whole_image_without_the_image_only_packages(
    image: Path, capsys
) -> None:
    tool.main(
        ["plan", "--rootfs", str(image / "root"), "--requires", str(image / "requires")]
    )
    assert capsys.readouterr().out.split() == [
        "curl=8.23.0-r0",
        "libcurl=8.23.0-r0",
        "openssh=10.3_p1-r2",
        "zlib=1.3-r0",
    ]


def test_payload_holds_the_image_files_and_no_bytecode(image: Path) -> None:
    info = _pack(image)
    assert info["python"] == "3.14"
    assert info["packages"] == [
        "curl>=8.23.0-r0",
        "~libcurl>=8.23.0-r0",
        "~openssh>=10.3_p1-r2",
        "~zlib>=1.3-r0",
    ]
    with tarfile.open(image / "out" / info["file"]) as tar:
        members = {m.name: m for m in tar.getmembers()}
    assert "system/venv/lib/python3.14/site-packages/pkg/a file.py" in members
    assert "system/apk/zlib-1.3-r0.apk" in members
    assert members["system/venv/bin/uvicorn"].mode == 0o755
    assert not any("__pycache__" in name for name in members)
    assert all(m.isreg() or m.isdir() for m in members.values())


def test_a_payload_no_router_would_accept_is_refused(image: Path, monkeypatch) -> None:
    monkeypatch.setattr(tool, "MAX_PAYLOAD_BYTES", 100)
    with pytest.raises(SystemExit, match="refuse more than 100"):
        _pack(image)
    assert not list((image / "out").iterdir())


def test_the_limit_is_the_one_routers_enforce() -> None:
    from api.updates.manifest import MAX_SYSTEM_BYTES

    assert tool.MAX_PAYLOAD_BYTES == MAX_SYSTEM_BYTES


def test_payload_is_reproducible(image: Path) -> None:
    assert _pack(image, "a") == _pack(image, "b")


def test_an_image_from_another_lock_is_refused(image: Path) -> None:
    (image / "lock").write_bytes(b"newer\n")
    with pytest.raises(SystemExit, match=r"another requirements\.lock"):
        _pack(image)


def test_a_missing_package_archive_is_refused(image: Path) -> None:
    (image / "apks/zlib-1.3-r0.apk").unlink()
    with pytest.raises(SystemExit, match="zlib"):
        _pack(image)
