import gzip
import importlib.util
import io
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "scripts" / "tools"


@pytest.fixture(scope="module")
def tool():
    path = TOOLS / "scan_release_image.py"
    spec = importlib.util.spec_from_file_location("scan_release_image", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    before = list(sys.path)
    spec.loader.exec_module(module)
    sys.path[:] = before
    return module


def test_raw_pass_reports_a_value_on_a_chunk_border_once(tool, monkeypatch) -> None:
    monkeypatch.setattr(tool, "CHUNK", 64)
    monkeypatch.setattr(tool, "OVERLAP", 32)
    value = b"02:00:5e:00:53:07"
    image = bytearray(400)
    image[56 : 56 + len(value)] = value
    image[200 : 200 + len(value)] = value.upper()
    found = tool.scan_raw(io.BytesIO(image), [value])
    assert found == [
        "raw image, byte 56: private value no. 1",
        "raw image, byte 200: private value no. 1",
    ]


def test_unpacked_copy_is_identical(tool, monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(tool, "CHUNK", 64)
    image = b"a" * 64 + b"\0" * 128 + b"b" * 10 + b"\0" * 118
    tool.unpack(io.BytesIO(image), tmp_path / "copy")
    assert (tmp_path / "copy").read_bytes() == image


@pytest.mark.parametrize(
    "name",
    [
        "etc/ssh/ssh_host_ed25519_key",
        "etc/gadnet/ca/.keypass",
        "etc/gadnet/config.env",
        "gadnet.apkovl.tar.gz",
        "opt/gadnet/config/.setup-complete",
        "etc/ssh/gadnet/authorized_keys/admin",
        "root/.ash_history",
    ],
)
def test_files_of_one_router_are_refused(tool, name) -> None:
    assert tool.ROUTER_ONLY.search(name)


@pytest.mark.parametrize(
    "name", ["etc/ssh/ssh_config", "opt/gadnet/config/system.conf", "usr/bin/env"]
)
def test_ordinary_files_pass(tool, name) -> None:
    assert not tool.ROUTER_ONLY.search(name)


def test_tree_pass(tool, tmp_path) -> None:
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "machine-id").write_text("0" * 32)
    (etc / "a.gz").write_bytes(gzip.compress(b"by ANN@example.org"))
    found = tool.scan_tree(tmp_path, [b"ann@example.org"])
    assert sorted(found) == [
        "etc/a.gz!: private value no. 1",
        "etc/machine-id: belongs to one router",
    ]


def test_every_secret_the_regex_knows_passes_the_quick_look(tool) -> None:
    samples = [
        b"-----BEGIN RSA " + b"PRIVATE KEY-----\n" + b"A" * 64,
        b"gh" + b"s_" + b"a" * 36,
        b"github" + b"_pat_" + b"a" * 60,
        b"AK" + b"IA" + b"A" * 16,
        b"AI" + b"za" + b"a" * 35,
        b"sk-" + b"ant-" + b"a" * 30,
        b"sk_" + b"live_" + b"a" * 20,
        b"ts" + b"key-auth-" + b"a" * 20,
        b"xo" + b"xb-" + b"a" * 24,
        b"gl" + b"pat-" + b"a" * 20,
    ]
    for sample in samples:
        assert len(tool.scan_raw(io.BytesIO(b" " + sample + b" "), [])) == 1


@pytest.mark.parametrize(
    "text", [b"0200.5E00.5307", b"02005e005307", b"02-00-5e-00-53-07"]
)
def test_raw_pass_knows_every_spelling_of_a_mac(tool, text) -> None:
    assert tool.scan_raw(io.BytesIO(b"x " + text), [b"02:00:5e:00:53:07"])


def test_raw_pass_knows_both_slashes(tool) -> None:
    assert tool.scan_raw(io.BytesIO(b"c:/users/ann/x"), [b"C:\\Users\\Ann"])


def test_only_the_self_test_keys_of_gnutls_are_let_through(tool, tmp_path) -> None:
    def key(letter: bytes) -> bytes:
        return b"-----BEGIN " + b"PRIVATE KEY-----\n" + letter * 64 + b"\n"

    library = tmp_path / "usr" / "lib" / "libgnutls.so.30"
    library.parent.mkdir(parents=True)
    library.write_bytes(b"\x7fELF" + key(b"A"))
    published = tool.published_keys(tmp_path)
    assert tool.scan_tree(tmp_path, [], published) == []
    assert tool.scan_raw(io.BytesIO(key(b"A")), [], published) == []
    assert tool.scan_raw(io.BytesIO(key(b"B")), [], published)
