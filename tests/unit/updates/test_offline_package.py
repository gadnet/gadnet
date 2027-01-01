from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import tarfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient  # noqa: TC002
from tests.unit.updates.test_updates_routes import client  # noqa: F401

from api.admin.routes import updates as updates_module
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.updates import offline, state
from api.updates.manifest import FetchedDocument
from api.updates.models import Manifest, UpdatePhase
from api.updates.state import UpdateState

IMAGE = b"\x1f\x8b" + os.urandom(70_000)
BMAP = b"<bmap/>"
TOOLS = {
    "windows-amd64": b"MZ windows program",
    "linux-amd64": b"\x7fELF linux program",
    "macos-arm64": b"\xcf\xfa macos program",
}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _manifest_doc() -> bytes:
    tools = [
        {
            "name": "card-updater",
            "version": "0.1.52",
            "platform": p,
            "path": f"tools/card-updater/0.1.52/gadnet-card-updater-{p}"
            + (".exe" if p.startswith("windows") else ""),
            "sha256": _sha(b),
            "size": len(b),
        }
        for p, b in TOOLS.items()
    ]
    return json.dumps(
        {
            "schema": 1,
            "generated": "2026-10-19T00:00:00Z",
            "channel": "stable",
            "releases": [
                {
                    "version": "0.1.51",
                    "released": "2026-10-19",
                    "kind": "security",
                    "artifact": {
                        "path": "bundles/b.tar.gz",
                        "sha256": "a" * 64,
                        "size": 1,
                    },
                    "image": {
                        "path": "images/gadnet-0.1.51.img.gz",
                        "sha256": _sha(IMAGE),
                        "size": len(IMAGE),
                        "bmap_path": "images/gadnet-0.1.51.bmap",
                        "bmap_sha256": _sha(BMAP),
                    },
                }
            ],
            "tools": tools,
        }
    ).encode()


def _offer() -> offline.OfflineOffer:
    m = Manifest.model_validate_json(_manifest_doc())
    return offline.offer_from_manifest(
        m.releases[0], m, "https://updates.example.invalid/v1/manifest.json"
    )


class _FakeClient:

    files: dict[str, bytes] = {}
    keyset_fails = False

    def __init__(self, **_kw) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a) -> None:
        return None

    async def fetch_manifest_document(self) -> FetchedDocument:
        return FetchedDocument(payload=_manifest_doc(), signature=b"SIG", url="u")

    async def fetch_keyset(self) -> FetchedDocument:
        if self.keyset_fails:
            raise RuntimeError("no key set")
        return FetchedDocument(payload=b'{"keys":[]}', signature=b"KSIG", url="k")

    async def download_artifact(
        self, path, sha256, size, destination, progress=None, *, exact_size=True
    ):
        data = self.files[path]
        if _sha(data) != sha256:
            raise RuntimeError("digest")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        if progress:
            progress(len(data))


@pytest.fixture
def fake_client(monkeypatch):
    from api.updates import keyset, manifest

    files = {
        "images/gadnet-0.1.51.img.gz": IMAGE,
        "images/gadnet-0.1.51.bmap": BMAP,
    }
    for p, b in TOOLS.items():
        files[
            f"tools/card-updater/0.1.52/gadnet-card-updater-{p}"
            + (".exe" if p.startswith("windows") else "")
        ] = b
    _FakeClient.files = files
    _FakeClient.keyset_fails = False
    monkeypatch.setattr(manifest, "UpdateClient", _FakeClient)
    monkeypatch.setattr(keyset, "load_store", lambda *a, **k: None)

    cfg = SimpleNamespace(
        updates=SimpleNamespace(
            MANIFEST_URL="https://updates.example.invalid/v1/manifest.json",
            PUBKEY_PATH="/nonexistent.pem",
            ALLOW_PRIVATE_MIRROR=False,
            DEVICE_CERT_PATH="/x",
            DEVICE_KEY_PATH="/y",
            KEYSET_DIR="/z",
            KEYSET_MAX_KEYS=4,
            KEYSET_FILENAME="keyset.json",
        )
    )

    monkeypatch.setattr("api.core.config.get_config", lambda: cfg)
    return _FakeClient


def _prepare(tmp_path: Path, offer=None) -> offline.OfflineOffer:
    offer = offer or _offer()
    asyncio.run(offline._prepare(tmp_path, offer))
    return offer


def _parse(blob: bytes) -> tuple[int, dict[str, bytes]]:
    assert blob[-8:] == b"GADNETPK"
    off = int.from_bytes(blob[-24:-16], "little")
    size = int.from_bytes(blob[-16:-8], "little")
    assert off + size + 24 == len(blob)
    with tarfile.open(
        fileobj=io.BytesIO(blob[off : off + size]), format=tarfile.USTAR_FORMAT
    ) as tf:
        return off, {m.name: tf.extractfile(m).read() for m in tf.getmembers()}


def test_prepare_downloads_everything_as_the_router(
    tmp_path: Path, fake_client
) -> None:
    offer = _prepare(tmp_path)
    st = offline.package_status(tmp_path, offer)
    assert st["state"] == "ready"
    assert st["platforms"] == ["windows-amd64", "macos-arm64", "linux-amd64"]
    d = offline.package_dir(tmp_path, "0.1.51")
    assert (d / "gadnet-0.1.51.img.gz").read_bytes() == IMAGE
    assert (d / "manifest.json.slhdsa.sig").read_bytes() == b"SIG"


@pytest.mark.parametrize(
    "question",
    ["Czy pakiet aktualizacji offline jest gotowy?", "Offline update package progress"],
)
def test_offline_package_questions_choose_the_read(question):
    assert (
        quick_plan_request(question, "admin").operation == "get_offline_update_package"
    )


async def test_assistant_reads_real_package_progress_and_then_ready(
    client, tmp_path, monkeypatch, fake_client
):
    offer = _offer()
    state.save(
        tmp_path,
        UpdateState(available_version=offer.version, requires_offline_update=True),
    )
    offline.save_offer(tmp_path, offer)
    monkeypatch.setattr(offline, "_task", SimpleNamespace(done=lambda: False))
    monkeypatch.setattr(
        offline, "_progress", {"version": offer.version, "done": 1024, "total": 4096}
    )
    running = await read_status("get_offline_update_package", "pl")
    assert running.details["state"] == "preparing" and "25%" in running.message

    await offline._prepare(tmp_path, offer)
    monkeypatch.setattr(offline, "_task", None)
    finished = await read_status("get_offline_update_package", "en")
    assert finished.details["state"] == "ready"
    assert finished.details["platforms"] == [
        "windows-amd64",
        "macos-arm64",
        "linux-amd64",
    ]


def test_assistant_separates_missing_package_from_corrupt_state(client, tmp_path):
    offer = _offer()
    state.save(
        tmp_path,
        UpdateState(available_version=offer.version, requires_offline_update=True),
    )
    offline.save_offer(tmp_path, offer)
    assert (
        asyncio.run(read_status("get_offline_update_package", "en")).details["state"]
        == "none"
    )
    folder = offline.package_dir(tmp_path, offer.version)
    folder.mkdir(parents=True)
    (folder / offline.PACKAGE_STATE).write_text("private-error", encoding="utf-8")
    result = asyncio.run(read_status("get_offline_update_package", "en"))
    assert not result.success and "private-error" not in result.model_dump_json()
    assert client.get("/updates/offline/package").json()["state"] == "none"


def test_windows_download_is_one_file_with_the_package_appended(
    tmp_path: Path, fake_client
) -> None:
    offer = _prepare(tmp_path)
    dl = offline.package_download(tmp_path, offer, "windows-amd64")
    blob = b"".join(dl.chunks)
    assert dl.filename == "gadnet-update-0.1.51-windows-amd64.exe"
    assert dl.size == len(blob)
    prefix, members = _parse(blob)
    assert blob[:prefix] == TOOLS["windows-amd64"]
    assert members["gadnet-0.1.51.img.gz"] == IMAGE
    assert members["gadnet-0.1.51.bmap"] == BMAP
    assert members["manifest.json"] == _manifest_doc()
    assert members["keyset.json.slhdsa.sig"] == b"KSIG"
    info = json.loads(members["package.json"])
    assert info == {
        "schema": 1,
        "version": "0.1.51",
        "image": "gadnet-0.1.51.img.gz",
        "bmap": "gadnet-0.1.51.bmap",
        "manifest": "manifest.json",
        "keyset": "keyset.json",
    }
    if out := os.environ.get("GADNET_PY_PACKAGE_OUT"):
        Path(out).write_bytes(blob)


def test_macos_gets_the_program_and_the_package_apart(
    tmp_path: Path, fake_client
) -> None:
    offer = _prepare(tmp_path)
    prog = offline.package_download(tmp_path, offer, "macos-arm64")
    assert prog.filename == "gadnet-card-updater"
    assert b"".join(prog.chunks) == TOOLS["macos-arm64"]
    pkg = offline.package_download(tmp_path, offer, "package")
    blob = b"".join(pkg.chunks)
    assert pkg.filename == "gadnet-0.1.51.gadnet-package" and pkg.size == len(blob)
    prefix, members = _parse(blob)
    assert prefix == 0 and members["gadnet-0.1.51.img.gz"] == IMAGE


def test_without_a_key_set_the_package_still_works(tmp_path: Path, fake_client) -> None:
    fake_client.keyset_fails = True
    offer = _prepare(tmp_path)
    _, members = _parse(
        b"".join(offline.package_download(tmp_path, offer, "package").chunks)
    )
    assert "keyset.json" not in members
    assert json.loads(members["package.json"])["keyset"] == ""


def test_a_damaged_download_fails_the_preparation(tmp_path: Path, fake_client) -> None:
    fake_client.files["images/gadnet-0.1.51.img.gz"] = b"tampered"
    offer = _prepare(tmp_path)
    st = offline.package_status(tmp_path, offer)
    assert st["state"] == "failed" and "digest" in st["error"]
    with pytest.raises(FileNotFoundError):
        offline.package_download(tmp_path, offer, "windows-amd64")
    assert st["programs"] == ["windows-amd64", "macos-arm64", "linux-amd64"]
    prog = offline.program_download(tmp_path, offer, "windows-amd64")
    assert prog.filename == "gadnet-card-updater.exe"
    assert b"".join(prog.chunks) == TOOLS["windows-amd64"]


def test_a_damaged_program_is_never_offered(tmp_path: Path, fake_client) -> None:
    path = "tools/card-updater/0.1.52/gadnet-card-updater-linux-amd64"
    fake_client.files[path] = b"tampered"
    offer = _prepare(tmp_path)
    st = offline.package_status(tmp_path, offer)
    assert st["state"] == "failed" and "linux-amd64" not in st["programs"]
    with pytest.raises(FileNotFoundError):
        offline.program_download(tmp_path, offer, "linux-amd64")
    with pytest.raises(FileNotFoundError):
        offline.program_download(tmp_path, offer, "../../etc/passwd")


def test_unknown_platform_and_missing_build(tmp_path: Path, fake_client) -> None:
    offer = _prepare(tmp_path)
    with pytest.raises(FileNotFoundError):
        offline.package_download(tmp_path, offer, "../../etc/passwd")
    with pytest.raises(FileNotFoundError):
        offline.package_download(tmp_path, offer, "linux-arm64")


def test_an_interrupted_preparation_is_reported(tmp_path: Path) -> None:
    offer = _offer()
    offline._write_state(
        offline.package_dir(tmp_path, offer.version), {"state": "preparing"}
    )
    st = offline.package_status(tmp_path, offer)
    assert st["state"] == "failed" and "interrupted" in st["error"]


def test_clearing_the_offer_removes_packages(tmp_path: Path, fake_client) -> None:
    offer = _prepare(tmp_path)
    offline.save_offer(tmp_path, offer)
    offline.save_offer(tmp_path, None)
    assert not offline.package_dir(tmp_path, offer.version).exists()


@pytest.fixture
def pkg_client(
    client: TestClient, tmp_path: Path, monkeypatch, fake_client
) -> TestClient:  # noqa: F811
    monkeypatch.setattr(updates_module.audit_logger, "log_security_event", AsyncMock())
    state.save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.PENDING_APPROVAL.value,
            available_version="0.1.51",
            available_kind="security",
            requires_offline_update=True,
        ),
    )
    offline.save_offer(tmp_path, _offer())
    return client


def test_routes(pkg_client: TestClient, tmp_path: Path) -> None:
    assert pkg_client.get("/updates/offline/package").json()["state"] == "none"
    assert pkg_client.get("/updates/offline/package/windows-amd64").status_code == 404
    _prepare(tmp_path)
    assert pkg_client.get("/updates/offline/package").json()["state"] == "ready"
    r = pkg_client.get("/updates/offline/package/linux-amd64")
    assert r.status_code == 200
    assert (
        r.headers["content-disposition"]
        == 'attachment; filename="gadnet-update-0.1.51-linux-amd64"'
    )
    assert int(r.headers["content-length"]) == len(r.content)
    assert r.headers["content-encoding"] == "identity"
    prefix, members = _parse(r.content)
    assert (
        r.content[:prefix] == TOOLS["linux-amd64"]
        and members["gadnet-0.1.51.img.gz"] == IMAGE
    )
    alone = pkg_client.get("/updates/offline/program/linux-amd64")
    assert alone.status_code == 200 and alone.content == TOOLS["linux-amd64"]
    assert (
        alone.headers["content-disposition"]
        == 'attachment; filename="gadnet-card-updater"'
    )
    assert pkg_client.get("/updates/offline/program/linux-arm64").status_code == 404
