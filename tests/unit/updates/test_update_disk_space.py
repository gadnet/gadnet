from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple
from unittest.mock import AsyncMock, patch

import pytest

from api.onboarding import client_apps
from api.updates import applier, checker, disk_space, state
from api.updates.manifest import (
    SIG_SUFFIX,
    UpdateClient,
    UpdateFetchError,
    UpdateSpaceError,
)
from api.updates.models import ClientApp, Release, ReleaseArtifact, UpdatePhase

BASE = "https://updates.example.invalid/v1/manifest.json"
MB = 1024 * 1024


class _Usage(NamedTuple):
    total: int
    used: int
    free: int


def _disk(free: int):
    return patch.object(
        disk_space.shutil, "disk_usage", return_value=_Usage(10**12, 0, free)
    )


def test_refuses_when_the_artifact_would_eat_into_the_reserve(tmp_path: Path) -> None:
    with _disk(300 * MB):
        with pytest.raises(UpdateSpaceError, match="not enough free space") as info:
            disk_space.check_free_space(
                tmp_path, 100 * MB, label="bundle", reserve=256 * MB
            )
    assert info.value.need_bytes == 100 * MB
    assert info.value.free_bytes == 300 * MB
    assert isinstance(info.value, UpdateFetchError)


def test_allows_when_the_artifact_fits_above_the_reserve(tmp_path: Path) -> None:
    with _disk(400 * MB):
        disk_space.check_free_space(tmp_path, 100 * MB, label="b", reserve=256 * MB)


def test_measures_the_nearest_existing_directory(tmp_path: Path) -> None:
    target = tmp_path / "not" / "yet" / "there"
    with _disk(10**12) as usage:
        disk_space.check_free_space(target, 1, label="b", reserve=0)
    assert Path(usage.call_args.args[0]) == tmp_path


def test_an_unmeasurable_filesystem_is_not_a_refusal(tmp_path: Path) -> None:
    with patch.object(disk_space.shutil, "disk_usage", side_effect=OSError("nope")):
        disk_space.check_free_space(tmp_path, 10**15, label="b", reserve=0)


def test_reserve_comes_from_system_conf() -> None:
    cfg = SimpleNamespace(updates=SimpleNamespace(MIN_FREE_MB=7))
    with patch("api.core.config.get_config", return_value=cfg):
        assert disk_space.reserve_bytes() == 7 * MB


def test_download_balance_keeps_the_reserve_deficit(tmp_path: Path) -> None:
    with _disk(20 * MB), patch.object(
        disk_space, "reserve_bytes", return_value=30 * MB
    ):
        assert disk_space.download_space_balance(tmp_path / "bundle") == -10 * MB


class _Session:
    def __init__(self, routes: dict[str, bytes]) -> None:
        self.routes = routes
        self.requested: list[str] = []

    def get(self, url: str, **_kwargs: object):
        self.requested.append(url)
        body = self.routes.get(url)
        return _Response(200 if body is not None else 404, body or b"")

    async def close(self) -> None:
        return None


class _Content:
    def __init__(self, body: bytes) -> None:
        self._body = body

    async def iter_chunked(self, size: int):
        for i in range(0, len(self._body), 4):
            yield self._body[i : i + 4]


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self.reason = "stub"
        self.headers: dict = {}
        self.content = _Content(body)

    async def __aenter__(self) -> _Response:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        return None


def _client(session: _Session, tmp_path: Path) -> UpdateClient:
    key = tmp_path / "pub.pem"
    key.write_text("stub", encoding="utf-8")
    return UpdateClient(manifest_url=BASE, pubkey_path=key, session=session)


def _release(payload: bytes, size: int | None = None) -> Release:
    return Release(
        version="2.0.1",
        released="2026-10-13",
        kind="security",
        artifact=ReleaseArtifact(
            path="artifacts/x.tar.gz",
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload) if size is None else size,
        ),
    )


URL = "https://updates.example.invalid/v1/artifacts/x.tar.gz"


@pytest.mark.asyncio
async def test_a_full_card_is_refused_before_a_single_request(tmp_path: Path) -> None:
    payload = b"payload-bytes"
    session = _Session({URL: payload, URL + SIG_SUFFIX: b"sig"})
    destination = tmp_path / "bundle" / "api-2.0.1.tar.gz"

    async with _client(session, tmp_path) as client:
        with _disk(1 * MB), patch.object(disk_space, "reserve_bytes", return_value=MB):
            with pytest.raises(UpdateSpaceError):
                await client.download_bundle(_release(payload), destination)

    assert session.requested == [], "nothing may be fetched for a bundle with no room"
    assert not destination.parent.exists() or not list(destination.parent.iterdir())


@pytest.mark.asyncio
async def test_a_bundle_over_the_hard_limit_is_refused_up_front(tmp_path: Path) -> None:
    from api.updates.manifest import MAX_BUNDLE_BYTES, UpdateVerificationError

    session = _Session({})
    async with _client(session, tmp_path) as client:
        with pytest.raises(UpdateVerificationError, match="byte limit"):
            await client.download_bundle(
                _release(b"x", size=MAX_BUNDLE_BYTES + 1), tmp_path / "b.tar.gz"
            )
    assert session.requested == []


@pytest.mark.asyncio
async def test_more_bytes_than_the_manifest_declared_are_cut_off(
    tmp_path: Path,
) -> None:
    declared = b"short"
    session = _Session({URL: declared + b"-and-much-more", URL + SIG_SUFFIX: b"sig"})
    destination = tmp_path / "bundle" / "api-2.0.1.tar.gz"

    async with _client(session, tmp_path) as client:
        with (
            _disk(10**12),
            patch.object(disk_space, "reserve_bytes", return_value=0),
            patch(
                "api.updates.manifest.verify_slhdsa_file",
                AsyncMock(return_value=True),
            ),
        ):
            with pytest.raises(UpdateFetchError, match="limit mid-stream"):
                await client.download_bundle(_release(declared), destination)

    assert not list(destination.parent.glob("*.part"))
    assert not destination.exists()


@pytest.mark.asyncio
async def test_an_installer_with_no_room_is_not_fetched(tmp_path: Path) -> None:
    payload = b"apk-bytes"
    app = ClientApp.model_validate(
        {
            "platform": "android",
            "version": "1.2.0",
            "path": "apps/android/gb-1.2.0.apk",
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
            "signer_fingerprint": "AB:" * 31 + "AB",
        }
    )
    session = _Session(
        {"https://updates.example.invalid/v1/apps/android/gb-1.2.0.apk": payload}
    )
    async with _client(session, tmp_path) as client:
        with _disk(0), patch.object(disk_space, "reserve_bytes", return_value=MB):
            with pytest.raises(UpdateSpaceError):
                await client.download_client_app(
                    app, tmp_path / "android" / "gb.apk", 10 * MB
                )
    assert session.requested == []


class _StageClient:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.calls = 0

    async def download_bundle(self, release: Release, destination: Path) -> Path:
        self.calls += 1
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(self.payload)
        Path(str(destination) + SIG_SUFFIX).write_bytes(b"sig")
        return destination


def test_a_verified_bundle_is_not_downloaded_again(tmp_path: Path) -> None:
    payload = b"bundle-2.0.1"
    decision = SimpleNamespace(release=_release(payload))
    client = _StageClient(payload)

    asyncio.run(checker._stage_bundle(client, decision, str(tmp_path)))
    asyncio.run(checker._stage_bundle(client, decision, str(tmp_path)))

    assert client.calls == 1
    assert applier.is_verified(tmp_path, "2.0.1")


def test_a_bundle_whose_bytes_changed_is_downloaded_again(tmp_path: Path) -> None:
    payload = b"bundle-2.0.1"
    decision = SimpleNamespace(release=_release(payload))
    client = _StageClient(payload)
    asyncio.run(checker._stage_bundle(client, decision, str(tmp_path)))
    applier.bundle_path(tmp_path, "2.0.1").write_bytes(b"tampered")

    asyncio.run(checker._stage_bundle(client, decision, str(tmp_path)))

    assert client.calls == 2
    assert applier.is_verified(tmp_path, "2.0.1")


def test_a_staged_bundle_without_its_signature_is_repaired(tmp_path: Path) -> None:
    payload = b"bundle-2.0.1"
    decision = SimpleNamespace(release=_release(payload))
    client = _StageClient(payload)
    asyncio.run(checker._stage_bundle(client, decision, str(tmp_path)))
    bundle = applier.bundle_path(tmp_path, "2.0.1")
    signature = bundle.with_name(bundle.name + SIG_SUFFIX)
    signature.unlink()

    asyncio.run(checker._stage_bundle(client, decision, str(tmp_path)))

    assert client.calls == 2
    assert signature.is_file()


@pytest.mark.asyncio
async def test_starting_an_apply_during_download_keeps_the_existing_offer(
    tmp_path: Path,
) -> None:
    initial = state.UpdateState(available_version="2.0.1", target_version="2.0.1")
    state.save(tmp_path, initial)
    bundle = applier.bundle_path(tmp_path, "2.0.1")
    bundle.parent.mkdir(parents=True)
    bundle.write_bytes(b"offered")
    signature = bundle.with_name(bundle.name + SIG_SUFFIX)
    signature.write_bytes(b"old signature")
    digest = hashlib.sha256(b"offered").hexdigest()
    applier.mark_verified(tmp_path, "2.0.1", digest)
    replacement = _release(b"replacement").model_copy(update={"version": "2.0.2"})

    class _ApplyDuringDownload(_StageClient):
        async def download_bundle(self, release, destination):
            assert bundle.read_bytes() == b"offered"
            state.set_phase(tmp_path, UpdatePhase.APPLYING_SWAP)
            return await super().download_bundle(release, destination)

    client = _ApplyDuringDownload(b"replacement")
    with pytest.raises(checker._CheckSuperseded, match="applying_swap"):
        await checker._stage_bundle(
            client, SimpleNamespace(release=replacement), str(tmp_path), initial=initial
        )

    assert client.calls == 1
    assert applier.is_verified(tmp_path, "2.0.1")
    assert signature.read_bytes() == b"old signature"
    assert not applier.bundle_path(tmp_path, "2.0.2").exists()
    assert not list(bundle.parent.glob(".pending-*"))


def test_superseded_bundles_go_before_the_new_download(tmp_path: Path) -> None:
    bundles = applier.bundle_dir(tmp_path)
    bundles.mkdir(parents=True)
    (bundles / "api-2.0.0.tar.gz").write_bytes(b"old")
    (bundles / "api-2.0.1.tar.gz.part").write_bytes(b"half")
    seen: list[list[str]] = []

    class _Client(_StageClient):
        async def download_bundle(self, release, destination):
            seen.append(sorted(p.name for p in bundles.iterdir()))
            return await super().download_bundle(release, destination)

    payload = b"bundle-2.0.1"
    asyncio.run(
        checker._stage_bundle(
            _Client(payload), SimpleNamespace(release=_release(payload)), str(tmp_path)
        )
    )

    assert seen == [[]]


def test_prune_without_a_version_empties_the_bundle_directory(tmp_path: Path) -> None:
    bundles = applier.bundle_dir(tmp_path)
    bundles.mkdir(parents=True)
    for name in ("api-2.0.1.tar.gz", "api-2.0.1.tar.gz" + SIG_SUFFIX):
        (bundles / name).write_bytes(b"x")
    applier.mark_verified(tmp_path, "2.0.1", "a" * 64)

    removed = applier.prune_bundles(tmp_path, None)

    assert len(removed) == 3
    assert list(bundles.iterdir()) == []


def test_installer_directories_the_index_does_not_name_are_removed(
    tmp_path: Path,
) -> None:
    keep = {"sha256": "a" * 64}
    (tmp_path / "android" / ("a" * 16)).mkdir(parents=True)
    (tmp_path / "android" / ("b" * 16)).mkdir(parents=True)
    (tmp_path / "windows" / ("c" * 16)).mkdir(parents=True)

    client_apps._prune_unindexed(tmp_path, {"android": [keep]})

    assert sorted(p.name for p in (tmp_path / "android").iterdir()) == ["a" * 16]
    assert not (tmp_path / "windows").exists()


def test_an_unreadable_index_never_deletes_the_installers(tmp_path: Path) -> None:
    (tmp_path / "android" / ("a" * 16)).mkdir(parents=True)

    client_apps._prune_unindexed(tmp_path, {})

    assert (tmp_path / "android" / ("a" * 16)).is_dir()


@pytest.mark.asyncio
@pytest.mark.parametrize("state_saved", [True, False])
async def test_a_check_with_nothing_on_offer_removes_the_installed_bundle(
    tmp_path: Path, monkeypatch, state_saved: bool
) -> None:
    from datetime import UTC, datetime

    from tests.unit.updates.test_manifest_freshness import (
        INSTALLED,
        _install,
        _manifest,
    )

    _install(monkeypatch, tmp_path, manifest=_manifest(datetime.now(UTC), [INSTALLED]))
    bundles = applier.bundle_dir(tmp_path)
    bundles.mkdir(parents=True)
    previous = bundles / "api-0.1.0.tar.gz"
    previous.write_bytes(b"installed")
    if not state_saved:
        monkeypatch.setattr(state, "save", lambda *_args: False)

    await checker.run_update_check(triggered_by="test")

    assert previous.exists() is not state_saved
