from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from api.updates import applier, checker
from api.updates.models import Release
from api.updates.state import UpdateState

LOCK = "a" * 64


def _release(packages: list[str]) -> Release:
    return Release.model_validate(
        {
            "version": "2.0.1",
            "released": "2026-12-20",
            "kind": "security",
            "artifact": {"path": "bundles/a.tar.gz", "sha256": "b" * 64, "size": 1},
            "requirements_sha256": LOCK,
            "system": {
                "path": "system/s.tar.gz",
                "sha256": "c" * 64,
                "size": 7,
                "schema_version": 1,
                "python": "3.14",
                "arch": "aarch64",
                "packages": packages,
            },
        }
    )


def _apk(monkeypatch: pytest.MonkeyPatch, satisfied: str) -> None:
    async def _exec(*_argv, **_kw):
        async def communicate():
            return satisfied.encode(), None

        return SimpleNamespace(communicate=communicate)

    monkeypatch.setattr(checker.asyncio, "create_subprocess_exec", _exec)


@pytest.mark.asyncio
async def test_only_a_router_that_lacks_something_downloads(monkeypatch) -> None:
    release = _release(["curl>=8", "nmap>=7"])
    _apk(monkeypatch, "curl\nnmap\n")
    assert await checker._needs_system_payload(release, LOCK) is False
    assert await checker._needs_system_payload(release, "d" * 64) is True
    _apk(monkeypatch, "curl\n")
    assert await checker._needs_system_payload(release, LOCK) is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("installed", "download"),
    [
        ({"curl": 8, "openssh": 2}, False),
        ({"curl": 8, "openssh": 1}, True),
        ({"curl": 8}, False),
        ({"openssh": 2}, True),
    ],
)
async def test_an_upgrade_counts_only_for_an_installed_package(
    monkeypatch, installed: dict[str, int], download: bool
) -> None:
    async def _exec(_apk, _info, _e, *specs, **_kw):
        met = []
        for spec in specs:
            name, _, floor = spec.partition(">=")
            if installed.get(name, -1) >= int(floor or 0):
                met.append(name)

        async def communicate():
            return "\n".join(met).encode(), None

        return SimpleNamespace(communicate=communicate)

    monkeypatch.setattr(checker.asyncio, "create_subprocess_exec", _exec)
    release = _release(["curl>=8", "~openssh>=2", "~-e>=1"])
    assert await checker._needs_system_payload(release, LOCK) is download


@pytest.mark.asyncio
async def test_the_payload_is_staged_once_and_kept_with_its_bundle(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(applier, "APPLY_LOCK_PATH", str(tmp_path / "no-lock"))
    body = b"payload"
    release = _release([])
    assert release.system is not None
    release.system.sha256 = checker.applier.hashlib.sha256(body).hexdigest()
    calls = []

    async def download(_path, _sha, _size, destination):
        calls.append(destination)
        destination.write_bytes(body)

    client = SimpleNamespace(download_artifact=download)
    for _ in range(2):
        size = await checker._stage_system(
            client, release, str(tmp_path), initial=UpdateState()
        )
        assert size == 7
    assert len(calls) == 1
    staged = applier.system_path(tmp_path, "2.0.1")
    assert staged.read_bytes() == body
    applier.prune_bundles(tmp_path, "2.0.1")
    assert staged.is_file()
    applier.prune_bundles(tmp_path, "2.0.2")
    assert not staged.exists()
