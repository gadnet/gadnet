from __future__ import annotations

import os

import pytest

from api.certificates import household_cert


class _Ctx:
    def __init__(self) -> None:
        self.loaded: list[tuple[str, str]] = []

    def load_cert_chain(self, cert: str, key: str) -> None:
        self.loaded.append((cert, key))


@pytest.fixture
def pair(tmp_path, monkeypatch):
    cert = tmp_path / "household.pem"
    key = tmp_path / "household.key"
    cert.write_text("c", encoding="ascii")
    key.write_text("k", encoding="ascii")
    monkeypatch.setattr(
        household_cert, "household_tls_files", lambda: (str(cert), str(key))
    )
    monkeypatch.setattr(household_cert, "_live_contexts", [])
    monkeypatch.setattr(household_cert, "_loaded_mtime", [])
    return cert


def test_unchanged_file_reloads_nothing(pair):
    ctx = _Ctx()
    household_cert.register_household_context(ctx)
    assert household_cert.reload_household_tls_if_changed() == 0
    assert ctx.loaded == []


def test_new_file_reaches_every_registered_context(pair):
    first, second = _Ctx(), _Ctx()
    household_cert.register_household_context(first)
    household_cert.register_household_context(second)
    household_cert.register_household_context(first)
    stat = os.stat(pair)
    os.utime(pair, (stat.st_atime, stat.st_mtime + 60))
    assert household_cert.reload_household_tls_if_changed() == 2
    assert len(first.loaded) == 1 and len(second.loaded) == 1
    assert household_cert.reload_household_tls_if_changed() == 0


def test_failed_reload_keeps_the_old_pair_and_retries(pair):
    class _Broken(_Ctx):
        def load_cert_chain(self, cert: str, key: str) -> None:
            raise OSError("key does not match")

    household_cert.register_household_context(_Broken())
    stat = os.stat(pair)
    os.utime(pair, (stat.st_atime, stat.st_mtime + 60))
    assert household_cert.reload_household_tls_if_changed() == 0
    assert household_cert._loaded_mtime[0] != os.path.getmtime(pair)


@pytest.mark.asyncio
async def test_renewal_job_persists_and_reloads(pair, monkeypatch):
    monkeypatch.setattr(household_cert, "IS_WINDOWS", False)
    monkeypatch.setattr(household_cert, "IS_DEVELOPMENT", False)

    async def issued() -> str:
        return "issued"

    commits: list[str] = []
    reloads: list[int] = []
    monkeypatch.setattr(household_cert, "ensure_household_server_certificate", issued)
    monkeypatch.setattr(
        household_cert,
        "reload_household_tls_if_changed",
        lambda: reloads.append(1) or 1,
    )
    from api.infrastructure.system import lbu_debounce

    monkeypatch.setattr(
        lbu_debounce,
        "schedule_lbu_commit_debounced",
        lambda reason="": commits.append(reason),
    )
    assert await household_cert.renew_household_certificate_job() == "issued"
    assert commits == ["household certificate renewed"]
    assert reloads == [1]
