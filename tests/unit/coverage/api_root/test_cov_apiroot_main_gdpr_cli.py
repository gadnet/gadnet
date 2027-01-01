from __future__ import annotations

import json
import types

import pytest
from _cov_api_root_helpers import import_main

from api.infrastructure.gdpr import dsar


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    return import_main(tmp_path_factory.mktemp("main_import"))


@pytest.fixture
def fake_dsar(monkeypatch):
    st = types.SimpleNamespace(
        resolve_kwargs=None, audits=[], erase_modes=[], resolve_exc=None, complete=True
    )
    subject = dsar.Subject(username="alice", keys={"user:alice"})

    async def _resolve(**kw):
        st.resolve_kwargs = kw
        if st.resolve_exc:
            raise st.resolve_exc
        return subject

    async def _export(subj):
        assert subj is subject
        return {"records": [{"k": 1}, {"k": 2}], "integrity": {"hmac_sha256": "abc123"}}

    async def _erase(subj, *, mode):
        st.erase_modes.append(mode)
        return {
            "mode": mode.value,
            "deleted": ["user:alice"],
            "pseudonymized": [],
            "failed": {},
            "complete": st.complete,
        }

    async def _audit(event, detail):
        st.audits.append((event, detail))
        return "id"

    monkeypatch.setattr(dsar, "resolve_subject", _resolve)
    monkeypatch.setattr(dsar, "export_subject", _export)
    monkeypatch.setattr(dsar, "erase_subject", _erase)
    monkeypatch.setattr(dsar, "record_audit", _audit)
    return st


def test_export_writes_signed_json_and_audits(m, fake_dsar, tmp_path, capsys):
    out = tmp_path / "export.json"

    rc = m._gdpr_cli(["export", "--user", "alice", "--output", str(out)])

    assert rc == 0
    assert (
        json.loads(out.read_text(encoding="utf-8"))["integrity"]["hmac_sha256"]
        == "abc123"
    )
    assert fake_dsar.resolve_kwargs == {
        "mac": None,
        "device_uuid": None,
        "username": "alice",
        "email": None,
        "cert_serial": None,
    }
    ((event, detail),) = fake_dsar.audits
    assert event == "dsar.export.executed"
    assert detail["records"] == 2 and detail["source"] == "cli"
    assert "Exported 2 records for alice" in capsys.readouterr().out


def test_erase_requires_yes(m, fake_dsar, capsys):
    rc = m._gdpr_cli(["erase", "--mac", "aa:bb:cc:dd:ee:ff"])
    assert rc == 3
    assert fake_dsar.erase_modes == []
    assert fake_dsar.audits == []
    assert "Refusing to erase" in capsys.readouterr().err


@pytest.mark.parametrize("mode", ["delete", "pseudonymize"])
def test_erase_with_yes_runs_and_audits(m, fake_dsar, capsys, mode):
    rc = m._gdpr_cli(["erase", "--email", "a@b.c", "--mode", mode, "--yes"])
    assert rc == 0
    assert fake_dsar.erase_modes == [dsar.EraseMode(mode)]
    ((event, detail),) = fake_dsar.audits
    assert event == "dsar.erase.executed"
    assert detail["mode"] == mode and detail["deleted"] == 1
    assert f"Erase mode={mode}" in capsys.readouterr().out


def test_erase_returns_nonzero_for_partial_manifest(m, fake_dsar):
    fake_dsar.complete = False
    assert m._gdpr_cli(["erase", "--user", "alice", "--yes"]) == 4
    assert fake_dsar.audits[0][1]["complete"] is False


def test_storage_error_prevents_erasure(m, fake_dsar, capsys):
    from api.core.exceptions import StorageError

    fake_dsar.resolve_exc = StorageError("store unavailable")
    assert m._gdpr_cli(["erase", "--user", "alice", "--yes"]) == 5
    assert fake_dsar.erase_modes == []
    assert fake_dsar.audits == []
    assert "storage reads could not be confirmed" in capsys.readouterr().err


def test_unresolvable_subject_returns_2(m, fake_dsar, capsys):
    fake_dsar.resolve_exc = dsar.DSARError("no such subject")
    rc = m._gdpr_cli(["export", "--cert-serial", "01", "-o", "x.json"])
    assert rc == 2
    assert fake_dsar.audits == []
    assert "DSAR error: no such subject" in capsys.readouterr().err


def test_missing_subcommand_is_usage_error(m):
    with pytest.raises(SystemExit) as info:
        m._gdpr_cli([])
    assert info.value.code == 2
