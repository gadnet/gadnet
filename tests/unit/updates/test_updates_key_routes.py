from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from tests.unit.updates.test_keyset_models import slhdsa_spki

from api.admin.routes import updates as updates_module
from api.admin.voice.assistant_session import is_critical_request
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.auth.dependencies import (
    get_current_user_from_request,
    rate_limit_dependency,
    require_update_admin_proof,
    verify_csrf_token_state_changing,
)
from api.updates import keyset


@dataclass
class _Cfg:
    STAGING_DIR: str
    SBOM_PATH: str
    PUBKEY_PATH: str
    KEYSET_DIR: str
    ENABLED: bool = True
    CHANNEL: str = "stable"
    MANIFEST_URL: str = "https://updates.example.invalid/v1/manifest.json"
    AUTO_SECURITY: bool = True
    AUTO_FEATURE: bool = False
    AUTO_REBOOT: bool = True
    WINDOW_START: str = "03:10"
    WINDOW_END: str = "03:50"
    KEYSET_ENABLED: bool = True
    KEYSET_FILENAME: str = "keyset.json"
    KEYSET_MAX_KEYS: int = 4
    KEYSET_ALLOW_RESCUE: bool = True


@dataclass
class _Root:
    updates: _Cfg


class _User:
    username = "admin"


SPKI = slhdsa_spki(b"offered-key")
KID = "sha256:" + hashlib.sha256(SPKI).hexdigest()
FINGERPRINT = " ".join(KID.split(":", 1)[1][i : i + 4] for i in range(0, 64, 4))


def _keyset_bytes(sequence: int = 2) -> bytes:
    return json.dumps(
        {
            "schema": 1,
            "generated": datetime(2026, 9, 1, tzinfo=UTC).isoformat(),
            "sequence": sequence,
            "keys": [
                {
                    "id": KID,
                    "algorithm": "SLH-DSA-SHA2-128s",
                    "spki": base64.b64encode(SPKI).decode("ascii"),
                    "status": "current",
                }
            ],
        }
    ).encode("utf-8")


@pytest.fixture
def keyset_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "release-keys"
    directory.mkdir()
    return directory


@pytest.fixture
def anchor(tmp_path: Path) -> Path:
    path = tmp_path / "release-public-key-slhdsa.pem"
    path.write_bytes(keyset.pem_from_der(b"SPKI-anchor"))
    return path


@pytest.fixture
def client(tmp_path: Path, keyset_dir: Path, anchor: Path, monkeypatch) -> TestClient:
    sbom = tmp_path / "components.json"
    sbom.write_text(
        json.dumps({"version": "2.0.0", "generated": "", "components": []}),
        encoding="utf-8",
    )
    cfg = _Root(
        updates=_Cfg(
            STAGING_DIR=str(keyset_dir),
            SBOM_PATH=str(sbom),
            PUBKEY_PATH=str(anchor),
            KEYSET_DIR=str(keyset_dir),
        )
    )
    monkeypatch.setattr(updates_module, "get_config", lambda: cfg)

    app = FastAPI()
    app.include_router(updates_module.updates_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: _User()
    app.dependency_overrides[require_update_admin_proof] = lambda: _User()
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    app.dependency_overrides[rate_limit_dependency] = lambda: True
    return TestClient(app)


def _offer(keyset_dir: Path) -> None:
    import asyncio

    parsed, error = keyset.parse_keyset(_keyset_bytes())
    assert not error, error
    asyncio.run(
        keyset.save_pending_offer(
            keyset_dir,
            _keyset_bytes(),
            b"signature-bytes",
            "https://updates.example.invalid/v1/keyset.json",
            parsed,
        )
    )


def test_with_no_offer_the_rescue_path_is_invisible(client: TestClient) -> None:
    body = client.get("/updates/keys").json()
    assert body["pending"] is None
    assert body["source"] == "anchor"
    assert body["sequence"] == 0
    assert len(body["trusted"]) == 1
    assert body["trusted"][0]["is_anchor"] is True


@pytest.mark.parametrize(
    "question",
    [
        "Czy klucz podpisu aktualizacji czeka na weryfikację?",
        "Is a release signing key offer pending?",
    ],
)
def test_release_key_questions_choose_read_only_status(question):
    assert quick_plan_request(question, "admin").operation == "get_update_keys"
    assert not is_critical_request(question)


@pytest.mark.parametrize(
    "command",
    [
        "Zatwierdź klucz podpisu aktualizacji",
        "Show release signing key status and trust the release signing key",
    ],
)
def test_release_key_changes_stay_in_the_panel(command):
    assert is_critical_request(command)


def test_assistant_distinguishes_trusted_pending_and_unreadable_keys(
    client, keyset_dir
):
    initial = asyncio.run(read_status("get_update_keys", "pl"))
    assert initial.details["pending_offer"] is None
    assert initial.details["trusted_count"] == 1
    _offer(keyset_dir)
    present = asyncio.run(read_status("get_update_keys", "en"))
    assert present.details["pending_offer"]["sequence"] == 2
    assert present.details["pending_offer"]["key_count"] == 1
    assert (
        present.details["trusted_fingerprints"]
        == initial.details["trusted_fingerprints"]
    )
    assert FINGERPRINT not in present.model_dump_json()
    assert "updates.example.invalid" not in present.model_dump_json()
    (keyset_dir / keyset.PENDING_FILE).write_text('{"payload_b64":"private-error"}')
    unreadable = asyncio.run(read_status("get_update_keys", "en"))
    assert (
        not unreadable.success and "private-error" not in unreadable.model_dump_json()
    )


def test_status_does_not_advertise_an_offer_that_does_not_exist(
    client: TestClient,
) -> None:
    assert client.get("/updates/status").json()["pending_key_offer"] is False


def test_confirm_without_an_offer_is_refused(client: TestClient) -> None:
    response = client.post("/updates/keys/confirm", json={"fingerprint": FINGERPRINT})
    assert response.status_code == 400


def test_an_offer_is_surfaced_with_its_fingerprint(
    client: TestClient, keyset_dir: Path
) -> None:
    _offer(keyset_dir)

    body = client.get("/updates/keys").json()
    assert body["pending"] is not None
    assert body["pending"]["sequence"] == 2
    assert body["pending"]["fingerprints"] == [FINGERPRINT]

    assert client.get("/updates/status").json()["pending_key_offer"] is True


def test_a_wrong_fingerprint_is_refused(client: TestClient, keyset_dir: Path) -> None:
    _offer(keyset_dir)
    wrong = " ".join(["0000"] * 16)

    response = client.post("/updates/keys/confirm", json={"fingerprint": wrong})

    assert response.status_code == 400
    assert client.get("/updates/keys").json()["pending"] is not None


def test_the_right_fingerprint_still_needs_the_signature_to_hold(
    client: TestClient, keyset_dir: Path
) -> None:
    _offer(keyset_dir)

    with patch(
        "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=False)
    ):
        response = client.post(
            "/updates/keys/confirm", json={"fingerprint": FINGERPRINT}
        )

    assert response.status_code == 400
    assert (keyset_dir / keyset.PENDING_FILE).exists()


def test_a_confirmed_unchained_offer_is_refused_for_web_panel(
    client: TestClient, keyset_dir: Path
) -> None:
    _offer(keyset_dir)

    with patch(
        "api.certificates.openssl_cli.verify_slhdsa",
        AsyncMock(side_effect=[True, False]),
    ):
        response = client.post(
            "/updates/keys/confirm", json={"fingerprint": FINGERPRINT}
        )

    assert response.status_code == 403
    assert "gadnet-release-key-rescue.sh" in response.json()["detail"]
    assert not (keyset_dir / keyset.KEYSET_FILE).exists()
    assert (keyset_dir / keyset.PENDING_FILE).exists()


def test_a_confirmed_chained_offer_is_adopted_and_consumed(
    client: TestClient, keyset_dir: Path
) -> None:
    _offer(keyset_dir)

    with patch(
        "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=True)
    ):
        response = client.post(
            "/updates/keys/confirm", json={"fingerprint": FINGERPRINT}
        )

    assert response.status_code == 200
    assert (keyset_dir / keyset.KEYSET_FILE).exists()

    body = client.get("/updates/keys").json()
    assert body["pending"] is None
    assert body["sequence"] == 2
    assert body["source"] == "keyset"
    assert any(row["id"] == KID for row in body["trusted"])


def test_fingerprint_input_is_normalised_not_string_compared(
    client: TestClient, keyset_dir: Path
) -> None:
    _offer(keyset_dir)
    pasted = KID.split(":", 1)[1].upper()

    with patch(
        "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=True)
    ):
        response = client.post("/updates/keys/confirm", json={"fingerprint": pasted})

    assert response.status_code == 200


def test_rejecting_an_offer_discards_it_without_changing_trust(
    client: TestClient, keyset_dir: Path
) -> None:
    _offer(keyset_dir)

    response = client.post("/updates/keys/reject")

    assert response.status_code == 200
    body = client.get("/updates/keys").json()
    assert body["pending"] is None
    assert body["sequence"] == 0
    assert body["source"] == "anchor"


def test_confirm_requires_fresh_proof(
    tmp_path: Path, keyset_dir: Path, anchor: Path, monkeypatch
) -> None:
    from api.auth.dependencies import require_admin

    _offer(keyset_dir)
    sbom = tmp_path / "components.json"
    sbom.write_text(
        json.dumps({"version": "2.0.0", "generated": "", "components": []}),
        encoding="utf-8",
    )
    cfg = _Root(
        updates=_Cfg(
            STAGING_DIR=str(keyset_dir),
            SBOM_PATH=str(sbom),
            PUBKEY_PATH=str(anchor),
            KEYSET_DIR=str(keyset_dir),
        )
    )
    monkeypatch.setattr(updates_module, "get_config", lambda: cfg)
    app = FastAPI()
    app.include_router(updates_module.updates_router)
    app.dependency_overrides[require_admin] = lambda: _User()
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    app.dependency_overrides[rate_limit_dependency] = lambda: True
    with patch("api.auth.fresh_proof.has_fresh_proof", AsyncMock(return_value=False)):
        resp = TestClient(app).post(
            "/updates/keys/confirm", json={"fingerprint": FINGERPRINT}
        )
    assert resp.status_code == 401
    assert resp.json()["detail"]["step_up_required"] is True
