from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from _federation_helpers import requires_pq

from api.federation import protocol as P
from api.federation import service as S
from api.federation.crypto import FederationSignatureError

pytestmark = requires_pq

_TOOL = Path(__file__).resolve().parents[3] / "scripts" / "tools" / "fleet_authority.py"


@pytest.fixture
def tool(monkeypatch):
    spec = importlib.util.spec_from_file_location("fleet_authority", _TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setenv("FLEET_PASSPHRASE", "a long enough passphrase")
    return module


def test_init_issue_revoke_cycle(tool, routers, tmp_path, capsys):
    fleet = tmp_path / "fleet"
    tool.main(["init", "--dir", str(fleet), "--fleet-id", "family", "--name", "Family"])
    anchor = P.load(P.FleetAnchor, (fleet / "anchor.json").read_bytes())
    assert (
        "-----BEGIN ENCRYPTED PRIVATE KEY-----" in (fleet / "fleet-key.pem").read_text()
    )

    S.add_anchor((fleet / "anchor.json").read_text(), anchor.fingerprint)
    request = tmp_path / "request.json"
    request.write_text(json.dumps(S.membership_request()))
    passport_path = tmp_path / "passport.json"
    tool.main(
        [
            "issue",
            "--dir",
            str(fleet),
            "--request",
            str(request),
            "--role",
            "guest",
            "--days",
            "30",
            "--out",
            str(passport_path),
        ]
    )
    stored = S.import_passport(passport_path.read_text())
    assert stored.role == "guest"

    tool.main(["revoke", "--dir", str(fleet), "--serial", stored.serial])
    crl = S.import_revocations((fleet / "revocations.json").read_text())
    assert crl.number == 2 and crl.is_revoked(stored.serial)
    assert "issued.jsonl" in {p.name for p in fleet.iterdir()}


def test_refuses_to_replace_a_fleet_key_or_take_a_tampered_request(
    tool, tmp_path, routers
):
    fleet = tmp_path / "fleet"
    args = ["init", "--dir", str(fleet), "--fleet-id", "family", "--name", "Family"]
    tool.main(args)
    with pytest.raises(SystemExit):
        tool.main(args)
    request = S.membership_request()
    request["router_name"] = "someone else"
    path = tmp_path / "request.json"
    path.write_text(json.dumps(request))
    with pytest.raises(FederationSignatureError):
        tool.main(
            ["issue", "--dir", str(fleet), "--request", str(path), "--role", "member"]
        )


def test_short_passphrase_and_long_validity_are_refused(tool, tmp_path, monkeypatch):
    monkeypatch.setenv("FLEET_PASSPHRASE", "short")
    with pytest.raises(SystemExit):
        tool.main(
            ["init", "--dir", str(tmp_path / "f"), "--fleet-id", "abc", "--name", "A"]
        )
    assert tool.MAX_PASSPORT_DAYS == 730
