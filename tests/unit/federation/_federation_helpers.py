from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from api.federation import protocol as P
from api.federation import service as S
from api.federation.crypto import HybridPrivateKey, pq_available

requires_pq = pytest.mark.skipif(
    not pq_available(), reason="cryptography build without ML-DSA-65"
)

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def make_fleet(fleet_id: str, name: str) -> SimpleNamespace:
    key = HybridPrivateKey.generate()
    anchor = P.sign_document(
        P.FleetAnchor,
        key,
        P.LABEL_ANCHOR,
        fleet_id=fleet_id,
        name=name,
        fleet_key=key.public.to_json(),
    )
    return SimpleNamespace(key=key, anchor=anchor, fp=anchor.fingerprint)


def issue(
    fleet: SimpleNamespace,
    router_key: HybridPrivateKey,
    role: str = "member",
    *,
    not_before: datetime = NOW - timedelta(days=1),
    not_after: datetime = NOW + timedelta(days=30),
    router_name: str = "router",
) -> P.Passport:
    result: P.Passport = P.sign_document(
        P.Passport,
        fleet.key,
        P.LABEL_PASSPORT,
        fleet_id=fleet.anchor.fleet_id,
        fleet_fingerprint=fleet.fp,
        serial=P.new_serial(),
        role=role,
        router_key=router_key.public.to_json(),
        router_fingerprint=router_key.public.fingerprint,
        router_name=router_name,
        not_before=P.iso(not_before),
        not_after=P.iso(not_after),
    )
    return result


def revocations(
    fleet: SimpleNamespace,
    serials: list[str],
    number: int = 1,
    next_update: datetime = NOW + timedelta(days=7),
) -> P.RevocationList:
    result: P.RevocationList = P.sign_document(
        P.RevocationList,
        fleet.key,
        P.LABEL_REVOCATIONS,
        fleet_id=fleet.anchor.fleet_id,
        fleet_fingerprint=fleet.fp,
        number=number,
        issued_at=P.iso(NOW - timedelta(hours=1)),
        next_update=P.iso(next_update),
        revoked=[{"serial": s, "revoked_at": P.iso(NOW)} for s in serials],
    )
    return result


def dumps(doc: object) -> str:
    if hasattr(doc, "model_dump"):
        doc = doc.model_dump(mode="json")  # type: ignore[union-attr]
    return json.dumps(doc)


@pytest.fixture
def routers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    builtin = tmp_path / "builtin"
    builtin.mkdir()
    clock = {"now": NOW}

    def use(name: str) -> Path:
        directory = tmp_path / name
        directory.mkdir(exist_ok=True)
        monkeypatch.setattr(S, "state_dir", lambda: directory)
        monkeypatch.setattr(S, "router_name", lambda: f"router-{name}")
        return directory

    monkeypatch.setattr(S, "builtin_anchors_dir", lambda: builtin)
    monkeypatch.setattr(S, "_now", lambda: clock["now"])
    monkeypatch.setattr(S, "_challenges", {})
    monkeypatch.setattr(S, "_recent", {})
    use("a")
    return SimpleNamespace(use=use, builtin=builtin, clock=clock)
