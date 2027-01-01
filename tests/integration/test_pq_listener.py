from __future__ import annotations

import shutil
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None,
    reason="openssl CLI not on PATH",
)


def test_pq_smoke_script_present_and_posix_sh() -> None:
    script = Path(__file__).resolve().parents[2] / "scripts" / "pq-listener-smoke.sh"
    assert script.exists(), f"smoke script missing at {script}"

    body = script.read_text(encoding="utf-8")
    assert body.startswith("#!/bin/sh"), "smoke script must be POSIX sh"
    assert "set -eu" in body, "smoke script must run with set -eu"
    assert "PQ_LISTENER_ENABLED" in body, (
        "smoke script must gate on PQ_LISTENER_ENABLED so it does not "
        "produce false FAIL when dual-chain serving is intentionally off"
    )
    assert (
        "admin-pq.gadnet" in body or "CA_PQ_SERVER_HOSTNAME" in body
    ), "smoke script must reference the PQ SNI hostname"
    assert "/pq-ocsp" in body, "smoke script must probe the PQ OCSP endpoint"
    assert (
        "/crl/intermediate-pq.crl" in body
    ), "smoke script must probe the PQ CRL endpoint"


def test_pq_routes_registered_on_pki_router() -> None:
    from api.routes import pki as pki_mod

    router = pki_mod.pki_router
    paths = {getattr(route, "path", "") for route in router.routes}

    assert (
        "/pq-ocsp" in paths
    ), f"POST /pq-ocsp dropped from PKI router. Routes present: {sorted(paths)}"
    assert any(
        p.startswith("/pq-ocsp/") for p in paths
    ), f"GET /pq-ocsp/{{encoded_request}} dropped. Routes: {sorted(paths)}"

    assert (
        "/crl/intermediate-pq.crl" in paths
    ), f"GET /crl/intermediate-pq.crl dropped. Routes: {sorted(paths)}"


def test_security_config_exposes_comms_mlkem_keys() -> None:
    from api.core.config import get_config

    sec = get_config().security
    assert hasattr(sec, "COMMS_MLKEM_ENABLED")
    assert hasattr(sec, "COMMS_MLKEM_DIR")
    assert hasattr(sec, "COMMS_MLKEM_KEY_FILENAME")
    assert isinstance(sec.COMMS_MLKEM_ENABLED, bool)
    assert isinstance(sec.COMMS_MLKEM_DIR, str)
    assert sec.COMMS_MLKEM_DIR != ""
    assert sec.COMMS_MLKEM_KEY_FILENAME != ""


def test_security_config_exposes_pq_listener_gate() -> None:
    from api.core.config import get_config

    sec = get_config().security
    assert hasattr(sec, "PQ_LISTENER_ENABLED")
    assert isinstance(sec.PQ_LISTENER_ENABLED, bool)
    assert sec.PQ_LISTENER_ENABLED is False, (
        "Default PQ_LISTENER_ENABLED must be false until a major browser "
        "ships an ML-DSA X.509 validator (operator opts in per host)."
    )
