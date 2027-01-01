from __future__ import annotations

import asyncio
import ssl
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.certificates import ssl_manager
from api.core import config as cfg_mod
from api.est import listener as est_listener
from api.est.listener import get_est_runtime_state


def test_apply_est_tls_options_hybrid_and_strict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx_hybrid = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    applied: list[str] = []

    def fake_apply_groups(ctx, groups: str) -> bool:
        applied.append(groups)
        return True

    monkeypatch.setattr(ssl_manager, "_apply_named_groups", fake_apply_groups)

    ssl_manager.apply_est_tls_options(ctx_hybrid, "hybrid")
    assert ctx_hybrid.minimum_version == ssl.TLSVersion.TLSv1_2
    assert bool(ctx_hybrid.options & ssl.OP_NO_TICKET)
    assert bool(ctx_hybrid.options & ssl.OP_NO_COMPRESSION)
    assert applied[-1] == ssl_manager.STRICT_TLS_GROUPS
    assert "X25519MLKEM768" in applied[-1]

    ctx_strict = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_manager.apply_est_tls_options(ctx_strict, "strict")
    assert ctx_strict.minimum_version == ssl.TLSVersion.TLSv1_3
    assert applied[-1] == ssl_manager.STRICT_PQC_ONLY_GROUPS
    assert "X25519MLKEM768" in applied[-1]
    assert ":X25519:" not in applied[-1]


def test_apply_est_tls_options_strict_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    monkeypatch.setattr(ssl_manager, "_apply_named_groups", lambda _c, _g: False)
    with pytest.raises(RuntimeError, match="ML-KEM"):
        ssl_manager.apply_est_tls_options(ctx, "strict")

    with pytest.raises(ValueError, match="Unsupported"):
        ssl_manager.apply_est_tls_options(ctx, "plaintext")


def test_est_config_override_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    override_file = tmp_path / "est_config.json"
    monkeypatch.setattr(cfg_mod, "get_est_override_path", lambda: override_file)

    cfg, src = cfg_mod.resolve_effective_est_config()
    assert cfg.EST_PORT == 8447
    assert cfg.EST_ENABLED is False
    assert src in ("system.conf", "default")

    cfg_mod.save_est_override(
        {
            "enabled": True,
            "pqc_transport_mode": "strict",
            "pq_issuance_enabled": True,
            "allowed_zones": ["admin", "trusted", "wan"],
            "cert_validity_days": 30,
            "token_ttl_seconds": 600,
        }
    )
    cfg2, src2 = cfg_mod.resolve_effective_est_config()
    assert src2 == "override"
    assert cfg2.EST_ENABLED is True
    assert cfg2.EST_PQC_TRANSPORT_MODE == "strict"
    assert cfg2.EST_ALLOWED_ZONES == ["admin", "trusted"]
    assert cfg2.EST_CERT_VALIDITY_DAYS == 30

    state = get_est_runtime_state()
    assert state["pqc_transport_mode"] == "strict"
    assert state["advertised_groups"] == ssl_manager.STRICT_PQC_ONLY_GROUPS.split(":")


@pytest.mark.asyncio
async def test_est_listener_host_checks_and_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = cfg_mod.ESTConfig(
        EST_ENABLED=False, EST_PORT=8447, EST_PQC_TRANSPORT_MODE="hybrid"
    )
    monkeypatch.setattr(
        est_listener, "resolve_effective_est_config", lambda: (cfg, "default")
    )
    assert est_listener.est_port() == 8447
    assert est_listener._is_allowed_est_host("") is False
    assert est_listener._is_allowed_est_host("[::1") is False
    assert est_listener._is_allowed_est_host("[::1]:8447") is True
    assert est_listener._is_allowed_est_host("192.168.1.1:8447") is True
    assert est_listener._is_allowed_est_host("pki.gadnet.lan:8447") is True
    assert est_listener._is_allowed_est_host("bad.attacker:8447") is False

    fw_calls: list[bool] = []

    async def fake_fw(**kwargs):
        fw_calls.append(bool(kwargs.get("enabled")))
        return True, "ok"

    monkeypatch.setattr(est_listener, "sync_est_firewall_rules", fake_fw)
    monkeypatch.setattr(est_listener, "IS_WINDOWS", False)
    monkeypatch.setattr(est_listener, "IS_DEVELOPMENT", False)

    try:
        assert await est_listener.start_est_listener() is False
        assert fw_calls[-1] is False

        cfg.EST_ENABLED = True
        monkeypatch.setattr(est_listener, "IS_DEVELOPMENT", True)
        assert await est_listener.start_est_listener() is False
        monkeypatch.setattr(est_listener, "IS_DEVELOPMENT", False)

        monkeypatch.setattr(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
        )
        assert await est_listener.start_est_listener() is False
        monkeypatch.setattr(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
        )

        missing_cert = tmp_path / "missing.pem"
        missing_key = tmp_path / "missing.key"
        missing_ca = tmp_path / "missing_ca.pem"
        monkeypatch.setattr(
            est_listener,
            "_server_tls_files",
            lambda: (str(missing_cert), str(missing_key)),
        )
        fake_sec = SimpleNamespace(CA_BUNDLE_PATH=missing_ca)
        monkeypatch.setattr(
            est_listener,
            "get_config",
            lambda: SimpleNamespace(
                security=fake_sec, network=SimpleNamespace(API_HOST="0.0.0.0")
            ),
        )
        assert await est_listener.start_est_listener() is False
        assert "Server TLS cert/key missing" in (est_listener._last_error or "")

        missing_cert.write_text("c", encoding="utf-8")
        missing_key.write_text("k", encoding="utf-8")
        assert await est_listener.start_est_listener() is False
        assert "CA bundle missing" in (est_listener._last_error or "")
        missing_ca.write_text("ca", encoding="utf-8")

        import uvicorn

        fake_ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

        class FakeUvicornConfig:
            def __init__(self, **kwargs) -> None:
                self.ssl: ssl.SSLContext | None = fake_ssl_ctx
                self.host, self.port = "127.0.0.1", 0

            def load(self) -> None:
                return None

        monkeypatch.setattr(uvicorn, "Config", FakeUvicornConfig)
        monkeypatch.setattr(
            est_listener, "install_uvicorn_transport_scope", lambda: None
        )
        monkeypatch.setattr(
            "api.infrastructure.middleware.access_log.install_uvicorn_access_redaction",
            lambda: None,
        )
        monkeypatch.setattr(
            est_listener,
            "apply_est_tls_options",
            lambda _ctx, _m: (_ for _ in ()).throw(RuntimeError("mlkem boom")),
        )
        assert await est_listener.start_est_listener() is False
        assert "mlkem boom" in (est_listener._last_error or "")

        serve_gate = asyncio.Event()

        class FakeQuietServer:
            def __init__(self, _u_cfg) -> None:
                self.should_exit = False

            async def serve(self, sockets) -> None:
                sockets[0].close()
                while not self.should_exit:
                    try:
                        await asyncio.wait_for(serve_gate.wait(), timeout=0.05)
                    except TimeoutError:
                        continue

        monkeypatch.setattr(
            est_listener, "_quiet_server_class", lambda: FakeQuietServer
        )
        monkeypatch.setattr(est_listener, "apply_est_tls_options", lambda ctx, _m: ctx)
        monkeypatch.setattr(
            est_listener, "advertise_client_ca_names", lambda _ctx, _ca: True
        )

        assert await est_listener.start_est_listener() is True
        assert est_listener.get_est_runtime_state()["running"] is True
        assert fw_calls[-1] is True
        assert await est_listener.start_est_listener() is True

        assert await est_listener.reload_est_listener() is True
        assert fw_calls[-1] is True

        await est_listener.stop_est_listener()
        assert est_listener.get_est_runtime_state()["running"] is False
        assert fw_calls[-1] is False
    finally:
        serve_gate_ref = locals().get("serve_gate")
        if serve_gate_ref is not None:
            serve_gate_ref.set()
        if est_listener._task is not None:
            est_listener._task.cancel()
        est_listener._server = None
        est_listener._task = None
        est_listener._last_error = None
        est_listener._active_port = None
        est_listener._active_pqc_mode = None
