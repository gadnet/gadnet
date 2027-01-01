from __future__ import annotations

import os
import re
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from starlette.requests import Request

from api.registration.certificate import core_routes

_ROOT = Path(__file__).resolve().parents[3]
_CORE = _ROOT / "router/api" / "registration" / "certificate" / "core_routes.py"
_LIFESPAN = _ROOT / "router/api" / "startup" / "lifespan.py"


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/registration/certificate/finalize-setup",
            "query_string": b"",
            "headers": [(b"host", b"setup.gadnet.lan:8443")],
            "client": ("192.168.1.137", 51000),
            "scheme": "https",
            "server": ("setup.gadnet.lan", 8443),
        }
    )


@pytest.fixture
def finalize_world():
    values: dict = {}

    async def _get(key, *args, **kwargs):
        return values.get(key)

    deleted: list[str] = []

    async def _delete(key, *args, **kwargs):
        deleted.append(key)
        return 1

    with (
        patch.object(
            core_routes,
            "_username_from_access_cookie",
            AsyncMock(return_value=("owner", None)),
        ),
        patch.object(
            core_routes,
            "_certificate_serial_missing_keystore_proof",
            AsyncMock(return_value=None),
        ),
        patch.object(core_routes.db, "get", side_effect=_get),
        patch.object(core_routes.db, "set_nx", AsyncMock(return_value=True)),
        patch.object(core_routes.db, "delete", side_effect=_delete),
        patch.object(core_routes.audit_logger, "log_security_event", AsyncMock()),
        patch(
            "api.admin.setup.setup_manager.complete_initial_admin_setup", AsyncMock()
        ),
        patch.object(
            core_routes, "_issue_admin_bootstrap_token", AsyncMock(return_value="tok")
        ),
        patch("api.registration.certificate.tls_probe.stop_tls_probe", AsyncMock()),
        patch.object(core_routes.shutil, "which", return_value=None),
        patch.object(core_routes.os.path, "exists", return_value=False),
    ):
        yield {"values": values, "deleted": deleted}


@pytest.mark.asyncio
async def test_heartbeat_duplicate_branch_reports_a_restart_under_way(finalize_world):
    finalize_world["values"]["restart:heartbeat"] = "1"
    resp = await core_routes.finalize_setup(_request())
    assert resp.status_code == 200
    body = resp.body.decode()
    assert '"success":true' in body.replace(" ", "")
    assert '"restart_initiated":true' in body.replace(" ", "")
    assert "restart:in_progress" not in finalize_world["deleted"]


@pytest.mark.asyncio
async def test_spawn_failure_releases_the_lock_even_when_redis_hands_back_an_int(
    finalize_world,
):
    finalize_world["values"]["restart:in_progress"] = os.getpid()
    resp = await core_routes.finalize_setup(_request())
    assert resp.status_code == 500
    assert finalize_world["deleted"].count("restart:in_progress") == 1


@pytest.mark.asyncio
async def test_someone_elses_lock_is_left_alone_on_failure(finalize_world):
    finalize_world["values"]["restart:in_progress"] = os.getpid() + 1
    resp = await core_routes.finalize_setup(_request())
    assert resp.status_code == 500
    assert "restart:in_progress" not in finalize_world["deleted"]


def test_success_path_hands_the_lock_to_the_restart_script():
    src = _CORE.read_text(encoding="utf-8")
    m = re.search(r"if restart_pid:\n(?:\s*#.*\n)*\s*_restart_lock_pid = None\n", src)
    assert m, "the success branch must reset _restart_lock_pid before answering"
    assert "if _holder is not None and str(_holder) == _restart_lock_pid:" in src


def test_both_duplicate_branches_agree():
    src = _CORE.read_text(encoding="utf-8")
    start = src.index('_step_state["outcome"] = "duplicate_heartbeat"')
    heartbeat_branch = src[start : src.index("return JSONResponse", start)]
    assert "restart_initiated=True" in heartbeat_branch
    assert "restart_initiated=False" not in heartbeat_branch


def test_handover_snapshot_reads_the_lock_alone():
    src = _CORE.read_text(encoding="utf-8")
    start = src.index("async def service_restarting_page")
    end = src.index("from api.monitoring.health_check import STARTUP_PID", start)
    snapshot = src[start:end]
    assert 'restart_in_progress = bool(await db.get("restart:in_progress"))' in snapshot
    code = "\n".join(
        line for line in snapshot.splitlines() if not line.lstrip().startswith("#")
    )
    assert "restart:heartbeat" not in code
    assert "_read_restart_in_progress" not in code


def test_lifespan_leaves_the_heartbeat_to_its_ttl():
    src = _LIFESPAN.read_text(encoding="utf-8")
    assert 'delete("restart:heartbeat")' not in src
    assert 'delete("restart:in_progress")' in src
