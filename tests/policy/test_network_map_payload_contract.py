from __future__ import annotations

import ast
import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_BACKEND = _ROOT / "router/api" / "network" / "ui" / "network_map.py"
_HARNESS = _ROOT / "tests" / "js" / "network_map_payload_harness.js"

_DEVICE_EDITOR_FIELDS = {"name", "description", "device_type", "parameters", "tags"}

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to read the frontend contract"
)


_FRONTEND_CACHE: dict = {}


def _frontend_payload() -> dict:
    if not _FRONTEND_CACHE:
        _FRONTEND_CACHE.update(_run_harness())
    return _FRONTEND_CACHE


def _run_harness() -> dict:
    if not _HARNESS.exists():
        pytest.skip("harness missing")
    result = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    return payload


@pytest.fixture(scope="module")
def frontend() -> dict:
    return _frontend_payload()


def _model_fields(class_name: str) -> set[str]:
    tree = ast.parse(_BACKEND.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return {
                stmt.target.id
                for stmt in node.body
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
            }
    raise AssertionError(f"{class_name} not found in {_BACKEND}")


def test_every_field_the_builder_sends_is_accepted(frontend: dict) -> None:
    sent = set(frontend["connectionRuleFields"])
    accepted = _model_fields("ConnectionRuleRequest")
    assert sent - accepted == set(), (
        "connection-builder.js sends fields ConnectionRuleRequest forbids "
        f"({sorted(sent - accepted)}); extra='forbid' makes this a 422 on "
        "every rule create, in every builder mode"
    )


def test_traffic_scope_is_not_sent(frontend: dict) -> None:
    assert "traffic_scope" not in frontend["connectionRuleFields"]


def test_the_field_guard_actually_drops_unknown_keys(frontend: dict) -> None:
    proof = frontend["guardDropsUnknownFields"]
    assert "error" not in proof, proof.get("error")
    assert proof["droppedTrafficScope"] is True
    assert proof["droppedTypeSettings"] is True
    assert proof["kept"] == ["from_device", "rule_type"]


def test_builder_still_sends_what_the_rule_needs(frontend: dict) -> None:
    sent = set(frontend["connectionRuleFields"])
    assert {"from_device", "to_device", "rule_type", "ports", "direction"} <= sent


def test_device_editor_always_sends_tags(frontend: dict) -> None:
    proof = frontend["deviceEditorAlwaysSendsTags"]
    assert "error" not in proof, proof.get("error")
    assert proof["freshIsArray"] is True
    assert proof["freshLength"] == 0
    assert proof["survivesSerialization"] is True, (
        "an always-array `tags` must survive JSON.stringify; if it could be "
        "undefined the key would drop and the 422 would be intermittent"
    )


def test_device_update_model_accepts_the_editor_payload() -> None:
    accepted = _model_fields("DeviceUpdateRequest")
    assert _DEVICE_EDITOR_FIELDS - accepted == set(), (
        "device-editor.js sends fields DeviceUpdateRequest forbids "
        f"({sorted(_DEVICE_EDITOR_FIELDS - accepted)}); extra='forbid' makes "
        "this a 422 on every save — rename and zone change included"
    )


def test_zone_change_uses_the_enforcing_endpoint() -> None:
    proof = _frontend_payload()["zoneGoesThroughAssignZone"]
    assert "error" not in proof, proof.get("error")
    assert len(proof["calls"]) == 1, "exactly one call, to the enforcing route"
    call = proof["calls"][0]
    assert call["url"] == "/devices/uuid-1234/assign-zone"
    assert call["method"] == "POST"
    assert json.loads(call["body"]) == {
        "device_mac": "aa:bb:cc:11:22:33",
        "device_name": "Printer",
        "zone_id": "guest",
    }
    assert proof["zoneOnDevice"] == "guest"


@pytest.fixture(scope="module")
def models():
    pytest.importorskip("pydantic", reason="pydantic required for live-model checks")
    try:
        from api.network.ui.network_map import (  # noqa: PLC0415
            ConnectionRuleRequest,
            DeviceUpdateRequest,
        )
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"network_map module not importable: {exc}")
    return ConnectionRuleRequest, DeviceUpdateRequest


def test_live_model_accepts_a_full_builder_payload(models, frontend: dict) -> None:
    ConnectionRuleRequest, _ = models
    payload = {
        "from_device": "aa:bb:cc:11:22:33",
        "to_device": "aa:bb:cc:44:55:66",
        "from_device_uuid": None,
        "to_device_uuid": None,
        "rule_type": "block_communication",
        "ports": [80, 443],
        "all_traffic": False,
        "protocols": ["tcp"],
        "direction": "bidirectional",
        "temporary": False,
        "duration_hours": None,
        "user_specific": None,
    }
    assert set(payload) == set(
        frontend["connectionRuleFields"]
    ), "this fixture drifted from what the builder sends"
    ConnectionRuleRequest(**payload)


def test_all_traffic_is_an_explicit_scope_without_ports(models) -> None:
    ConnectionRuleRequest, _ = models
    pair = {"from_device": "aa:bb:cc:11:22:33", "to_device": "aa:bb:cc:44:55:66"}
    rule = ConnectionRuleRequest(
        **pair, rule_type="allow_communication", all_traffic=True
    )
    assert rule.ports == []
    assert [value.value for value in rule.protocols] == ["tcp", "udp", "icmp"]
    with pytest.raises(ValueError, match="cannot be combined"):
        ConnectionRuleRequest(
            **pair, rule_type="allow_communication", all_traffic=True, ports=[443]
        )


def test_live_model_still_rejects_an_unknown_field(models) -> None:
    ConnectionRuleRequest, _ = models
    with pytest.raises(Exception):
        ConnectionRuleRequest(
            from_device="aa:bb:cc:11:22:33",
            to_device="aa:bb:cc:44:55:66",
            rule_type="block_communication",
            traffic_scope="all",
        )


def test_live_device_model_round_trips_tags(models) -> None:
    _, DeviceUpdateRequest = models
    parsed = DeviceUpdateRequest(name="Printer", tags=[" server ", "server", "iot"])
    assert parsed.tags == ["server", "iot"], "tags must be trimmed and deduped"
    assert DeviceUpdateRequest(tags=[]).tags == []


def test_device_update_model_rejects_a_zone(models) -> None:
    _, DeviceUpdateRequest = models
    with pytest.raises(Exception) as exc_info:
        DeviceUpdateRequest(name="Printer", zone="iot")
    assert "assign-zone" in str(exc_info.value), (
        "the rejection must name the endpoint that actually moves a device, "
        "otherwise the caller has no way to find it"
    )
    assert DeviceUpdateRequest(name="Printer").zone is None
