from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_MODULE = _ROOT / "router/api" / "static" / "js" / "dashboard-config.js"
_HARNESS = Path(__file__).resolve().parent / "dashboard_config_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the validator"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    if not _MODULE.exists():
        pytest.skip("api/static/js/dashboard-config.js missing")
    result = subprocess.run(
        ["node", str(_HARNESS), str(_MODULE)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    return payload["cases"]


def test_well_formed_envelope_is_accepted(cases: dict) -> None:
    out = cases["valid"]
    assert out["ok"] is True
    assert out["value"]["cards"]["system"] == {"size": "2x1", "col": 2, "order": 3}
    assert out["value"]["density"] == "dense"
    assert out["value"]["autoRefreshMs"] == 30000


def test_partial_envelopes_are_accepted(cases: dict) -> None:
    assert cases["cards_only"]["ok"] is True
    assert "density" not in cases["cards_only"]["value"]
    assert cases["density_only"]["ok"] is True
    assert cases["refresh_zero_ok"]["ok"] is True


def test_proto_and_constructor_keys_are_refused(cases: dict) -> None:
    assert cases["proto_key"] == {"ok": False, "error": "forbidden_key"}
    assert cases["constructor_key"] == {"ok": False, "error": "forbidden_key"}


def test_object_prototype_is_untouched(cases: dict) -> None:
    assert cases["proto_not_polluted"]["polluted"] is False


@pytest.mark.parametrize(
    "case,error",
    [
        ("bad_version", "bad_schema_version"),
        ("missing_version", "bad_schema_version"),
        ("not_an_object", "not_an_object"),
        ("null_input", "not_an_object"),
        ("empty_envelope", "empty"),
        ("bad_json", "bad_json"),
        ("too_large", "too_large"),
    ],
)
def test_malformed_envelopes_are_refused(cases: dict, case: str, error: str) -> None:
    assert cases[case] == {"ok": False, "error": error}


@pytest.mark.parametrize(
    "case,error",
    [
        ("col_too_high", "bad_card_col"),
        ("col_zero", "bad_card_col"),
        ("col_float", "bad_card_col"),
        ("col_string", "bad_card_col"),
        ("size_junk", "bad_card_size"),
        ("order_negative", "bad_card_order"),
        ("bad_card_id", "bad_card_id"),
        ("bad_density", "bad_density"),
        ("bad_refresh", "bad_auto_refresh"),
        ("too_many_cards", "too_many_cards"),
    ],
)
def test_out_of_bounds_fields_are_refused(cases: dict, case: str, error: str) -> None:
    assert cases[case] == {"ok": False, "error": error}


def test_two_row_sizes_are_refused(cases: dict) -> None:
    assert cases["size_two_rows"] == {"ok": False, "error": "bad_card_size"}


def test_unknown_fields_do_not_survive(cases: dict) -> None:
    out = cases["extra_fields_dropped"]
    assert out["ok"] is True
    assert out["value"]["cards"]["a"] == {"size": "1x1", "col": 1, "order": 0}
    assert set(out["value"]) == {"cards"}


def test_export_hands_the_browser_a_named_json_file(cases: dict) -> None:
    out = cases["export_to_file"]
    assert out["clicked"] == 1
    assert out["href"].startswith("blob:")
    assert out["download"].startswith("gadnet-dashboard-")
    assert out["download"].endswith(".json")
    assert out["blobType"].startswith("application/json")
    assert out["revoked"] == 1, "object URL leaked"
    assert out["body"]["cards"]["system"] == {"size": "1x1", "col": 2, "order": 1}
    assert out["body"]["density"] == "comfortable"


def test_import_reads_a_file_and_refuses_an_oversized_one(cases: dict) -> None:
    out = cases["import_from_file"]
    assert out["ok"] is True
    assert json.loads(out["persisted"]) == {
        "system": {"size": "1x1", "col": 3, "order": 0}
    }
    assert out["tooBig"] == {"ok": False, "error": "too_large"}
    assert out["noFile"] == {"ok": False, "error": "no_file"}
    assert out["wroteOnRefusal"] is False, "a refused import must not persist anything"


def test_export_reimports_losslessly(cases: dict) -> None:
    out = cases["round_trip"]
    assert out["reimportOk"] is True, out.get("error")
    assert out["exported"]["schema_version"] == "1"
    assert out["exported"]["generated_at"].endswith("Z")
    assert json.loads(out["persisted"]["layout"]) == {
        "system": {"size": "1x1", "col": 3, "order": 2}
    }
    assert out["persisted"]["density"] == "dense"
    assert out["persisted"]["refresh"] == "60000"
