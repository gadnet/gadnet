from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_TEMPLATE = _ROOT / "router/api" / "templates" / "audit_logs.html"
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "audit-logs.js"
_HARNESS = Path(__file__).resolve().parent / "audit_filters_harness.js"

_EXPECTED_PARAM = {
    "filter-status": "status",
    "filter-event": "event",
    "filter-source": "source",
    "filter-destination": "destination",
    "filter-time-start": "time_start",
    "filter-time-end": "time_end",
    "filter-exclude-event": "exclude_events",
    "filter-exclude-status": "exclude_statuses",
}


def _template_filter_ids() -> list[str]:
    text = _TEMPLATE.read_text(encoding="utf-8")
    return re.findall(r'<(?:input|select|textarea)[^>]*\bid="(filter-[a-z-]+)"', text)


def _declared_filter_fields() -> list[dict[str, str]]:
    text = _SCRIPT.read_text(encoding="utf-8")
    body = re.search(r"const FILTER_FIELDS = \[(.*?)\n    \];", text, re.DOTALL)
    assert body, "audit-logs.js no longer declares a FILTER_FIELDS array"
    fields = []
    for entry in re.findall(r"\{(.*?)\}", body.group(1)):
        found = dict(re.findall(r"(\w+):\s*'([^']*)'", entry))
        assert (
            "id" in found and "param" in found
        ), f"malformed FILTER_FIELDS entry: {entry}"
        fields.append(found)
    return fields


def _default_view_ids() -> list[str]:
    return [field["id"] for field in _declared_filter_fields()]


def test_the_declared_parameters_match_what_the_endpoint_is_asked_for() -> None:
    declared = {field["id"]: field["param"] for field in _declared_filter_fields()}
    assert declared == _EXPECTED_PARAM


def test_every_template_filter_control_is_in_the_default_view_guard() -> None:
    template_ids = set(_template_filter_ids())
    guard_ids = set(_default_view_ids())

    missing = sorted(template_ids - guard_ids)
    assert not missing, (
        "these filter controls are not in isDefaultView(), so setting one "
        "leaves the view looking default and the instant cache will paint the "
        f"unfiltered page over it: {missing}"
    )


def test_the_default_view_guard_names_no_control_the_template_dropped() -> None:
    stale = sorted(set(_default_view_ids()) - set(_template_filter_ids()))
    assert (
        not stale
    ), f"isDefaultView() guards on controls the template no longer has: {stale}"


def test_every_filter_control_has_an_expected_parameter() -> None:
    template_ids = set(_template_filter_ids())
    unmapped = sorted(template_ids - set(_EXPECTED_PARAM))
    assert not unmapped, (
        f"new filter control(s) {unmapped} - add the query parameter each one "
        "must produce to _EXPECTED_PARAM so the URL assertions cover it"
    )


pytestmark_node = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the filter builder"
)


def _run_harness(
    values: dict[str, str],
    response: dict | None = None,
    storage: dict[str, str] | None = None,
    hide_click: list[str] | None = None,
    clear_after: bool = False,
    search: str = "",
) -> dict:
    config = {
        "filterIds": _template_filter_ids() + ["filter-clear"],
        "values": values,
        "clearAfter": clear_after,
        "search": search,
    }
    if response is not None:
        config["response"] = response
    if storage is not None:
        config["storage"] = storage
    if hide_click is not None:
        config["hideClick"] = hide_click
    result = subprocess.run(
        ["node", str(_HARNESS), str(_SCRIPT), json.dumps(config)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


@pytestmark_node
def test_an_empty_form_still_requests_the_prefetched_default_path() -> None:
    out = _run_harness({})
    assert out["defaultUrl"] == "/admin/api/audit/logs?limit=50&offset=0"


@pytestmark_node
def test_hidden_event_types_reach_the_server_as_one_comma_joined_parameter() -> None:
    out = _run_harness({"filter-exclude-event": "api_access, dns_ech_observed"})
    url = out["filteredUrl"]
    assert url.count("exclude_events=") == 1
    assert "exclude_events=api_access%2Cdns_ech_observed" in url


@pytestmark_node
def test_a_trailing_comma_does_not_send_an_empty_exclusion() -> None:
    out = _run_harness({"filter-exclude-event": "api_access,  ,"})
    assert "exclude_events=api_access&" in out["filteredUrl"] + "&"


@pytestmark_node
def test_a_hidden_severity_reaches_the_server() -> None:
    out = _run_harness({"filter-exclude-status": "low"})
    assert "exclude_statuses=low" in out["filteredUrl"]


@pytestmark_node
def test_an_exclusion_alone_is_not_the_default_view() -> None:
    out = _run_harness({"filter-exclude-event": "api_access"})
    assert out["filteredUrl"] != "/admin/api/audit/logs?limit=50&offset=0"
    assert "exclude_events=api_access" in out["filteredUrl"]


@pytestmark_node
def test_an_inclusive_filter_still_works_alongside_an_exclusion() -> None:
    out = _run_harness({"filter-status": "high", "filter-exclude-event": "api_access"})
    url = out["filteredUrl"]
    assert "status=high" in url
    assert "exclude_events=api_access" in url


def _payload(**overrides) -> dict:
    body = {
        "logs": [{"event_type": "login", "severity": "high", "timestamp": None}],
        "total": 213,
        "truncated": False,
        "scanned": 900,
        "hidden": 0,
        "limit": 50,
        "offset": 0,
    }
    body.update(overrides)
    return body


@pytestmark_node
def test_the_counter_reports_the_match_count_not_the_page_size() -> None:
    out = _run_harness({"filter-status": "high"}, response=_payload())
    assert "213" in out["counterText"]
    assert "51" not in out["counterText"], "the old page-size-plus-one total is back"


@pytestmark_node
def test_the_counter_says_how_many_entries_were_hidden() -> None:
    out = _run_harness(
        {"filter-exclude-event": "api_access"},
        response=_payload(total=12, hidden=1240),
    )
    assert "12" in out["counterText"]
    assert "1240" in out["counterText"]


@pytestmark_node
def test_a_capped_count_is_shown_as_a_lower_bound_and_keeps_next_usable() -> None:
    out = _run_harness(
        {"filter-status": "high"},
        response=_payload(total=5000, truncated=True, logs=[{"event_type": "x"}] * 50),
    )
    assert "5000+" in out["counterText"]
    assert out["counterTitle"], "no explanation offered for the + suffix"
    assert out["nextDisabled"] is False


@pytestmark_node
def test_an_exact_count_offers_no_capped_explanation() -> None:
    out = _run_harness({"filter-status": "high"}, response=_payload())
    assert out["counterTitle"] is None


@pytestmark_node
def test_each_active_filter_gets_a_chip() -> None:
    out = _run_harness(
        {"filter-status": "high", "filter-exclude-event": "api_access"},
        response=_payload(),
    )
    joined = " | ".join(out["chips"])
    assert len(out["chips"]) == 2, joined
    assert "high" in joined
    assert "api_access" in joined


@pytestmark_node
def test_no_filters_means_no_chips_and_a_disabled_clear() -> None:
    out = _run_harness({}, response=_payload())
    assert out["chips"] == []
    assert out["clearDisabled"] is True


@pytestmark_node
def test_clear_becomes_available_once_something_is_filtered() -> None:
    out = _run_harness({"filter-source": "192.168.1.2"}, response=_payload())
    assert out["clearDisabled"] is False


@pytestmark_node
def test_an_empty_filtered_result_does_not_claim_nothing_was_recorded() -> None:
    out = _run_harness(
        {"filter-status": "critical"},
        response=_payload(logs=[], total=0),
    )
    assert out["emptyFilteredHidden"] is False
    assert out["emptyHidden"] is True


@pytestmark_node
def test_a_genuinely_empty_log_still_says_nothing_was_recorded() -> None:
    out = _run_harness({}, response=_payload(logs=[], total=0))
    assert out["emptyHidden"] is False
    assert out["emptyFilteredHidden"] is True


_HIDE_KEY = "gadnet_audit_hidden_filters"


def _noisy_payload(**overrides) -> dict:
    return _payload(
        logs=[
            {"event_type": "api_access", "severity": "low", "timestamp": None},
            {"event_type": "login_failed", "severity": "high", "timestamp": None},
        ],
        **overrides,
    )


@pytestmark_node
def test_the_row_control_hides_the_raw_event_type_not_the_rendered_label() -> None:
    out = _run_harness({}, response=_noisy_payload(), hide_click=["api_access"])
    assert out["missedClicks"] == [], "no hide control was rendered on the row"
    assert "exclude_events=api_access" in out["hideUrl"]
    assert "Api" not in out["hideUrl"]


@pytestmark_node
def test_hiding_one_type_leaves_the_view_off_the_prefetched_default_path() -> None:
    out = _run_harness({}, response=_noisy_payload(), hide_click=["api_access"])
    assert out["hideUrl"] != "/admin/api/audit/logs?limit=50&offset=0"


@pytestmark_node
def test_hiding_the_same_type_twice_does_not_duplicate_the_exclusion() -> None:
    out = _run_harness(
        {}, response=_noisy_payload(), hide_click=["api_access", "api_access"]
    )
    assert out["excludeEventValue"] == "api_access"
    assert out["hideUrl"].count("exclude_events=") == 1


@pytestmark_node
def test_hiding_a_second_type_keeps_the_first_one() -> None:
    out = _run_harness(
        {}, response=_noisy_payload(), hide_click=["api_access", "login_failed"]
    )
    assert "exclude_events=api_access" in out["hideUrl"]
    assert "exclude_events=api_access%2Clogin_failed" in out["hideUrl"]


@pytestmark_node
def test_hiding_an_event_type_is_remembered() -> None:
    out = _run_harness({}, response=_noisy_payload(), hide_click=["api_access"])
    assert _HIDE_KEY in out["storage"], "the hide list was not written anywhere"
    assert "api_access" in out["storage"][_HIDE_KEY]


@pytestmark_node
def test_a_remembered_hide_applies_to_the_very_first_request_of_a_visit() -> None:
    out = _run_harness(
        {},
        response=_noisy_payload(),
        storage={_HIDE_KEY: '{"filter-exclude-event": "api_access"}'},
    )
    assert "exclude_events=api_access" in out["defaultUrl"]


@pytestmark_node
def test_a_remembered_hide_is_visible_as_a_chip() -> None:
    out = _run_harness(
        {},
        response=_noisy_payload(),
        storage={_HIDE_KEY: '{"filter-exclude-event": "api_access"}'},
    )
    assert any("api_access" in chip for chip in out["chips"]), out["chips"]


@pytestmark_node
def test_clearing_the_filters_also_clears_what_was_remembered() -> None:
    out = _run_harness(
        {},
        response=_noisy_payload(),
        storage={_HIDE_KEY: '{"filter-exclude-event": "api_access"}'},
        clear_after=True,
    )
    assert _HIDE_KEY not in out["storage"]
    assert out["clearedUrl"] == "/admin/api/audit/logs?limit=50&offset=0"


@pytestmark_node
def test_only_the_exclusion_controls_are_remembered() -> None:
    out = _run_harness(
        {"filter-status": "high", "filter-source": "192.168.1.2"},
        response=_noisy_payload(),
    )
    assert _HIDE_KEY not in out["storage"], out["storage"]


@pytestmark_node
def test_a_link_from_the_home_hub_opens_its_own_entries() -> None:
    stored = {"gadnet_audit_hidden_filters": '{"filter-exclude-event": "ssh_login"}'}
    out = _run_harness(
        {},
        storage=dict(stored),
        search="?event=ssh_login&from=2026-12-25T10:00:30.000Z&to=2026-12-25T10:00:30.000Z",
    )
    query = parse_qs(urlsplit(out["defaultUrl"]).query)
    assert query["event"] == ["ssh_login"]
    assert "exclude_events" not in query
    moment = 1798192830 * 10**9
    assert int(query["time_start"][0]) <= moment <= int(query["time_end"][0])
    assert int(query["time_end"][0]) - int(query["time_start"][0]) == 60 * 10**9
    assert out["storage"] == stored


@pytestmark_node
def test_a_broken_link_shows_the_default_view() -> None:
    out = _run_harness({}, search="?from=yesterday&to=%00")
    assert out["defaultUrl"] == "/admin/api/audit/logs?limit=50&offset=0"
