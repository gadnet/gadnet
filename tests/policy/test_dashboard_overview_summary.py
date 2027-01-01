from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "dashboard_overview_harness.js"
_TEMPLATE = _ROOT / "router/api" / "templates" / "admin_dashboard.html"
_CSS = _ROOT / "router/api" / "static" / "css" / "admin-pages.css"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the dashboard"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    if not _HARNESS.exists():
        pytest.skip("harness missing")
    result = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        encoding="utf-8",
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    for name, case in payload["cases"].items():
        assert "error" not in case, f"{name}: {case['error']}"
    return payload["cases"]


@pytest.mark.parametrize(
    "language,first,last", [("en", "1 of 6", "5 of 5"), ("pl", "1 z 6", "5 z 5")]
)
def test_task_slider_navigation_and_refresh(
    cases: dict, language: str, first: str, last: str
) -> None:
    c = cases[f"next_action_paging_{language}"]
    assert c["first"] == {"position": first, "previousDisabled": True}
    assert c["opened"] == c["afterRefresh"] == c["postponed"] == "packages_failed"
    assert c["afterPostpone"] == "backup_stale"
    assert c["afterKeyboard"] == "reboot_pending"
    assert c["afterSwipe"] == c["afterVerticalSwipe"] == "update_available"
    assert c["last"] == {"position": last, "nextDisabled": True}
    assert c["lastFocus"] == "next-action-prev"
    assert c["critical"] == {"selected": "dns_failopen", "laterHidden": True}
    assert c["singleHidden"] and c["emptyHidden"]
    assert c["listeners"] == 1


def _pills(case: dict) -> list[str]:
    return [f"{p['text']}[{p['tone']}]" for p in case["pills"]]


def test_safe_network_reads_at_a_glance(cases: dict) -> None:
    c = cases["en_safe"]
    assert c["state"] == "safe"
    assert c["headline"] == "All good"
    assert c["detail"] == "Your network is protected."
    assert _pills(c) == [
        "Filtering on[ok]",
        "Up to date[ok]",
        "Self-checks 7/7[ok]",
        "Router OK[ok]",
    ]


def test_every_pill_is_short(cases: dict) -> None:
    for name, case in cases.items():
        for pill in case.get("pills") or []:
            assert len(pill["text"].split()) <= 3, (name, pill["text"])


def test_every_title_is_short(cases: dict) -> None:
    for name, case in cases.items():
        if case.get("state") in ("action", "attention", "safe"):
            assert len(case["headline"].split()) <= 5, (name, case["headline"])


def test_failing_check_is_named_in_plain_words(cases: dict) -> None:
    c = cases["en_degraded_one_failing_check"]
    assert c["state"] == "action"
    assert c["headline"] == "Self-check failing"
    assert c["detail"].startswith("Health check DNS is failing")
    assert "Self-checks 6/7[warn]" in _pills(c)


def test_blocked_traffic_is_protection_not_an_alarm(cases: dict) -> None:
    c = cases["en_many_blocks_still_safe"]
    assert c["state"] == "safe"
    assert c["headline"] == "All good"
    assert c["blockedChip"] == "9400"
    assert c["ctaHidden"] is True


def test_dns_fail_open_is_the_red_headline(cases: dict) -> None:
    c = cases["en_dns_failopen"]
    assert c["state"] == "action"
    assert c["headline"] == "Website filtering is off"
    assert c["detail"].startswith("DNS is bypassing GADNET's filter")
    assert c["ctaLabel"] == "Open DNS filtering"
    assert not any("filtering" in p.lower() for p in _pills(c))
    pl = cases["pl_dns_failopen"]
    assert pl["headline"] == "Filtrowanie stron wyłączone"
    assert pl["ctaLabel"] == "Otwórz filtrowanie DNS"


def test_worst_item_leads_and_the_rest_are_pills(cases: dict) -> None:
    c = cases["en_update_failed_and_reboot"]
    assert c["state"] == "action"
    assert c["headline"] == "Update failed"
    assert c["detail"].startswith("Update 0.1.38 did not work and was undone.")
    assert c["ctaLabel"] == "Open updates"
    assert "+2 more to check" in c["secondary"]
    assert _pills(c)[:2] == ["Restart needed[warn]", "Backup overdue[warn]"]


def test_guardian_request_names_person_and_site(cases: dict) -> None:
    c = cases["en_guardian_request"]
    assert c["state"] == "attention"
    assert c["headline"] == "Unblock request"
    assert c["detail"] == "ola asks to unblock roblox.com."
    assert c["ctaLabel"] == "Review requests"


def test_information_alone_keeps_the_network_safe(cases: dict) -> None:
    c = cases["en_update_available_info_only"]
    assert c["state"] == "safe"
    assert c["ctaHidden"] is True
    assert "Update available[info]" in _pills(c)


def test_no_internet_is_shown_in_tile_and_headline(cases: dict) -> None:
    c = cases["en_wan_offline"]
    assert c["internetChip"] == "No connection"
    assert c["headline"] == "No internet"
    assert (
        c["detail"]
        == "Internet tests failed: DNS and secure connections are not responding."
    )
    assert c["state"] == "action"


def test_unread_source_is_said_out_loud(cases: dict) -> None:
    c = cases["en_source_error"]
    assert c["state"] == "attention"
    assert c["headline"] == "Waiting for monitoring data"
    assert "current protection status is not yet confirmed" in c["detail"]
    assert "Couldn't check: backups" in c["secondary"]
    assert "hardware" not in c["secondary"]
    assert not any(p.startswith("Backups") for p in _pills(c))


def test_failed_or_partial_internet_checks_never_paint_green(cases: dict) -> None:
    for name in ["en_stale_degraded_probe", "en_stale_offline_probe"]:
        assert cases[name]["headline"] == "Waiting for monitoring data"
        assert cases[name]["internetChip"] == "Unknown"
    assert cases["en_probe_unavailable"]["state"] == "attention"
    assert cases["en_dns_degraded"]["state"] == "action"
    assert cases["en_dns_degraded"]["headline"] == "Internet unreliable"
    assert cases["en_dns_degraded"]["internetChip"] == "Connection problem"
    assert cases["en_stale_probe"]["state"] == "attention"
    assert cases["en_stale_probe"]["headline"] == "Waiting for monitoring data"
    assert cases["en_stale_probe"]["internetChip"] == "Unknown"
    assert cases["en_missing_required_check"]["state"] == "attention"
    assert cases["en_snoozed_monitoring_fault"]["state"] == "attention"
    assert cases["en_stale_health_checks"]["state"] == "attention"


def test_current_protection_fault_precedes_future_certificate_expiry(
    cases: dict,
) -> None:
    case = cases["en_monitor_fault_before_certificate"]
    assert case["state"] == "action"
    assert case["headline"] == "Self-check failing"
    assert "Security" in case["detail"]
    assert "expires" not in case["detail"]


def test_missing_block_counts_are_not_reported_as_zero(cases: dict) -> None:
    assert cases["en_missing_block_counts"]["blockedChip"] == "--"


def test_disabled_monitoring_is_not_healthy_but_absent_optional_wifi_is_allowed(
    cases: dict,
) -> None:
    assert cases["en_mandatory_disabled"]["state"] == "action"
    assert cases["en_optional_wifi_absent"]["state"] == "safe"


def test_quiet_sources_earn_a_green_pill(cases: dict) -> None:
    assert _pills(cases["en_safe_all_sources_answered"]) == [
        "Filtering on[ok]",
        "Backups OK[ok]",
        "Up to date[ok]",
        "Self-checks 7/7[ok]",
        "Router OK[ok]",
    ]


def test_pending_devices_lead(cases: dict) -> None:
    c = cases["en_pending_devices"]
    assert c["headline"] == "New device waiting"
    assert c["detail"] == "2 devices are waiting for approval."


def test_hardware_heat_and_expiring_cert(cases: dict) -> None:
    c = cases["en_hardware_busy_and_cert"]
    assert c["headline"] == "Certificate expiring"
    assert c["detail"] == "Certificate admin.gadnet expires in 12 days."
    assert "Router hot[warn]" in _pills(c)


def test_no_data_keeps_the_checking_placeholder(cases: dict) -> None:
    c = cases["en_no_data"]
    assert c["state"] == "loading"
    assert c["summary"] == "Checking your network…"
    assert c["pills"] == []


def test_no_raw_key_leaks_in_any_case(cases: dict) -> None:
    leaking = [name for name, c in cases.items() if c.get("leaksKey")]
    assert not leaking, leaking


def test_every_overview_key_exists_in_both_catalogues(cases: dict) -> None:
    c = cases["en_catalogue_has_every_overview_key"]
    assert c["used"], "the Overview uses no catalogue keys?"
    assert not c["missingEn"], f"i18n.js lacks defaults for {c['missingEn']}"
    assert not c["missingPl"], f"pl/messages.json lacks {c['missingPl']}"


def test_every_attention_id_has_a_short_title(cases: dict) -> None:
    c = cases["every_attention_id_has_a_title"]
    assert len(c["ids"]) >= 20
    assert not c["missingEn"], c["missingEn"]
    assert not c["missingPl"], c["missingPl"]


def test_polish_overview_is_polish(cases: dict) -> None:
    pl = cases["pl_safe"]
    assert pl["headline"] == "Wszystko w porządku"
    assert pl["detail"] == "Twoja sieć jest chroniona."
    assert _pills(pl) == [
        "Filtrowanie działa[ok]",
        "Aktualny[ok]",
        "Autotesty 7/7[ok]",
        "Router OK[ok]",
    ]
    assert (
        cases["pl_degraded_one_failing_check"]["headline"] == "Autotest nie przechodzi"
    )


def test_review_button_shows_only_when_something_is_wrong(cases: dict) -> None:
    assert cases["en_safe"]["ctaHidden"] is True
    assert cases["en_no_data"]["ctaHidden"] is True
    degraded = cases["en_degraded_one_failing_check"]
    assert degraded["ctaHidden"] is False
    assert degraded["ctaLabel"] == "View checks"
    failopen = cases["en_dns_failopen"]
    assert failopen["ctaHidden"] is False
    assert failopen["ctaLabel"] == "Open DNS filtering"


def test_verdict_button_is_not_pinned_shut_in_the_template() -> None:
    src = _TEMPLATE.read_text(encoding="utf-8")
    cta = re.search(r"<a id=\"verdict-cta\"[^>]*>", src)
    assert cta, "verdict-cta missing from the template"
    assert "display: none" not in cta.group(0)
    assert "hidden" in cta.group(0).split("class=")[1]


def test_status_dot_has_a_colour_per_state() -> None:
    src = _TEMPLATE.read_text(encoding="utf-8")
    dot = re.search(r"<span id=\"verdict-dot\"[^>]*>", src)
    assert dot and "verdict-dot" in dot.group(0)
    css = _CSS.read_text(encoding="utf-8")
    for state in ("loading", "safe", "attention", "action"):
        assert re.search(
            rf'\.overview-card\[data-verdict-state="{state}"\]\s*\{{\s*--verdict-accent',
            css,
        ), f"no accent for {state}"


def test_legend_names_every_card_and_links_to_it() -> None:
    src = _TEMPLATE.read_text(encoding="utf-8")
    legend = re.search(
        r'<dialog id="overview-legend-dialog".*?</dialog>', src, re.DOTALL
    )
    assert legend, "legend missing"
    links = re.findall(r'href="#([a-z0-9-]+-title)"', legend.group(0))
    card_titles = re.findall(r'<h3 id="([a-z0-9-]+-title)" class="bento-title"', src)
    assert card_titles, "no bento card titles found"
    assert sorted(links) == sorted(
        card_titles
    ), f"legend links {sorted(links)} != card titles {sorted(card_titles)}"
    descriptions = re.findall(
        r'<span class="overview-legend-desc">\{\{ _\((["\'])(.+?)\1\) \}\}',
        legend.group(0),
    )
    assert len(descriptions) == len(card_titles)
    for _q, text in descriptions:
        assert text.endswith("."), text
        assert len(text.split()) <= 20, f"legend entry too long: {text}"


def test_legend_is_a_popup_opened_from_the_card() -> None:
    src = _TEMPLATE.read_text(encoding="utf-8")
    assert '<details id="overview-legend"' not in src
    button = re.search(r'<button[^>]*id="overview-legend-open"[^>]*>', src)
    assert button, "legend trigger missing"
    assert 'aria-controls="overview-legend-dialog"' in button.group(0)
    assert 'aria-haspopup="dialog"' in button.group(0)
    assert re.search(r'<dialog id="overview-legend-dialog" class="modal', src)


def test_legend_dialog_opens_and_a_link_jumps_to_its_card(cases: dict) -> None:
    c = cases["legend_dialog_flow"]
    assert c["log"] == [
        "showModal",
        "close",
        "scroll:zones-title",
        "focus:zones-title",
    ]
    assert c["prevented"] is True
    assert c["triggerListeners"] == 1, "a second bind must not stack listeners"
    assert c["openAfter"] is False


def _pill_texts(case: dict) -> list[str]:
    return [p["text"] for p in case["connPills"]]


def test_admin_phone_on_wifi_is_counted_as_wifi(cases: dict) -> None:
    assert _pill_texts(cases["en_admin_phone_on_wifi"]) == ["Wi-Fi 1", "Ethernet 0"]


def test_a_certificate_label_is_never_counted_as_ethernet(cases: dict) -> None:
    assert _pill_texts(cases["en_legacy_certificate_label"]) == [
        "Wi-Fi 0",
        "Ethernet 0",
        "Unknown 1",
    ]
    assert _pill_texts(cases["pl_legacy_certificate_label"]) == [
        "Wi-Fi 2",
        "Ethernet 0",
        "Nieznane 1",
    ]


def test_overview_card_sits_outside_the_draggable_grid() -> None:
    src = _TEMPLATE.read_text(encoding="utf-8")
    overview_at = src.index('<section id="overview"')
    grid_at = src.index('<div class="bento-grid"')
    assert overview_at < grid_at
    section = src[overview_at:grid_at]
    assert "draggable" not in section
    assert "bento-resize-btn" not in section


def test_pills_change_when_one_input_changes(cases: dict) -> None:
    assert "Self-checks 7/7[ok]" in _pills(cases["en_safe"])
    assert "Self-checks 6/7[warn]" in _pills(cases["en_degraded_one_failing_check"])


def test_rendered_pills_replace_the_server_placeholder(cases: dict) -> None:
    placeholder = cases["template_placeholder"]["placeholder"]
    assert placeholder, "the template placeholder must exist for the no-JS paint"
    for name in (
        "en_safe",
        "en_degraded_one_failing_check",
        "en_dns_failopen",
        "pl_safe",
    ):
        assert cases[name]["summary"] != placeholder, name
    assert cases["en_no_data"]["summary"] == placeholder


def test_legend_names_match_the_card_headings() -> None:
    src = _TEMPLATE.read_text(encoding="utf-8")
    headings = dict(
        re.findall(
            r'<h3 id="([a-z0-9-]+-title)" class="bento-title">\{\{ _\(\'([^\']+)\'\) \}\}',
            src,
        )
    )
    legend = re.search(
        r'<dialog id="overview-legend-dialog".*?</dialog>', src, re.DOTALL
    )
    assert legend
    names = dict(
        re.findall(
            r'href="#([a-z0-9-]+-title)">\{\{ _\(\'([^\']+)\'\) \}\}</a>',
            legend.group(0),
        )
    )
    assert names == headings
    for title in headings.values():
        assert title not in {
            "System",
            "Environment",
            "Cryptography",
            "Traffic",
            "Zones",
            "DNS Analytics",
        }, title


def test_cold_boot_says_it_is_collecting_data(cases: dict) -> None:
    c = cases["en_warmup_cold_boot"]
    assert c["state"] == "warming"
    assert c["headline"] == "Collecting data after restart"
    assert c["internetChip"] == "Checking…"
    assert c["warmupNote"] == "0 of 6 checks ready"
    assert c["ctaHidden"] is True
    assert "No internet" not in c["summary"]
    assert not c["leaksKey"]


def test_offline_probe_during_the_grace_is_not_a_fault_yet(cases: dict) -> None:
    c = cases["en_warmup_offline_probe"]
    assert c["state"] == "warming"
    assert c["warmupNote"] == "5 of 6 checks ready"


def test_a_healthy_router_leaves_the_grace_at_once(cases: dict) -> None:
    c = cases["en_warmup_settled_early"]
    assert c["state"] == "safe"
    assert c["headline"] == "All good"


def test_a_fault_that_outlives_the_grace_is_reported(cases: dict) -> None:
    c = cases["en_warmup_over_still_offline"]
    assert c["state"] == "action"
    assert c["headline"] == "No internet"
    assert c["internetChip"] == "No connection"


def test_a_server_event_wins_over_the_grace(cases: dict) -> None:
    c = cases["en_warmup_server_event_wins"]
    assert c["state"] == "action"
    assert c["headline"] == "Update failed"


def test_cold_boot_in_polish(cases: dict) -> None:
    c = cases["pl_warmup_cold_boot"]
    assert c["state"] == "warming"
    assert c["headline"] == "Zbieranie danych po ponownym uruchomieniu"
    assert c["warmupNote"] == "Gotowe kontrole: 0 z 6"
    assert not c["leaksKey"]


def test_warmup_box_hides_with_the_attribute() -> None:
    css = _CSS.read_text(encoding="utf-8")
    assert ".overview-warmup[hidden] { display: none; }" in css
    assert 'id="verdict-warmup"' in _TEMPLATE.read_text(encoding="utf-8")


def test_overview_stats_three_columns_on_laptops() -> None:
    css = _CSS.read_text(encoding="utf-8")
    base_rule = re.search(
        r"\.overview-stats\s*\{\s*display:\s*grid;\s*grid-template-columns:\s*([^;]+);",
        css,
    )
    assert base_rule, ".overview-stats rule missing"
    assert base_rule.group(1).strip() == "repeat(3, minmax(0, 1fr))"
    media_900 = re.search(
        r"@media\s*\(max-width:\s*900px\)\s*\{\s*\.overview-card.*?\n\}",
        css,
        re.DOTALL,
    )
    assert media_900, "@media (max-width: 900px) overview block missing"
    assert ".overview-stats" not in media_900.group(0)


def test_technical_cards_and_legend_use_three_columns_on_laptops() -> None:
    css = _CSS.read_text(encoding="utf-8")
    js = (_ROOT / "router/api" / "static" / "js" / "admin-dashboard.js").read_text(
        encoding="utf-8"
    )
    tpl = _TEMPLATE.read_text(encoding="utf-8")

    bento_grid = re.search(r"\.bento-grid\s*\{[^}]*\}", css)
    assert bento_grid and "width: 100%" in bento_grid.group(0)

    legend_rule = re.search(
        r"\.overview-legend-list\s*\{[^}]*grid-template-columns:\s*([^;]+);",
        css,
    )
    assert legend_rule and legend_rule.group(1).strip() == "repeat(3, minmax(0, 1fr))"

    card_ids = re.findall(r'class="bento-card[^"]*"\s+data-card-id="([^"]+)"', tpl)
    assert card_ids[:6] == [
        "next-action",
        "system",
        "device-pulse",
        "zones",
        "security-threats",
        "recent-activity",
    ]
    assert card_ids[6:] == [
        "environment",
        "crypto-pqc",
        "dns-analytics",
        "ai-access",
        "traffic",
        "storyline-strip",
    ]

    assert "card.style.removeProperty('--bento-col-start')" in js


def test_partial_refresh_keeps_readings_but_new_failures_win(cases: dict) -> None:
    case = cases["en_partial_refresh_keeps_last_readings"]
    assert case["state"] == "refreshing"
    assert case["retainedBlocked"] == 340
    assert "last readings" in case["detail"]
    assert case["confirmedFailure"] == "action"
