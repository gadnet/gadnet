import gettext
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.pwa import pwa_router
from api.admin.routes.settings_schema import SECTION_LABELS, SECTION_ORDER, SECTION_TABS
from api.admin.voice.inventory_index import normalized
from api.admin.voice.panel_guide import (
    _PANEL_STATUS_OPERATIONS,
    PANEL_DASHBOARD_VIEWS,
    PANEL_DESTINATIONS,
    PANEL_PAGES,
    PANEL_SECTIONS,
    answer,
    destinations_for_statuses,
    navigation_examples,
)

_SECTION_TEMPLATES = {
    "ai-access": ("ai_access.html",),
    "devices": ("devices.html",),
    "printing": ("printing.html",),
    "cameras": ("cameras.html",),
    "anomaly": (
        "anomaly.html",
        "partials/anomaly_blocking.html",
        "partials/anomaly_settings.html",
    ),
    "network-map": ("network_map.html",),
    "ports": ("ports.html",),
    "settings": ("admin_settings.html",),
    "remote-network": ("remote_network.html",),
    "dns-filter": ("dns_filter.html",),
    "certificates": ("admin_certificates.html",),
    "internet-access": ("internet_access.html",),
    "push-protection": ("push_protection.html",),
    "privacy": ("privacy.html",),
    "recovery": ("recovery.html",),
    "users": ("users.html", "partials/users_access.html"),
}
_TAB_ATTRIBUTES = {
    "ai-access": "data-tab",
    "devices": "data-devices-tab",
    "dns-filter": "data-tab",
    "certificates": "data-cert-tab",
    "internet-access": "data-tab",
    "push-protection": "data-pp-tab",
}


def test_normalized_navigation_aliases_point_to_one_destination():
    topics: dict[str, set[str]] = {}
    for destination in PANEL_DESTINATIONS:
        for label in (destination.pl, destination.en, *destination.aliases):
            topics.setdefault(normalized(label), set()).add(destination.path)
    assert {topic: paths for topic, paths in topics.items() if len(paths) > 1} == {}


def test_contextual_panel_topics_use_registered_statuses_and_navigation():
    from api.admin.voice.assistant_models import READ_OPERATIONS

    operations = [op for group in _PANEL_STATUS_OPERATIONS.values() for op in group]
    assert len(operations) == len(set(operations))
    assert set(operations) <= READ_OPERATIONS
    for topic, group in _PANEL_STATUS_OPERATIONS.items():
        reads = (
            (op, "inbound" if op == "get_wireguard_status" else None) for op in group
        )
        (page,) = destinations_for_statuses(reads)
        path = answer(f"Open section {topic}", "en")["details"]["navigation"]["path"]
        assert path == f"/admin/{page.path}"
    assert (
        destinations_for_statuses(
            [("get_geoblock_status", None), ("get_redis_health", None)]
        )
        == ()
    )
    assert (
        destinations_for_statuses(
            [("get_dhcp_pool_status", None), ("get_dhcp_lease_limit", None)]
        )
        == ()
    )
    assert (
        destinations_for_statuses(
            [
                ("get_dns_upstream_resolvers", None),
                ("get_client_dns_decision", "example.com"),
            ]
        )
        == ()
    )
    assert destinations_for_statuses([("get_dns_category_sources", None)]) == ()
    for language, prompt in (
        ("pl", "Gdzie znajdę pule DHCP?"),
        ("en", "Where can I find the DHCP pools?"),
    ):
        reply = answer(prompt, language)
        assert reply["details"]["navigation"]["path"] == "/admin/zones"


@pytest.mark.parametrize(
    ("language", "prompt", "path"),
    [
        ("pl", "Gdzie znajdę wyjątki DNSSEC?", "upstream"),
        ("en", "Where can I find the DoH listener?", "upstream"),
        ("pl", "Gdzie ustawić SafeSearch?", "zones"),
        ("en", "Where do I configure SafeSearch?", "zones"),
    ],
)
def test_direct_dns_navigation_resolves_the_configuration_tab(language, prompt, path):
    reply = answer(prompt, language)
    assert reply["details"]["navigation"]["path"] == f"/admin/dns-filter#{path}"


@pytest.mark.parametrize(
    ("prompt", "path"),
    [
        ("Jak dodać domownika?", "/admin/?tab=start"),
        ("Tryb nauki", "/admin/?tab=rules"),
        ("Jak ustawić ciszę nocną?", "/admin/?tab=rules"),
        ("Włącz tarczę bankową", "/admin/?tab=rules"),
        ("Usuń domownika", "/admin/users#users-content"),
        ("Jak włączyć bezpieczne wyszukiwanie?", "/admin/dns-filter#safesearch-panel"),
        ("Zablokuj kraj", "/admin/settings#settings-geoblock"),
        ("Kto jest zalogowany", "/admin/active-sessions"),
        ("Jak utworzyć frazę odzyskiwania?", "/admin/recovery#recovery-seed-title"),
    ],
)
def test_household_requests_lead_where_the_chameleon_leads(prompt, path):
    assert answer(prompt, "pl")["details"]["navigation"]["path"] == path


@pytest.mark.parametrize(
    ("language", "prompt"),
    [("pl", "Otwórz Rodzinny DNS"), ("en", "Open Family DNS")],
)
def test_family_dns_short_command_opens_settings(language, prompt):
    reply = answer(prompt, language)
    assert (
        reply["details"]["navigation"]["path"]
        == "/admin/settings#settings-section-family_dns"
    )


def test_help_examples_resolve_to_every_catalog_destination_in_both_languages():
    from api.admin.voice.assistant_session import is_critical_request

    for destination, example in zip(
        PANEL_DESTINATIONS, navigation_examples(), strict=True
    ):
        path = f"/admin/{destination.path}" if destination.path else "/admin"
        if destination.path == "/auth/emergency-recovery":
            path = destination.path
        assert example["keywords"] == destination.aliases
        for language, prompt in (("pl", example["pl"]), ("en", example["en"])):
            assert not is_critical_request(prompt), prompt
            assert answer(prompt, language)["details"]["navigation"]["path"] == path


@pytest.mark.parametrize(
    ("pl", "en", "pl_control", "en_control"),
    [
        (
            "Pokaż moje konto domownika",
            "Show my household account",
            "Moje konto",
            "My account",
        ),
        (
            "Sprawdź gdzie jestem zalogowany jako domownik",
            "Check where I am signed in as a household member",
            "Moje urządzenia",
            "My devices",
        ),
        (
            "Zakończ moje logowanie w portalu domowników",
            "End my network sign-in in the household portal",
            "Zakończ logowanie",
            "End sign-in",
        ),
        (
            "Pokaż dostępne dla mnie usługi w sieci domowej",
            "Show the home network services available to me",
            "Usługi w sieci domowej",
            "Services in the home network",
        ),
        (
            "Jak sparować moją przeglądarkę GADNET?",
            "How do I pair my GADNET Browser?",
            "Sparuj zainstalowaną aplikację",
            "Pair the installed app",
        ),
        (
            "Jak poprosić o odblokowanie strony?",
            "How can I ask my guardian to unblock a site?",
            "Wyślij prośbę",
            "Send request",
        ),
        (
            "Pokaż moje prośby o odblokowanie",
            "Show my unlock requests",
            "Moje prośby",
            "My requests",
        ),
    ],
)
def test_member_workflow_guides_return_member_sign_in(pl, en, pl_control, en_control):
    from api.admin.voice.assistant_session import is_critical_request

    for language, prompt, control in (("pl", pl, pl_control), ("en", en, en_control)):
        assert not is_critical_request(prompt)
        result = answer(prompt, language)
        assert (
            result["details"]["navigation"]["path"]
            == "/admin/onboarding-page?view=signin"
        )
        assert control in result["message"]
        assert not result.get("confirmation_token")


def test_guide_matches_registered_admin_pages_and_sidebar():
    root = Path(__file__).resolve().parents[2]
    template = root / "router/api/templates/partials/admin_header.html"
    sidebar_paths = set(
        re.findall(
            r'href="(/admin(?:/[a-z-]+)?)"', template.read_text(encoding="utf-8")
        )
    )
    paths = {f"/admin/{page.path}" if page.path else "/admin" for page in PANEL_PAGES}
    get_routes = {
        route.path.rstrip("/") for route in pwa_router.routes if "GET" in route.methods
    }
    assert paths == sidebar_paths | {"/admin/wp-agents"}
    assert paths <= get_routes


def test_certificate_link_renders_when_the_pq_intermediate_is_inaccessible(monkeypatch):
    from api.auth.dependencies import get_current_user_from_request
    from api.auth.models import User
    from api.certificates import algorithms, openssl_cli
    from api.infrastructure.logging.audit_logger import audit_logger

    unavailable_path = Mock()
    unavailable_path.stat.side_effect = PermissionError("restricted test path")
    security = SimpleNamespace(
        CA_PQ_ENABLED=True, CA_PQ_INTERMEDIATE_CERT_PATH="/fixture/intermediate.crt"
    )
    monkeypatch.setattr(algorithms, "Path", Mock(return_value=unavailable_path))
    monkeypatch.setattr(
        algorithms, "get_config", lambda: SimpleNamespace(security=security)
    )
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    monkeypatch.setattr(audit_logger, "log_authorization_failure", AsyncMock())

    app = FastAPI()
    app.include_router(pwa_router)
    user = User(
        username="admin",
        full_name="Test Admin",
        email="admin@example.test",
        hashed_password="unused",
        roles=["admin"],
    )
    app.dependency_overrides[get_current_user_from_request] = lambda: user
    with TestClient(app) as client:
        for language, question in (
            ("pl", "Gdzie znajdę Certyfikaty?"),
            ("en", "Where can I find Certificates?"),
        ):
            target = answer(question, language)["details"]["navigation"]["path"]
            response = client.get(target)
            assert response.status_code == 200
            assert response.template.name == "admin_certificates.html"
            assert response.context["pq_supported"] is False
            assert response.context["pq_unavailable_reason"] == (
                "pq_intermediate_unavailable"
            )
            assert "restricted test path" not in response.text

        assert unavailable_path.stat.call_count == 2
        assert algorithms.pq_supported() is False
        user = user.model_copy(update={"roles": ["user"]})
        assert client.get("/admin/certificates").status_code == 403
        assert unavailable_path.stat.call_count == 3


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Gdzie ustawić stały adres IP?", "pl"),
        ("Where can I configure a DHCP reservation?", "en"),
    ],
)
def test_fixed_ip_configuration_opens_the_devices_page(prompt, language):
    result = answer(prompt, language)
    assert result["details"]["navigation"]["path"] == "/admin/devices#network"
    assert ("Stały adres IP" if language == "pl" else "Fixed IP address") in result[
        "message"
    ]


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Wyłącz mTLS", "pl"),
        ("Gdzie włączyć mTLS?", "pl"),
        ("Disable mTLS", "en"),
        ("Where can I enable mTLS?", "en"),
    ],
)
async def test_mtls_changes_open_the_existing_certificate_settings(prompt, language):
    from api.admin.voice.assistant_session import plan

    reply = await plan(
        None, prompt, uuid4(), None, SimpleNamespace(username="mtls-test"), language
    )
    assert reply["success"]
    assert set(reply["details"]) == {"navigation"}
    assert reply["details"]["navigation"]["path"] == "/admin/certificates#mtls"
    assert not reply.get("confirmation_token")


@pytest.mark.parametrize(
    ("prompt", "language", "path"),
    [
        ("Jak odzyskać dostęp do rutera?", "pl", "/auth/emergency-recovery"),
        ("Nie mogę zalogować się jako administrator", "pl", "/auth/emergency-recovery"),
        ("How do I regain admin access?", "en", "/auth/emergency-recovery"),
        ("I can’t log in as the administrator", "en", "/auth/emergency-recovery"),
        (
            "Gdzie utworzyć frazę odzyskiwania konta?",
            "pl",
            "/admin/recovery#recovery-seed-title",
        ),
        (
            "Where can I create a recovery phrase?",
            "en",
            "/admin/recovery#recovery-seed-title",
        ),
    ],
)
def test_recovery_navigation_distinguishes_sign_in_from_preparation(
    prompt, language, path
):
    result = answer(prompt, language)
    assert result["details"]["navigation"]["path"] == path
    if path == "/auth/emergency-recovery":
        assert (
            "tylko w formularzu" if language == "pl" else "only in that form"
        ) in result["message"]


def test_guide_matches_the_home_hub_views():
    root = Path(__file__).resolve().parents[2]
    script = (root / "router/api/static/js/dashboard-hub.js").read_text(
        encoding="utf-8"
    )
    views = re.search(r"const VIEW_LIST = \[([^\]]+)\]", script)
    assert views
    expected = {f"?tab={name}" for name in re.findall(r"'([a-z]+)'", views[1])}
    assert {view.path for view in PANEL_DASHBOARD_VIEWS} == expected
    voice = (root / "router/api/static/js/admin-dashboard-voice.js").read_text(
        encoding="utf-8"
    )
    for path in (*expected, "?view=aura", "onboarding-page?view=signin"):
        assert f"'/admin/{path}'" in script
        assert f"'/admin/{path}'" in voice


def test_dashboard_devices_and_device_management_are_different_destinations():
    assert (
        answer("Gdzie znajdę urządzenia na pulpicie?", "pl")["details"]["navigation"][
            "path"
        ]
        == "/admin/?tab=home"
    )
    assert (
        answer("Open page Devices", "en")["details"]["navigation"]["path"]
        == "/admin/devices"
    )


def test_guide_covers_every_settings_card():
    root = Path(__file__).resolve().parents[2]
    template = (root / "router/api/templates/admin_settings.html").read_text(
        encoding="utf-8"
    )
    fixed_cards = set(re.findall(r'<section\b[^>]*\bid="(settings-[\w-]+)"', template))
    schema_cards = {f"settings-section-{section}" for section in SECTION_ORDER}
    destinations = {
        section.path.split("#", 1)[1]
        for section in PANEL_SECTIONS
        if section.path.startswith("settings#settings-")
    }

    assert destinations == fixed_cards | schema_cards
    assert set(SECTION_TABS) == set(SECTION_ORDER)
    for tab in set(SECTION_TABS.values()):
        assert f'data-settings-tab-host="{tab}"' in template


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Wyczyść historię asystenta", "pl"),
        ("Jak wyczyścić historię rozmów?", "pl"),
        ("Clear my assistant history", "en"),
        ("How do I clear assistant history?", "en"),
    ],
)
async def test_history_clear_questions_open_dashboard_without_a_plan(prompt, language):
    from api.admin.voice.assistant_session import plan

    result = await plan(
        None, prompt, uuid4(), None, SimpleNamespace(username="history-guide"), language
    )
    assert result["success"]
    assert set(result["details"]) == {"navigation"}
    assert result["details"]["navigation"]["path"] == "/admin/?view=aura"
    assert ("„Wyczyść”" if language == "pl" else "“Clear”") in result["message"]
    assert not result.get("confirmation_token")


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Gdzie włączyć Piper?", "pl"),
        ("Jak włączyć odczytywanie odpowiedzi?", "pl"),
        ("Wyłącz syntezę mowy Piper", "pl"),
        ("Gdzie wyłączyć Piper?", "pl"),
        ("Where can I enable Piper?", "en"),
        ("How do I turn on spoken replies?", "en"),
        ("Disable speech synthesis", "en"),
    ],
)
async def test_piper_commands_open_settings_without_proposing_a_change(
    prompt, language
):
    from api.admin.routes.settings_schema import get_field
    from api.admin.voice.assistant_session import plan

    field = get_field("VOICE_ASSISTANT_VOICE_FEEDBACK")
    assert field and field.section == "voice_assistant"
    result = await plan(
        None, prompt, uuid4(), None, SimpleNamespace(username="piper-test"), language
    )
    assert result["success"]
    assert set(result["details"]) == {"navigation"}
    assert result["details"]["navigation"]["path"] == (
        "/admin/settings#settings-section-voice_assistant"
    )
    assert not result.get("confirmation_token")
    catalog = gettext.translation(
        "messages",
        localedir=Path(__file__).resolve().parents[2] / "router/locale",
        languages=[language],
        fallback=language == "en",
    )
    label = catalog.gettext(field.label_key)
    if language == "pl":
        section = catalog.gettext(SECTION_LABELS[field.section]["label"])
        assert section == "Asystent głosowy"
        assert label == "Odczytywanie odpowiedzi"
        assert section in result["message"]
    assert label in result["message"]


@pytest.mark.parametrize(
    "prompt, language, fragment",
    [
        ("Gdzie znajdę raport CVE?", "pl", "updates-cve-details"),
        ("Where can I review router vulnerabilities?", "en", "updates-cve-details"),
        ("Gdzie sprawdzę spis pakietów routera?", "pl", "updates-sbom-details"),
        ("Where can I find the SBOM?", "en", "updates-sbom-details"),
    ],
)
def test_vulnerability_and_inventory_links_open_the_correct_disclosure(
    prompt, language, fragment
):
    root = Path(__file__).resolve().parents[2]
    template = (root / "router/api/templates/admin_settings.html").read_text(
        encoding="utf-8"
    )
    assert re.search(rf'<details\b[^>]*\bid="{fragment}"', template)
    reply = answer(prompt, language)
    assert reply["details"]["navigation"]["path"] == f"/admin/settings#{fragment}"


@pytest.mark.parametrize("page", [*_TAB_ATTRIBUTES, "users"])
def test_guide_covers_every_primary_tab_in_tabbed_panel(page):
    root = Path(__file__).resolve().parents[2] / "router/api/templates"
    expected: set[str] = set()
    for template in _SECTION_TEMPLATES[page]:
        markup = (root / template).read_text(encoding="utf-8")
        for button in re.findall(r'<button\b[^>]*\brole="tab"[^>]*>', markup):
            if page == "users":
                target = re.search(r'\baria-controls="(users-[a-z]+-panel)"', button)
            else:
                target = re.search(rf'\b{_TAB_ATTRIBUTES[page]}="([a-z-]+)"', button)
            if target:
                fragment = target[1]
                if fragment == "users-accounts-panel":
                    fragment = "users-content"
                expected.add(f"{page}#{fragment}")
    assert expected
    assert expected <= {section.path for section in PANEL_SECTIONS}


@pytest.mark.parametrize("page", ["dns-filter", "certificates"])
def test_guide_covers_every_nested_tab_in_panel(page):
    root = Path(__file__).resolve().parents[2] / "router/api/templates"
    expected: set[str] = set()
    for template in _SECTION_TEMPLATES[page]:
        markup = (root / template).read_text(encoding="utf-8")
        for button in re.findall(r'<button\b[^>]*\brole="tab"[^>]*>', markup):
            if re.search(rf'\b{_TAB_ATTRIBUTES[page]}="', button):
                continue
            child = re.search(r'\baria-controls="([a-z-]+)"', button)
            assert child, button
            expected.add(f"{page}#{child[1]}")
    assert expected
    assert expected <= {section.path for section in PANEL_SECTIONS}


@pytest.mark.parametrize("page", PANEL_PAGES, ids=lambda page: page.path or "dashboard")
def test_every_page_can_be_found_in_both_languages(page):
    path = f"/admin/{page.path}" if page.path else "/admin"
    polish = answer(f"Gdzie znajdę {page.pl}?", "pl")
    english = answer(f"Where can I find {page.en}?", "en")
    assert polish["details"]["navigation"] == {"path": path, "label": page.pl}
    assert english["details"]["navigation"] == {"path": path, "label": page.en}


@pytest.mark.parametrize("section", PANEL_SECTIONS, ids=lambda section: section.path)
def test_linked_sections_exist_and_can_be_found_in_both_languages(section):
    root = Path(__file__).resolve().parents[2]
    page, fragment = section.path.split("#")
    assert page in {entry.path for entry in PANEL_PAGES}
    if page == "anomaly":
        script = root / "router/api/static/js/anomaly-page.js"
        assert f"'{fragment}'" in script.read_text(encoding="utf-8")
        workspace = root / "router/api/static/js/anomaly-workspace.js"
        assert f"'{fragment}':" in workspace.read_text(encoding="utf-8")
    if page == "settings" and fragment.startswith("settings-section-"):
        assert fragment.removeprefix("settings-section-") in SECTION_ORDER
    else:
        attribute = _TAB_ATTRIBUTES.get(page, "id")
        assert any(
            re.search(
                rf'\b(?:{attribute}|id)="{re.escape(fragment)}"',
                (root / "router/api/templates" / file).read_text(encoding="utf-8"),
            )
            for file in _SECTION_TEMPLATES[page]
        )
    for language, prompt, label in (
        ("pl", f"Gdzie znajdę {section.pl}?", section.pl),
        ("en", f"Where can I find {section.en}?", section.en),
    ):
        reply = answer(prompt, language)
        assert reply["details"]["navigation"] == {
            "path": f"/admin/{section.path}",
            "label": label,
        }


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy mam włączony VPN?",
        "Gdzie włączyć VPN i zablokuj laptopa",
        "Where can I configure Wi-Fi and change the router password?",
        "Otwórz sekcję //example.org/admin",
        "Gdzie znajdę DNS? Pokaż polityki",
        "Zwolnij blokadę IPS dla Laptopa",
        "Resolve anomaly alert 123 and disable the firewall",
        "Where can I release an IPS block and disable the firewall?",
        "Otwórz sekcję /admin/anomaly#anomaly-alerts-label",
        "Where can I create a VPN client and disable the firewall?",
        "Usuń dane osobowe",
        "Zsynchronizuj przełączniki",
        "Dodaj klucz publiczny SSH",
        "Włącz logowanie root przez SSH",
        "Where can I add an SSH public key and restart the router?",
        "Change the rate limits",
        "Włącz geoblokadę",
        "Wyślij wiadomość do domownika",
        "Send a message to a household member",
        "Where can I send a message to a household member and restart the router?",
        "Podpisz zewnętrzny CSR",
        "Sign an external CSR",
        "Where can I sign an external CSR and restart the router?",
    ],
)
def test_guide_does_not_consume_read_and_change_requests(prompt):
    assert answer(prompt, "pl") is None


@pytest.mark.parametrize(
    ("prompt", "language", "path"),
    [
        ("Gdzie znajdę dostęp do witryn domownika?", "pl", "users#users-access-panel"),
        ("Where can I find the outgoing VPN?", "en", "internet-access#wireguard"),
        ("Gdzie wyślę wiadomość do domownika?", "pl", "push-protection#message"),
        (
            "Where can I send a message to a household member?",
            "en",
            "push-protection#message",
        ),
        ("Gdzie znajdę wyjątki DNS dla urządzeń?", "pl", "dns-filter#devices"),
        ("Where can I find the AI access preview?", "en", "ai-access#preview"),
    ],
)
def test_common_tab_questions_return_standalone_navigation(prompt, language, path):
    result = answer(prompt, language)
    assert result["details"]["navigation"]["path"] == f"/admin/{path}"
    assert not result.get("confirmation_token")


@pytest.mark.parametrize(
    ("prompt", "language", "path"),
    [
        ("Gdzie dodam nazwaną listę DNS?", "pl", "dns-filter#subtab-named-lists"),
        ("Gdzie dodam regułę warunkową DNS?", "pl", "dns-filter#conditional-rules"),
        (
            "Where can I find zone TLS fingerprint policy?",
            "en",
            "dns-filter#tls-fp-zones",
        ),
        (
            "Gdzie przejrzę historię reguł warunkowych DNS?",
            "pl",
            "dns-filter#conditional-log",
        ),
        ("Where can I sign an external CSR?", "en", "certificates#custom-tab-csr"),
        (
            "Gdzie zaimportuję certyfikat lokalny?",
            "pl",
            "certificates#local-tab-import",
        ),
    ],
)
def test_nested_tab_questions_return_navigation_without_a_plan(prompt, language, path):
    result = answer(prompt, language)
    assert result["details"]["navigation"]["path"] == f"/admin/{path}"
    assert not result.get("confirmation_token")


@pytest.mark.parametrize(
    "prompt",
    [
        "Dodaj klucz publiczny SSH",
        "Włącz logowanie root przez SSH",
        "Where can I add an SSH public key and restart the router?",
    ],
)
def test_ssh_changes_and_compound_requests_remain_protected(prompt):
    from api.admin.voice.assistant_session import is_critical_request

    assert is_critical_request(prompt)


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Gdzie dodam przełącznik po SNMPv3?", "pl"),
        ("Gdzie zsynchronizuję przełączniki?", "pl"),
        ("Where can I sync switches?", "en"),
        ("Where can I configure switch ports?", "en"),
    ],
)
def test_switch_management_directions_point_to_the_ports_section(prompt, language):
    assert answer(prompt, language)["details"]["navigation"]["path"] == (
        "/admin/ports#switches-title"
    )


@pytest.mark.parametrize(
    ("prompt", "language"),
    [("Gdzie skonfiguruję PPPoE?", "pl"), ("Where can I change WAN mode?", "en")],
)
def test_wan_settings_directions_point_to_the_router_ports(prompt, language):
    assert answer(prompt, language)["details"]["navigation"]["path"] == (
        "/admin/ports#ports-panel-title"
    )


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Gdzie znajdę diagnostykę portów?", "pl"),
        ("Where are the port warnings?", "en"),
    ],
)
def test_port_diagnostic_directions_point_to_the_checks(prompt, language):
    assert answer(prompt, language)["details"]["navigation"]["path"] == (
        "/admin/ports#ports-checks-title"
    )


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Gdzie potwierdzę zmianę WAN?", "pl"),
        ("Where can I confirm the WAN port change?", "en"),
    ],
)
def test_wan_confirmation_guide_points_to_the_panel_control(prompt, language):
    assert answer(prompt, language)["details"]["navigation"]["path"] == (
        "/admin/ports#ports-switch"
    )


@pytest.mark.parametrize(
    ("prompt", "language", "label"),
    [
        ("Sprawdź teraz aktualizacje", "pl", "Sprawdź teraz"),
        ("Check for updates now", "en", "Check now"),
    ],
)
def test_update_check_guide_points_to_the_panel_control(prompt, language, label):
    result = answer(prompt, language)
    assert result["details"]["navigation"]["path"] == (
        "/admin/settings#updates-check-btn"
    )
    assert label in result["message"]
    assert not result.get("requires_confirmation")


@pytest.mark.parametrize(
    ("pl", "en", "control_id", "pl_label", "en_label"),
    [
        (
            "Jak zainstalować aktualizację routera?",
            "How do I install the router update?",
            "updates-install-btn",
            "Zainstaluj teraz",
            "Install now",
        ),
        (
            "Jak zaplanować aktualizację?",
            "How can I schedule the update?",
            "updates-reboot-window-label",
            "W najbliższym oknie serwisowym",
            "In the next maintenance window",
        ),
        (
            "Jak anulować zaplanowaną aktualizację?",
            "How do I cancel the scheduled update?",
            "updates-schedule-cancel-btn",
            "Anuluj zaplanowaną aktualizację",
            "Cancel scheduled update",
        ),
        (
            "Jak przygotować aktualizację z karty SD?",
            "How do I prepare the SD card update?",
            "updates-offline-prepare-btn",
            "Przygotuj do instalacji z karty SD",
            "Prepare for installation from the SD card",
        ),
        (
            "Gdzie pobrać program do aktualizacji karty SD?",
            "Where can I download the SD card updater?",
            "updates-offline-dl-btn",
            "Pobierz program",
            "Download the program",
        ),
        (
            "Gdzie pobrać instrukcję aktualizacji z karty SD?",
            "Where can I download the SD card update guide?",
            "updates-offline-guide-btn",
            "Pobierz instrukcję",
            "Download the guide",
        ),
        (
            "Jak potwierdzić klucz podpisywania aktualizacji?",
            "How do I confirm the update signing key?",
            "updates-key-trust-btn",
            "Zaufaj temu kluczowi",
            "Trust this key",
        ),
        (
            "Jak odrzucić nowy klucz aktualizacji?",
            "How do I reject the update signing key?",
            "updates-key-reject-btn",
            "Odrzuć",
            "Discard",
        ),
        (
            "Jak połączyć router z serwerem aktualizacji?",
            "How do I connect the router to the update server?",
            "updates-connect-btn",
            "Połącz z serwerem aktualizacji",
            "Connect to the update server",
        ),
    ],
)
async def test_update_action_opens_the_corresponding_admin_control(
    pl, en, control_id, pl_label, en_label
):
    from api.admin.voice.assistant_session import plan

    root = Path(__file__).resolve().parents[2]
    template = (root / "router/api/templates/admin_settings.html").read_text(
        encoding="utf-8"
    )
    translations = (root / "router/locale/pl/LC_MESSAGES/messages.po").read_text(
        encoding="utf-8"
    )
    control = template.split(f'id="{control_id}"', 1)[1].split("<", 1)[0]
    assert f"_('{en_label}')" in control
    assert f'msgid "{en_label}"\nmsgstr "{pl_label}"' in translations
    user = SimpleNamespace(username="update-guide")
    for language, prompt, label in (("pl", pl, pl_label), ("en", en, en_label)):
        result = await plan(None, prompt, uuid4(), None, user, language)
        assert result["success"] and label in result["message"]
        assert set(result["details"]) == {"navigation"}
        linked_control = {
            "updates-reboot-window-label": "updates-install-btn",
            "updates-offline-dl-btn": "updates-offline-platform",
            "updates-key-trust-btn": "updates-keys-line",
            "updates-key-reject-btn": "updates-keys-line",
        }.get(control_id, control_id)
        assert f'id="{linked_control}"' in template
        assert result["details"]["navigation"]["path"] == (
            f"/admin/settings#{linked_control}"
        )
        assert not result.get("confirmation_token")


@pytest.mark.parametrize(
    ("prompt", "language", "path"),
    [
        ("Gdzie znajdę eksport danych?", "pl", "/admin/privacy#privacy-subject-title"),
        ("Where do I find data export?", "en", "/admin/privacy#privacy-subject-title"),
        ("Gdzie zaimportuję GeoIP?", "pl", "/admin/settings#settings-geoblock"),
        (
            "Where can I configure geo-blocking?",
            "en",
            "/admin/settings#settings-geoblock",
        ),
        ("Gdzie zmienię dostęp do API?", "pl", "/admin/network-access"),
        (
            "Where can I configure network access to the API?",
            "en",
            "/admin/network-access",
        ),
    ],
)
def test_existing_export_geoblock_and_api_access_controls(prompt, language, path):
    result = answer(prompt, language)
    assert result["details"]["navigation"]["path"] == path
    assert not result.get("requires_confirmation")


@pytest.mark.parametrize(
    ("pl", "en", "pl_label", "en_label"),
    [
        (
            "Gdzie ustawić stały adres IP?",
            "Where do I set a fixed IP?",
            "Stały adres IP",
            "Fixed IP address",
        ),
        (
            "Jak przywrócić dynamiczny adres IP urządzenia?",
            "How do I restore dynamic addressing for a device?",
            "Bez stałego adresu (dynamiczny)",
            "No fixed address (dynamic)",
        ),
        (
            "Jak dodać tag urządzeniu?",
            "How do I add a tag to a device?",
            "Dostępne tagi",
            "Available Tags",
        ),
        (
            "Jak usunąć tag urządzenia?",
            "How do I remove a device tag?",
            "Przypisane tagi",
            "Assigned Tags",
        ),
        (
            "Pokaż ostatni wynik diagnostyki urządzenia",
            "Show the last device diagnostic result",
            "Szczegóły",
            "Details",
        ),
        (
            "Jak uruchomić diagnostykę urządzenia?",
            "How do I run a local device diagnostic?",
            "Skanuj urządzenie",
            "Scan Device",
        ),
        (
            "Jak cofnąć dostęp urządzenia?",
            "How do I revoke device access?",
            "Cofnij dostęp",
            "Revoke",
        ),
        ("Jak izolować urządzenie?", "How do I isolate a device?", "Izoluj", "Isolate"),
    ],
)
async def test_device_panel_workflows_keep_related_controls_distinct(
    pl, en, pl_label, en_label
):
    from api.admin.voice.assistant_session import plan

    user = SimpleNamespace(username="device-guide")
    for language, prompt, label in (("pl", pl, pl_label), ("en", en, en_label)):
        result = await plan(None, prompt, uuid4(), None, user, language)
        assert result["success"] and label in result["message"]
        assert set(result["details"]) == {"navigation"}
        assert result["details"]["navigation"]["path"] == "/admin/devices#network"
        assert not result.get("confirmation_token")


@pytest.mark.parametrize(
    ("pl", "en", "control", "pl_label", "en_label"),
    [
        (
            "Jak dodać urządzenie?",
            "How do I add a discovered device?",
            "devices-add-device",
            "Dodaj urządzenie",
            "Add Device",
        ),
        (
            "Jak zablokować urządzenie?",
            "How do I block a device?",
            "devices-block-device",
            "Zablokuj urządzenie",
            "Block Device",
        ),
        (
            "Jak zaakceptować propozycję połączenia urządzeń?",
            "How do I accept a device merge suggestion?",
            "devices-merge-proposals",
            "To samo urządzenie – przenieś",
            "Same device - move",
        ),
        (
            "Jak odrzucić propozycję połączenia urządzeń?",
            "How do I dismiss a device merge suggestion?",
            "devices-merge-proposals",
            "Inne urządzenie",
            "Different device",
        ),
    ],
)
async def test_device_panel_actions_link_to_existing_controls(
    pl, en, control, pl_label, en_label
):
    from api.admin.voice.assistant_session import plan

    root = Path(__file__).resolve().parents[2]
    template = (root / "router/api/templates/devices.html").read_text(encoding="utf-8")
    assert f'id="{control}"' in template
    user = SimpleNamespace(username="device-guide-controls")
    for language, prompt, label in (("pl", pl, pl_label), ("en", en, en_label)):
        result = await plan(None, prompt, uuid4(), None, user, language)
        assert result["success"] and label in result["message"]
        assert set(result["details"]) == {"navigation"}
        assert result["details"]["navigation"]["path"] == f"/admin/devices#{control}"
        assert not result.get("confirmation_token")


@pytest.mark.parametrize(
    ("pl", "en", "page", "pl_label", "en_label"),
    [
        (
            "Jak zresetować klucz dostępu domownika?",
            "How do I reset a household member’s passkey?",
            "users#users-content",
            "Resetuj klucz dostępu",
            "Reset passkey",
        ),
        (
            "Jak utworzyć link rejestracyjny domownika?",
            "How do I create a household passkey setup link?",
            "users#users-content",
            "Link do konfiguracji klucza dostępu",
            "Passkey setup link",
        ),
        (
            "Jak wygenerować certyfikat domownika?",
            "How do I generate a household member certificate?",
            "users#users-content",
            "Certyfikat + PIN",
            "Certificate + PIN",
        ),
        (
            "Jak odblokować logowanie domownika?",
            "How do I unlock a household login?",
            "users#users-content",
            "Odblokuj konto",
            "Unlock account",
        ),
        (
            "Jak unieważnić sesje domownika?",
            "How do I revoke household member sessions?",
            "users#users-content",
            "Wymuś wylogowanie",
            "Force logout",
        ),
        (
            "Jak przypisać rolę domownikowi?",
            "How do I assign a role to a household member?",
            "users#users-content",
            "Edytuj",
            "Choose Edit",
        ),
        (
            "Jak dodać rolę domową?",
            "How do I add a household role?",
            "roles",
            "Dodaj rolę",
            "Add Role",
        ),
        (
            "Jak edytować rolę domową?",
            "How do I edit a household role?",
            "roles",
            "Edytuj",
            "Choose Edit",
        ),
        (
            "Jak skopiować rolę domową?",
            "How do I clone a household role?",
            "roles",
            "Klonuj",
            "Clone",
        ),
        (
            "Przywróć szablon roli domowej",
            "How do I restore a household role template?",
            "roles",
            "Przywróć szablon",
            "Reset template",
        ),
        (
            "Jak usunąć rolę domową?",
            "How do I delete a household role?",
            "roles",
            "Usuń",
            "Choose Delete",
        ),
    ],
)
async def test_household_account_and_role_workflows_point_to_specific_controls(
    pl, en, page, pl_label, en_label
):
    from api.admin.voice.assistant_session import plan

    user = SimpleNamespace(username="household-guide")
    for language, prompt, label in (("pl", pl, pl_label), ("en", en, en_label)):
        result = await plan(None, prompt, uuid4(), None, user, language)
        assert result["success"] and label in result["message"]
        assert set(result["details"]) == {"navigation"}
        assert result["details"]["navigation"]["path"] == f"/admin/{page}"
        assert not result.get("confirmation_token")


def test_action_guides_target_existing_navigation_with_distinct_phrases():
    from uuid import uuid4

    from api.admin.voice.assistant_session import (
        informational_reply,
        is_critical_request,
    )
    from api.admin.voice.inventory_index import normalized
    from api.admin.voice.panel_actions import _ACTIONS
    from api.admin.voice.panel_guide import PANEL_DESTINATIONS

    registered = {page.en: page.path for page in PANEL_DESTINATIONS}
    phrases = [normalized(phrase) for action in _ACTIONS for phrase in action.phrases]
    assert len(phrases) == len(set(phrases))
    for action in _ACTIONS:
        for prompt in action.phrases:
            assert not is_critical_request(prompt), prompt
            for language in ("pl", "en"):
                result = informational_reply(prompt, "panel-guide", uuid4(), language)
                assert result["message"] == getattr(action, language)
                path = registered[action.destination]
                if action.control:
                    path = f"{path.split('#', 1)[0]}#{action.control}"
                assert result["details"]["navigation"]["path"] == f"/admin/{path}"
                assert not result.get("confirmation_token")


@pytest.mark.parametrize(
    ("prompt", "language", "path"),
    [
        ("Gdzie mogę dodać źródło filtra DNS?", "pl", "/admin/dns-filter#sources"),
        ("Jak ustawić MTU portu routera?", "pl", "/admin/ports#ports-panel-title"),
        ("Gdzie potwierdzić zmianę portu WAN?", "pl", "/admin/ports#ports-switch"),
        ("Jak zresetować klucz domownika?", "pl", "/admin/users#users-content"),
        (
            "Gdzie mogę wysłać powiadomienie testowe?",
            "pl",
            "/admin/push-protection#rules",
        ),
        ("How do I unlock a household login?", "en", "/admin/users#users-content"),
        ("Jak usunąć konto domownika?", "pl", "/admin/users#users-content"),
        ("Jak usunąć stały adres IP urządzenia?", "pl", "/admin/devices#network"),
        ("Jak utworzyć strefę?", "pl", "/admin/zones"),
        ("Where can I edit a zone?", "en", "/admin/zones"),
        ("Usuń strefę i przenieś jej urządzenia", "pl", "/admin/zones"),
        (
            "Where can I dismiss a device merge suggestion?",
            "en",
            "/admin/devices#devices-merge-proposals",
        ),
        (
            "Gdzie mogę pokazać ostatni wynik diagnostyki urządzenia?",
            "pl",
            "/admin/devices#network",
        ),
        (
            "How do I create a household browser pairing code?",
            "en",
            "/admin/users#users-content",
        ),
        (
            "Jak edytować listę kanałów domownika?",
            "pl",
            "/admin/users#users-access-panel",
        ),
        ("Jak odrzucić prośbę o odblokowanie?", "pl", "/admin/users#guardian"),
        (
            "Where can I extend a website approval?",
            "en",
            "/admin/users#users-messages-panel",
        ),
        (
            "How do I update the DNSSEC trust anchor?",
            "en",
            "/admin/dns-filter#upstream",
        ),
        (
            "Where can I create a family safe DNS policy?",
            "en",
            "/admin/dns-filter#categories",
        ),
    ],
)
def test_operator_panel_questions_open_the_right_control(prompt, language, path):
    result = answer(prompt, language)
    assert result["details"]["navigation"]["path"] == path
    assert not result.get("requires_confirmation")


@pytest.mark.parametrize(
    "prompt",
    [
        "Zastosuj wszystkie reguły DNS i zrestartuj router",
        "Jak zresetować klucz domownika i usunąć konto?",
        "Jak usunąć konto domownika i konto administratora?",
        "Create a household browser pairing code and show it to me",
        "Remove a device tag and reset the router",
        "Jak cofnąć dostęp urządzenia i wyłączyć zaporę?",
        "Create a zone and restart the router",
        "Configure the WAN connection and delete my admin account",
    ],
)
def test_operator_panel_guides_ignore_compound_requests(prompt):
    assert answer(prompt, "en") is None


@pytest.mark.parametrize(
    ("prompt", "language", "fragment"),
    [
        ("Gdzie zatwierdzę prośbę o odblokowanie?", "pl", "guardian"),
        ("Where can I approve an unlock request?", "en", "guardian"),
        ("Where can I install GADNET Browser?", "en", "btn-install-browser"),
        ("Gdzie znajdę sparowane przeglądarki domownika?", "pl", "users-content"),
    ],
)
def test_household_browser_links_resolve_existing_users_controls(
    prompt, language, fragment
):
    assert answer(prompt, language)["details"]["navigation"]["path"] == (
        f"/admin/users#{fragment}"
    )


@pytest.mark.parametrize(
    ("pl", "en", "pl_control", "en_control", "other_control"),
    [
        (
            "Jak odłączyć przeglądarkę domownika?",
            "How do I disconnect a household member's browser?",
            "„Odłącz”",
            "choose Disconnect next to",
            "Disconnect all",
        ),
        (
            "Gdzie odłączyć wszystkie przeglądarki domownika?",
            "Where can I disconnect all browsers for a household member?",
            "„Odłącz wszystkie”",
            "choose Disconnect all",
            "Disconnect next to",
        ),
        (
            "Jak ustawić prywatny kod profilu GADNET domownika?",
            "How do I set a household member's GADNET profile code?",
            "„Zapisz”",
            "choose Save",
            "Remove code",
        ),
        (
            "Jak usunąć prywatny kod profilu GADNET domownika?",
            "How do I remove a household member's GADNET profile code?",
            "„Usuń kod”",
            "then Remove code",
            "choose Save",
        ),
    ],
)
@pytest.mark.asyncio
async def test_household_browser_guidance_selects_the_requested_control(
    pl, en, pl_control, en_control, other_control
):
    from api.admin.voice.assistant_session import plan

    user = SimpleNamespace(username="household-guide")
    for language, prompt, control in (("pl", pl, pl_control), ("en", en, en_control)):
        result = await plan(None, prompt, uuid4(), None, user, language)
        assert result["success"] and control in result["message"]
        assert other_control not in result["message"]
        assert set(result["details"]) == {"navigation"}
        assert result["details"]["navigation"]["path"] == "/admin/users#users-content"
        assert not result.get("confirmation_token")


@pytest.mark.parametrize(
    ("prompt", "language", "fragment"),
    [
        ("Gdzie dodać klucz publiczny SSH?", "pl", "settings-ssh"),
        ("Where can I configure temporary SSH session?", "en", "settings-ssh"),
        ("Gdzie ustawić limit czasu sesji SSH?", "pl", "settings-section-ssh_access"),
        (
            "Where can I change the SSH session timeout?",
            "en",
            "settings-section-ssh_access",
        ),
        ("Gdzie zmienię listę blokowanych krajów?", "pl", "settings-geoblock"),
        (
            "Where can I change the interface language?",
            "en",
            "settings-section-interface",
        ),
        ("Gdzie włączyć automatyczne aktualizacje?", "pl", "settings-section-updates"),
        ("Where can I change the router updates?", "en", "settings-system-updates"),
        (
            "Gdzie ustawię domyślne powiadomienia?",
            "pl",
            "settings-section-notifications",
        ),
        ("Where can I change admin alerts?", "en", None),
        ("Where can I change the admin alert level?", "en", "settings-section-alerts"),
    ],
)
def test_settings_directions_find_the_relevant_control(prompt, language, fragment):
    reply = answer(prompt, language)
    expected = (
        f"/admin/settings#{fragment}" if fragment else "/admin/push-protection#alerts"
    )
    assert reply["details"]["navigation"]["path"] == expected


@pytest.mark.parametrize(
    ("prompt", "language", "path"),
    [
        ("Pokaż hasło do wifi", "pl", "/admin/wifi#wifi-page-edit-current"),
        ("Zrestartuj router", "pl", "/admin/settings#system-power-reboot"),
        ("Uruchom ponownie router", "pl", "/admin/settings#system-power-reboot"),
        ("How do I restart the router", "en", "/admin/settings#system-power-reboot"),
        ("Wyłącz router", "pl", "/admin/settings#system-power-shutdown"),
        ("Jak zmienić hasło administratora", "pl", "/admin/credentials"),
        ("Przywróć ustawienia fabryczne", "pl", None),
        ("Factory reset the router", "en", None),
        ("sudo rm -rf /", "en", None),
    ],
)
async def test_refused_requests_name_the_place_but_run_nothing(prompt, language, path):
    from api.admin.voice.assistant_session import is_critical_request, plan

    assert is_critical_request(prompt)
    result = await plan(
        None, prompt, uuid4(), None, SimpleNamespace(username="refusal"), language
    )
    assert result["success"] is False
    assert not result.get("confirmation_token")
    navigation = (result.get("details") or {}).get("navigation")
    assert (navigation or {}).get("path") == path
    if path and "#" in path:
        page, control = path.removeprefix("/admin/").split("#")
        name = {"settings": "admin_settings.html"}.get(page, f"{page}.html")
        root = Path(__file__).resolve().parents[2] / "router/api/templates"
        assert f'id="{control}"' in (root / name).read_text(encoding="utf-8")
