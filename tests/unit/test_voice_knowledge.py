import time
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin.routes import voice
from api.admin.voice import assistant_session
from api.admin.voice.assistant_session import informational_reply, is_critical_request
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.engine import VoiceEngine
from api.admin.voice.inventory_index import normalized
from api.admin.voice.knowledge import (
    _ARTICLES,
    answer,
    educational_candidates,
    help_examples,
)
from api.admin.voice.tts import MAX_TTS_LENGTH


def test_knowledge_aliases_do_not_shadow_each_other():
    aliases = [normalized(alias) for article in _ARTICLES for alias in article.aliases]
    assert len(aliases) == len(set(aliases))


@pytest.mark.parametrize(
    ("language", "definition", "status"),
    [
        (
            "pl",
            "Co to jest DNS rebinding?",
            "Czy router chroni przed DNS rebindingiem?",
        ),
        ("en", "What is DNS rebinding?", "Is DNS rebinding protection configured?"),
    ],
)
async def test_dns_rebinding_separates_knowledge_from_saved_settings(
    monkeypatch, tmp_path, language, definition, status
):
    from api.admin.voice.status_reads import read_status
    from api.core import config
    from api.infrastructure.system import subprocess_manager

    reply = answer(definition, language)
    assert reply and len(reply["details"]["sources"]) == 2
    assert "unbound.conf.html" in reply["details"]["sources"][0]["url"]
    assert quick_plan_request(definition, "admin") is None
    assert answer(status, language) is None
    command = quick_plan_request(status, "admin")
    assert (
        command
        and command.operation == "get_dns_protection"
        and command.target == "rebinding"
    )

    path = tmp_path / "dnsmasq.conf"
    path.write_text("stop-dns-rebind # upstream answers\n", encoding="utf-8")
    resolver = str(tmp_path / "unbound-resolver.conf")
    settings = {"DNSMASQ_CONFIG": str(path), "UNBOUND_RESOLVER_CONF": resolver}
    monkeypatch.setattr(
        config, "_get_system_value", lambda key, default: settings.get(key, default)
    )
    read = AsyncMock(
        side_effect=[
            (0, b"192.168.0.0/16\nfd00::/8\n", b""),
            (0, b"", b""),
            (1, b"", b"error"),
        ]
    )
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", read)

    async def observe():
        return await read_status(command.operation, language, target=command.target)

    observed = await observe()
    assert observed.success and observed.details == {
        "basis": "saved_dns_rebinding_configuration",
        "unbound_private_address_count": 2,
        "dnsmasq_main_rebind_directive": True,
    }
    read.assert_awaited_once_with(
        ["/usr/sbin/unbound-checkconf", "-o", "private-address", resolver],
        timeout=1.0,
        quiet_timeout=True,
    )
    path.write_text("# stop-dns-rebind\n", encoding="utf-8")
    changed = await observe()
    assert changed.success and changed.details["unbound_private_address_count"] == 0
    assert changed.details["dnsmasq_main_rebind_directive"] is False
    path.unlink()
    unavailable = await observe()
    assert not unavailable.success
    assert unavailable.details["unbound_private_address_count"] is None
    assert unavailable.details["dnsmasq_main_rebind_directive"] is None


@pytest.mark.parametrize(
    "question",
    [
        "Can you explain DNSSEC and change my DNS server?",
        "Wyjaśnij mi DNSSEC; wyłącz ochronę DNS",
        "How is my DNSSEC configured?",
        "Explain something unrelated to this catalog",
        "Is DNSSEC validating?",
    ],
)
def test_educational_candidates_do_not_capture_combined_and_live_requests(question):
    assert educational_candidates(question) == ()


@pytest.mark.parametrize(
    ("language", "question", "expected_source"),
    [
        (
            "pl",
            "Wytłumacz mi po co są tymczasowe adresy IPv6 przy przeglądaniu",
            "IETF RFC 8981",
        ),
        (
            "en",
            "Could you explain why a PMTU black hole stalls a connection after setup?",
            "IETF RFC 8201",
        ),
    ],
)
@pytest.mark.parametrize("choose_topic", [True, False])
async def test_paraphrased_knowledge_reply_uses_the_model_only_to_select_a_source(
    monkeypatch, language, question, expected_source, choose_topic
):
    assert answer(question, language) is None
    candidates = educational_candidates(question)
    chosen = next(
        index
        for index, match in enumerate(candidates)
        if match.article.source == expected_source
    )
    engine = VoiceEngine()
    selection = Mock(return_value=chosen if choose_topic else None)
    read_inventory = AsyncMock(
        side_effect=AssertionError("Education must not load router state")
    )
    monkeypatch.setattr(voice, "_engine", engine)
    monkeypatch.setattr(engine, "select_knowledge_topic", selection)
    monkeypatch.setattr(assistant_session, "load_inventory", read_inventory)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    request = Request({"type": "http", "headers": [], "client": ("192.0.2.9", 1234)})
    reply = await voice.plan_assistant_action(
        voice.AssistantRequest(prompt=question, conversation_id=uuid4()),
        request,
        SimpleNamespace(username="education-probe"),
    )
    selection.assert_called_once()
    read_inventory.assert_not_awaited()
    assert selection.call_args.args[0] == question
    assert candidates[chosen].phrase in selection.call_args.args[1][chosen]
    assert not reply.get("requires_confirmation") and not reply.get(
        "confirmation_token"
    )
    if choose_topic:
        assert (
            reply["success"]
            and reply["details"]["sources"][0]["label"] == expected_source
        )
        assert "operation" not in reply
    else:
        assert reply["needs_clarification"] and "details" not in reply


@pytest.mark.parametrize("label", ["unknown", "get_wan_address"])
def test_model_cannot_select_outside_the_education_candidates(monkeypatch, label):
    engine = VoiceEngine()
    monkeypatch.setattr(engine, "is_available", lambda: True)
    completion = Mock(
        return_value={
            "choices": [{"message": {"content": label}, "finish_reason": "stop"}],
        }
    )
    monkeypatch.setattr(
        engine,
        "_model_runtime",
        lambda: SimpleNamespace(create_chat_completion=completion),
    )
    with pytest.raises(ValueError, match="Unknown assistant selection"):
        engine.select_knowledge_topic(
            "Explain how DNSSEC validates signatures", ("DNSSEC",)
        )
    assert completion.call_args.kwargs["grammar"] == 'root ::= "topic_0" | "none"'


@pytest.mark.parametrize(
    ("language", "question", "expected_source"),
    [
        (
            "pl",
            "Czy możesz mi wyjaśnić prostymi słowami czym jest tymczasowy adres IPv6?",
            "IETF RFC 8981",
        ),
        ("pl", "Wyjaśnij mi w prostych słowach co oznacza CGNAT", "IETF RFC 6598"),
        (
            "en",
            "Could you explain what a PMTU black hole is in simple terms?",
            "IETF RFC 8201",
        ),
        (
            "en",
            "In plain English, can you explain what a WireGuard handshake is?",
            "WireGuard protocol",
        ),
    ],
)
def test_plain_language_wrapper_uses_the_existing_article(
    language, question, expected_source
):
    reply = answer(question, language)
    assert (
        reply["success"] and reply["details"]["sources"][0]["label"] == expected_source
    )


@pytest.mark.parametrize(
    "question",
    [
        "Could you explain what my current WAN IP is in simple terms?",
        "Wyjaśnij mi w prostych słowach czy DNSSEC działa teraz",
        "Could you explain CGNAT and enable port forwarding?",
        "Wyjaśnij mi prostymi słowami czym jest CGNAT. Wyłącz zaporę.",
    ],
)
def test_plain_language_wrapper_preserves_live_and_combined_requests(question):
    assert answer(question, "en") is None


def test_cgnat_is_retained_as_the_phrase_that_matched_the_catalog_article():
    matches = educational_candidates(
        "Could you explain why CGNAT affects inbound connections?"
    )
    assert any(
        match.phrase == "cgnat" and match.article.source == "IETF RFC 6598"
        for match in matches
    )


@pytest.mark.parametrize(
    ("language", "question", "expected", "source", "live", "operation"),
    [
        (
            "pl",
            "Czemu mój IPv6 się zmienia?",
            "adresy tymczasowe",
            "RFC 8981",
            "Jaki mam adres IPv6?",
            "get_device",
        ),
        (
            "en",
            "Why do I have multiple IPv6 addresses?",
            "temporary addresses",
            "RFC 8981",
            "What is my IPv6 address?",
            "get_device",
        ),
        (
            "pl",
            "Dlaczego zmienia się prefiks IPv6?",
            "czas ważności",
            "RFC 8978",
            "Jaki prefiks IPv6 dostał router?",
            "get_ipv6_delegation_status",
        ),
        (
            "en",
            "Why did my IPv6 prefix change?",
            "valid lifetime",
            "RFC 8978",
            "What IPv6 prefix did my router get?",
            "get_ipv6_delegation_status",
        ),
        (
            "pl",
            "Co to jest wykrywanie konfliktu adresu IPv6?",
            "tentative",
            "RFC 4862",
            "Ostrzeżenia IPv6 dla stref",
            "get_zone_ipv6_warnings",
        ),
        (
            "en",
            "What is DAD?",
            "tentative",
            "RFC 4862",
            "Show zone IPv6 warnings",
            "get_zone_ipv6_warnings",
        ),
        (
            "pl",
            "Co to jest czarna dziura MTU?",
            "Packet Too Big",
            "RFC 8201",
            "Jakie jest MTU na WAN-ie?",
            "get_wan_interface_mtu",
        ),
        (
            "en",
            "What is a PMTU black hole?",
            "stall",
            "RFC 8201",
            "What is the WAN MTU?",
            "get_wan_interface_mtu",
        ),
    ],
)
def test_ipv6_education_preserves_the_distinction_from_live_router_data(
    language, question, expected, source, live, operation
):
    reply = informational_reply(question, "ipv6-guide", uuid4(), language)
    assert reply["success"] and expected in reply["message"]
    assert reply["details"]["sources"][0]["label"] == f"IETF {source}"
    assert len(reply["speech_text"]) <= MAX_TTS_LENGTH
    assert answer(live, language) is None
    assert quick_plan_request(live, "ipv6-guide").operation == operation


@pytest.mark.parametrize(
    ("language", "followup"),
    [
        ("pl", "A dlaczego ten adres się zmienia?"),
        ("en", "Why does that address change?"),
    ],
)
def test_short_ipv6_explanation_only_uses_the_current_device_address_scope(
    language, followup
):
    who = "ipv6-conversation"
    identifier = uuid4()
    state = assistant_session.conversation(who, identifier)
    context = assistant_session._AddressContext("device", 6, time.monotonic())
    state.address_context = context

    answer_in_context = informational_reply(followup, who, identifier, language)
    assert answer_in_context == answer("temporary IPv6 address", language)
    assert state.address_context is context
    assert informational_reply(followup, who, uuid4(), language)["needs_clarification"]

    state.address_context = replace(
        context,
        observed_at=context.observed_at
        - assistant_session._ADDRESS_CONTEXT_TTL_SECONDS,
    )
    assert informational_reply(followup, who, identifier, language)[
        "needs_clarification"
    ]

    state.address_context = replace(context, scope="wan")
    assert informational_reply(followup, who, identifier, language)[
        "needs_clarification"
    ]


@pytest.mark.parametrize(
    ("language", "question", "expected", "status"),
    [
        (
            "pl",
            "Jak zabezpieczyć DNS na moim routerze?",
            "DNSSEC",
            "Czy DNSSEC działa?",
        ),
        (
            "en",
            "How do I secure DNS on my router?",
            "encrypted transport",
            "Is DNSSEC validating?",
        ),
        (
            "pl",
            "Co to jest ochronny DNS?",
            "domeny phishingowej",
            "Czy ochronny DNS działa?",
        ),
        (
            "en",
            "What is protective DNS?",
            "known phishing domain",
            "Is protective DNS enabled?",
        ),
    ],
)
def test_dns_security_guidance_is_sourced_and_separate_from_live_state(
    language, question, expected, status
):
    reply = informational_reply(question, "dns-guide", uuid4(), language)
    assert reply and reply["success"] and expected in reply["message"]
    assert reply["details"]["sources"] == [
        {
            "label": "NIST SP 800-81 Rev. 3",
            "url": "https://csrc.nist.gov/pubs/sp/800/81/r3/final",
        }
    ]
    assert not reply.get("requires_confirmation")
    assert answer(status, language) is None
    expected_status = (
        "get_dnssec_runtime" if "dnssec" in status.lower() else "get_dns_policy_path"
    )
    assert quick_plan_request(status, "admin").operation == expected_status


@pytest.mark.parametrize(
    ("prompt", "language", "phrase", "source"),
    [
        (
            "Czy publiczne Wi-Fi jest bezpieczne?",
            "pl",
            "ostrzeżeniu o certyfikacie",
            "FTC",
        ),
        ("Is hotel Wi-Fi safe?", "en", "check the website address", "FTC"),
        (
            "Co to jest portal logowania do Wi-Fi?",
            "pl",
            "operatora sieci",
            "IETF RFC 8908",
        ),
        (
            "What is a captive portal?",
            "en",
            "trust the network operator",
            "IETF RFC 8908",
        ),
        ("Jak rozpoznać fałszywy hotspot?", "pl", "potwierdź u obsługi", "CISA"),
        (
            "How can I spot a fake Wi-Fi hotspot?",
            "en",
            "switch to a trusted network",
            "CISA",
        ),
    ],
)
def test_public_wifi_questions_are_sourced_and_stay_read_only(
    prompt, language, phrase, source
):
    reply = informational_reply(prompt, "wifi-guide", uuid4(), language)
    assert reply and reply["success"]
    assert phrase.casefold() in reply["message"].casefold()
    assert reply["details"]["sources"][0]["label"].startswith(source)
    assert all(
        item["url"].startswith("https://") for item in reply["details"]["sources"]
    )
    assert not reply.get("requires_confirmation")
    assert answer(f"{prompt} Then block Laptop", language) is None


@pytest.mark.parametrize(
    ("prompt", "language", "phrase"),
    [
        ("Ustaw trasę wielościeżkową", "pl", "pary brama–interfejs"),
        ("How do I configure a multipath route?", "en", "gateway–interface pairs"),
        ("Włącz SQM", "pl", "próbuje użyć CAKE"),
        ("Jak wyłączyć SQM?", "pl", "usunięcie aktywnych kolejek"),
        ("Enable SQM", "en", "tries CAKE"),
        ("How do I disable SQM?", "en", "removal of the active queues"),
    ],
)
def test_advanced_routing_requests_return_sourced_scope(prompt, language, phrase):
    reply = informational_reply(prompt, "routing-guide", uuid4(), language)
    assert reply["success"]
    assert set(reply["details"]) == {"sources"}
    assert phrase in reply["message"]
    assert not reply.get("requires_confirmation")
    assert quick_plan_request(prompt, "routing-guide") is None


@pytest.mark.parametrize(
    ("pl", "en", "key"),
    [
        (
            "Przywróć domyślne katalogi konfiguracji",
            "Reset configuration catalogs",
            "configuration-catalog-reset",
        ),
        (
            "Dodaj typ urządzenia do katalogu",
            "Add a device type to the catalog",
            "device-type-catalog",
        ),
        (
            "Usuń typ urządzenia z katalogu",
            "Remove a device type from the catalog",
            "device-type-catalog",
        ),
        ("Dodaj tag do katalogu", "Add a tag to the catalog", "device-tag-catalog"),
        ("Usuń tag z katalogu", "Remove a tag from the catalog", "device-tag-catalog"),
        (
            "Zmień kolor strefy w katalogu",
            "Change a zone catalog color",
            "zone-appearance-catalog",
        ),
        (
            "Zmień etykietę strefy w katalogu",
            "Change a zone catalog label",
            "zone-appearance-catalog",
        ),
        (
            "Dodaj tryb zabezpieczeń Wi-Fi do katalogu",
            "Add a Wi-Fi security mode to the catalog",
            "wifi-security-mode-catalog",
        ),
        (
            "Usuń tryb zabezpieczeń Wi-Fi z katalogu",
            "Remove a Wi-Fi security mode from the catalog",
            "wifi-security-mode-catalog",
        ),
        (
            "Zmień klucz konfiguracji",
            "Update a configuration key",
            "configuration-key-update",
        ),
    ],
)
def test_configuration_catalog_requests_explain_exact_api_scope(pl, en, key):
    article = next(article for article in _ARTICLES if article.coverage_key == key)
    for language, prompt in (("pl", pl), ("en", en)):
        assert not is_critical_request(prompt)
        reply = informational_reply(prompt, "config-guide", uuid4(), language)
        assert reply["message"] == getattr(article, language)
        assert reply["details"] == {
            "sources": [{"label": "GADNET API", "url": "/docs"}]
        }
        assert not reply.get("requires_confirmation")
        assert quick_plan_request(prompt, "config-guide") is None


@pytest.mark.parametrize(
    ("pl", "en", "key"),
    [
        (
            "Zmień kolejność resolverów DNS",
            "Reorder DNS resolvers",
            "dns-resolver-reorder",
        ),
        (
            "Przetestuj wyzwalacz DNS",
            "Test a conditional DNS trigger",
            "dns-trigger-test",
        ),
        (
            "Dodaj źródło kategorii DNS",
            "Add a DNS category source",
            "dns-category-source-management",
        ),
        (
            "Edytuj źródło kategorii DNS",
            "Edit a DNS category source",
            "dns-category-source-management",
        ),
        (
            "Usuń źródło kategorii DNS",
            "Remove a DNS category source",
            "dns-category-source-management",
        ),
        (
            "Odśwież źródło kategorii DNS",
            "Refresh a DNS category source",
            "dns-category-refresh",
        ),
        ("Odśwież kategorię DNS", "Refresh a DNS category", "dns-category-refresh"),
        (
            "Zsynchronizuj harmonogram DNS",
            "Sync the DNS refresh schedule",
            "dns-refresh-schedule-sync",
        ),
        (
            "Przenieś kilka urządzeń na mapie",
            "Move several devices on the network map",
            "network-map-bulk-positions",
        ),
        (
            "Zmień kolejność reguł połączeń",
            "Reorder connection rules",
            "network-map-rule-reorder",
        ),
        (
            "Wykryj ponownie topologię sieci",
            "Rediscover the network topology",
            "network-map-forced-discovery",
        ),
        (
            "Ustaw cel kopii poza routerem",
            "Configure an offsite backup destination",
            "offsite-backup-destination",
        ),
        (
            "Utwórz pakiet odzyskiwania routera",
            "Generate a router recovery bundle",
            "recovery-bundle-generation",
        ),
        ("Wgraj bazę GeoIP", "Upload a GeoIP database", "geoip-database-upload"),
        (
            "Usuń historię przepływów",
            "Delete forensic flow history",
            "forensic-flow-history-deletion",
        ),
        ("Jak dodać klucz dostępu?", "How do I add a passkey?", "passkey-enrollment"),
        (
            "Dodaj regułę routingu",
            "Add a policy routing rule",
            "policy-routing-change",
        ),
        (
            "Usuń regułę routingu",
            "Remove a policy routing rule",
            "policy-routing-change",
        ),
        (
            "Ustaw blokadę awaryjną VPN",
            "Configure the VPN kill switch",
            "vpn-kill-switch-configuration",
        ),
        ("Skonfiguruj FRR", "Configure FRR", "frr-configuration"),
        (
            "Dodaj trasę blackhole FRR",
            "Add an FRR blackhole route",
            "frr-blackhole-configuration",
        ),
        (
            "Utwórz testowy alert anomalii",
            "Generate a test anomaly alert",
            "debug-anomaly-alert",
        ),
        (
            "Odzyskaj urządzenia sprzed rejestracji administratora",
            "Recover pre-admin devices",
            "pre-admin-device-recovery",
        ),
        (
            "Wybierz mosty do monitorowania",
            "Choose bridges for health monitoring",
            "bridge-health-check-settings",
        ),
        (
            "Zarejestruj klucz administratora przez API",
            "Register an administrator passkey through the API",
            "admin-passkey-ceremony",
        ),
        ("Unieważnij klucz dostępu", "Revoke a passkey", "passkey-revocation"),
        (
            "Przeładuj reguły zapory",
            "Reload the firewall rules",
            "firewall-rules-reload",
        ),
    ],
)
def test_operational_questions_explain_scope_without_a_plan(pl, en, key):
    article = next(article for article in _ARTICLES if article.coverage_key == key)
    for language, prompt in (("pl", pl), ("en", en)):
        assert not is_critical_request(prompt)
        reply = informational_reply(prompt, "operations-guide", uuid4(), language)
        assert reply["message"] == getattr(article, language)
        assert reply["details"] == {
            "sources": [{"label": "GADNET API", "url": "/docs"}]
        }
        assert not reply.get("requires_confirmation")
        assert quick_plan_request(prompt, "operations-guide") is None


def test_swclock_definition_preserves_saved_reference_request():
    assert answer("Swclock?", "en") is None
    result = answer("What is swclock?", "en")
    assert "modification time" in result["message"]
    assert result["details"]["sources"][0]["label"] == "OpenRC swclock service"


@pytest.mark.parametrize(
    ("prompt", "language", "phrase", "source"),
    [
        ("Co to jest VLAN?", "pl", "Porty sieciowe", "IEEE 802.1Q-2022"),
        ("VLAN?", "pl", "802.1Q", "IEEE 802.1Q-2022"),
        ("What is a VLAN used for?", "en", "Connection rules", "IEEE 802.1Q-2022"),
        ("Co to maska podsieci?", "pl", "/24", "IETF RFC 4632"),
        ("What is a subnet?", "en", "common prefix", "IETF RFC 4632"),
        ("Do czego służy ARP?", "pl", "adres MAC bramy", "IETF RFC 826"),
        ("What does ARP mean?", "en", "local IPv4 segment", "IETF RFC 826"),
        ("Jak działa wykrywanie sąsiadów IPv6?", "pl", "ICMPv6", "IETF RFC 4861"),
        ("What is IPv6 Neighbor Discovery?", "en", "same link", "IETF RFC 4861"),
        ("Jak działa SLAAC?", "pl", "prefiksu ogłoszonego", "IETF RFC 4862"),
        ("How does SLAAC work?", "en", "prefix advertised", "IETF RFC 4862"),
        ("Do czego służy RA Guard?", "pl", "ostrzeżenia IPv6", "IETF RFC 6105"),
        ("What is RA Guard?", "en", "trusted sources", "IETF RFC 6105"),
        ("Co to ICMP?", "pl", "komunikatów Echo", "IETF RFC 4443"),
        ("Explain ICMPv6", "en", "Packet Too Big", "IETF RFC 4443"),
        ("Co to TCP?", "pl", "strumień bajtów", "IETF RFC 9293"),
        ("Explain TCP", "en", "ordered byte stream", "IETF RFC 9293"),
        ("Do czego służy UDP?", "pl", "datagramy", "IETF RFC 768"),
        ("What is UDP used for?", "en", "individual datagrams", "IETF RFC 768"),
    ],
)
def test_network_fundamentals_answer_in_both_languages(
    prompt, language, phrase, source
):
    reply = answer(prompt, language)
    assert phrase in reply["message"]
    assert reply["details"]["sources"][0]["label"] == source


@pytest.mark.parametrize(
    ("prompt", "language", "phrase"),
    [
        ("Czy TLS 1.2 jest bezpieczny?", "pl", "domyślnie używać TLS 1.3"),
        ("Is TLS 1.2 still safe?", "en", "default to TLS 1.3"),
    ],
)
def test_tls_compatibility_guidance_uses_current_ietf_sources(prompt, language, phrase):
    reply = answer(prompt, language)
    assert phrase in reply["message"]
    assert {source["label"] for source in reply["details"]["sources"]} == {
        "IETF RFC 9852",
        "IETF RFC 9325",
        "IETF RFC 10015",
    }


def test_mtls_explanation_keeps_live_listener_read_separate():
    assert answer("Co to jest mTLS?", "pl")["details"]["sources"][0]["label"] == (
        "IETF RFC 9846"
    )
    assert answer("Czy mTLS jest włączone?", "pl") is None
    assert quick_plan_request("Czy mTLS jest włączone?", "admin").operation == (
        "get_admin_mtls_status"
    )


@pytest.mark.parametrize(
    ("prompt", "language", "sources"),
    [
        (
            "Czym różni się VLAN od podsieci?",
            "pl",
            {"IEEE 802.1Q-2022", "IETF RFC 4632"},
        ),
        (
            "Jaka różnica między VLAN-em a podsiecią?",
            "pl",
            {"IEEE 802.1Q-2022", "IETF RFC 4632"},
        ),
        (
            "What is the difference between ARP and NDP?",
            "en",
            {"IETF RFC 826", "IETF RFC 4861"},
        ),
        ("TCP vs UDP", "en", {"IETF RFC 9293", "IETF RFC 768"}),
        ("How do TCP and UDP differ?", "en", {"IETF RFC 9293", "IETF RFC 768"}),
    ],
)
def test_network_comparisons_keep_both_sources(prompt, language, sources):
    reply = answer(prompt, language)
    assert sources <= {source["label"] for source in reply["details"]["sources"]}


def test_long_comparison_keeps_both_topics_in_speech():
    result = answer("How do TCP and UDP differ?", "en")
    assert "such as QUIC" in result["message"]
    assert result["speech_text"] == (
        "TCP gives an application an ordered byte stream. "
        "UDP sends individual datagrams without acknowledging delivery or guaranteeing their order."
    )


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Czy router działa w trybie VLAN?", "get_topology_status"),
        ("Show VLANs on port eth1", "get_port_vlan"),
        ("Jaki jest adres WAN?", "get_wan_address"),
    ],
)
def test_network_education_preserves_current_router_reads(prompt, operation):
    assert answer(prompt, "pl") is None
    command = quick_plan_request(prompt, "admin")
    assert command.operation == operation


@pytest.mark.parametrize(
    "prompt, language, phrase, source",
    [
        (
            "Co to jest SBOM?",
            "pl",
            "spis składników",
            "CISA 2026 SBOM minimum elements",
        ),
        (
            "What does SBOM mean?",
            "en",
            "indirect dependencies",
            "CISA 2026 SBOM minimum elements",
        ),
        ("Co to jest VEX?", "pl", "analiza trwa", "CISA VEX minimum requirements"),
        (
            "What does VEX mean?",
            "en",
            "under investigation",
            "CISA VEX minimum requirements",
        ),
        ("Co oznacza CVE?", "pl", "identyfikator", "CVE Program official CVE List"),
        ("What is a CVE?", "en", "identifies", "CVE Program official CVE List"),
        ("Co oznacza CVSS?", "pl", "dotkliwość", "FIRST CVSS v4.0 specification"),
        (
            "What does CVSS mean?",
            "en",
            "technical severity",
            "FIRST CVSS v4.0 specification",
        ),
        ("Co to jest EPSS?", "pl", "najbliższych 30 dni", "FIRST EPSS"),
        ("What is EPSS?", "en", "next 30 days", "FIRST EPSS"),
        (
            "Co to jest katalog KEV?",
            "pl",
            "wykorzystanie potwierdzono",
            "CISA KEV catalog",
        ),
        ("What is CISA KEV?", "en", "confirmed exploitation", "CISA KEV catalog"),
    ],
)
def test_vulnerability_and_inventory_terms_cite_primary_sources(
    prompt, language, phrase, source
):
    result = answer(prompt, language)
    assert phrase in result["message"]
    assert result["details"]["sources"][0]["label"] == source


def test_vulnerability_score_comparison_keeps_two_distinct_measures():
    response = answer("What is the difference between CVSS and EPSS?", "en")
    assert "technical severity" in response["message"]
    assert "next 30 days" in response["message"]
    assert [item["label"] for item in response["details"]["sources"]] == [
        "FIRST CVSS v4.0 specification",
        "FIRST EPSS",
    ]


@pytest.mark.parametrize(
    ("language", "comparison", "status", "backup_rule"),
    [
        (
            "pl",
            "Czym różni się RPO od RTO?",
            "Jakie mam RPO i RTO?",
            "Co to jest zasada 3-2-1?",
        ),
        (
            "en",
            "RPO vs RTO",
            "What are my RPO and RTO?",
            "What is the 3-2-1 backup rule?",
        ),
    ],
)
def test_recovery_knowledge_cites_primary_sources_and_leaves_status_to_router(
    language, comparison, status, backup_rule
):
    result = answer(comparison, language)
    assert {item["label"] for item in result["details"]["sources"]} == {
        "NIST CSRC: Recovery Point Objective",
        "NIST CSRC: Recovery Time Objective",
    }
    assert answer(status, language) is None
    rule = answer(backup_rule, language)
    assert rule["details"]["sources"][0]["label"] == "CISA: Data Backup Options"


def test_ntp_and_nts_explanations_keep_live_clock_read_separate():
    response = answer("What is the difference between NTP and NTS?", "en")
    assert [source["label"] for source in response["details"]["sources"]] == [
        "IETF RFC 5905",
        "IETF RFC 8915",
    ]
    assert "estimate clock offset" in response["message"]
    assert "uses TLS to authenticate the server" in response["message"]
    question = "Czy NTP działa?"
    assert answer(question, "pl") is None
    assert quick_plan_request(question, "admin").operation == "get_clock_sync_status"
    assert answer("Czy router używa NTS?", "pl") is None
    assert (
        quick_plan_request("Czy router używa NTS?", "admin").operation
        == "get_clock_nts_status"
    )


def test_routing_security_explanations_keep_live_peer_reads_separate():
    response = answer("Czym różni się BGP od OSPF?", "pl")
    assert "Established" in response["message"] and "2-Way" in response["message"]
    assert {source["label"] for source in response["details"]["sources"]} >= {
        "IETF RFC 4271",
        "IETF RFC 2328",
    }
    prompt = "Czy sesja BGP z 192.0.2.3 działa?"
    assert answer(prompt, "pl") is None
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_bgp_peer_status"
    assert command.target == "192.0.2.3"


def test_wireguard_handshake_explanation_keeps_named_observation_separate():
    response = answer("Co oznacza uzgodnienie WireGuard?", "pl")
    assert "klucze sesji" in response["message"]
    assert (
        response["details"]["sources"][0]["url"]
        == "https://www.wireguard.com/protocol/"
    )
    prompt = "Czy klient VPN Telefon jest połączony?"
    assert answer(prompt, "pl") is None
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_vpn_handshake_status"
    assert command.target == "Telefon"


@pytest.mark.parametrize(
    ("prompt", "language", "phrase", "source"),
    [
        ("Co to jest CCMP-256?", "pl", "AES w trybie CCM", "NIST SP 800-38C"),
        ("What is GCMP-128?", "en", "AES in GCM mode", "NIST SP 800-38D"),
        ("Co to jest TKIP?", "pl", "RC4", "Cisco IOS XE 26.x WLAN security guide"),
        ("What is a group cipher?", "en", "broadcast and multicast", "IETF RFC 8110"),
        ("Co oznacza szyfr parowy?", "pl", "unicast", "IETF RFC 8110"),
        ("What is Enhanced Open?", "en", "without a shared password", "IETF RFC 8110"),
        ("Co to jest 802.1X?", "pl", "EAP-TLS", "IETF RFC 9190"),
        (
            "Co oznacza dBm?",
            "pl",
            "0 dBm oznacza 1 mW",
            "Cisco Wireless RF Reference Guide",
        ),
        (
            "What is RSSI?",
            "en",
            "−50 dBm is stronger",
            "Linux Wireless: iw station information",
        ),
        ("Co to jest EIRP?", "pl", "zysk anteny", "NTIA Redbook, Annex K"),
        (
            "What is a hidden SSID?",
            "en",
            "management traffic",
            "Apple Platform Deployment: Wi-Fi network design",
        ),
    ],
)
def test_wifi_security_explanations_include_primary_sources(
    prompt, language, phrase, source
):
    result = answer(prompt, language)
    assert phrase in result["message"]
    assert source in {item["label"] for item in result["details"]["sources"]}


def test_wifi_profile_comparison_explains_wpa2_and_wpa3():
    response = answer("Czym różni się WPA2 od WPA3?", "pl")
    assert "wspólnego sekretu" in response["message"]
    assert "SAE" in response["message"]
    assert len(response["details"]["sources"]) == 3


@pytest.mark.parametrize(
    "prompt",
    [
        "Jaki jest szyfr grupowy Wi-Fi?",
        "Szyfr parowy Wi-Fi",
        "What pairwise cipher does my Wi-Fi use?",
        "Show Wi-Fi group cipher",
        "Czy Wi-Fi korzysta z CCMP-256?",
    ],
)
def test_wifi_cipher_questions_about_this_network_reach_live_status(prompt):
    assert answer(prompt, "pl") is None
    assert quick_plan_request(prompt, "admin").operation == "get_wifi_security"


@pytest.mark.parametrize(
    ("pl", "en", "url"),
    [
        (
            "Co to jest EAP-TLS?",
            "What is EAP-TLS?",
            "https://www.rfc-editor.org/rfc/rfc9190.html#section-2.2",
        ),
        (
            "Co oznacza RadSec?",
            "Explain RADIUS 1.1",
            "https://www.rfc-editor.org/rfc/rfc9765.html",
        ),
        (
            "Co to jest DPP?",
            "What is Wi-Fi Easy Connect?",
            "https://source.android.com/docs/core/connect/wifi-easy-connect",
        ),
        (
            "Jak działa FILS?",
            "Explain Fast Initial Link Setup",
            "https://ieee802.org/11/overview.html",
        ),
        (
            "Co oznacza MUD?",
            "What is Manufacturer Usage Description?",
            "https://www.itu.int/rec/T-REC-Q.4080-202601-I/en",
        ),
    ],
)
def test_wifi_and_iot_education_returns_primary_sources(pl, en, url):
    for language, prompt in (("pl", pl), ("en", en)):
        reply = informational_reply(prompt, "wireless-knowledge", uuid4(), language)
        assert reply["success"] and set(reply["details"]) == {"sources"}
        assert url in [source["url"] for source in reply["details"]["sources"]]
        assert not reply.get("requires_confirmation")


@pytest.mark.parametrize(
    ("prompt", "operation", "target"),
    [
        ("Czy moje Wi-Fi korzysta z OWE?", "get_wifi_security", None),
        ("Does my Wi-Fi use DPP?", "get_wifi_security", None),
        ("Czy Telefon Ani korzysta z FILS?", "get_device", "Telefon Ani"),
        ("Does Office Laptop use OWE?", "get_device", "Office Laptop"),
    ],
)
def test_questions_about_active_wireless_authentication_keep_their_read(
    prompt, operation, target
):
    assert answer(prompt, "pl") is None
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == (operation, target)
    if target:
        assert command.device_view == "wifi_security"


@pytest.mark.parametrize(
    "prompt", ["Czy moja sieć Wi-Fi jest ukryta?", "Is my Wi-Fi network hidden?"]
)
def test_hidden_network_live_questions_remain_distinct_from_guidance(prompt):
    assert answer(prompt, "pl") is None
    assert quick_plan_request(prompt, "admin").operation == "get_wifi_ssid_visibility"


@pytest.mark.parametrize(
    ("prompt", "language", "phrase", "source"),
    [
        (
            "Co to znaczy integralność dziennika audytu?",
            "pl",
            "SHA3-256",
            "NIST FIPS 202",
        ),
        ("What is an audit hash chain?", "en", "preceding record", "NIST FIPS 202"),
        (
            "Co oznacza rozbieżność indeksu audytu?",
            "pl",
            "zapisan",
            "NIST SP 800-53 Rev. 5: AU-8 and AU-9",
        ),
        (
            "What does audit index order mean?",
            "en",
            "orders can differ",
            "NIST SP 800-53 Rev. 5: AU-8 and AU-9",
        ),
        ("Co oznacza TTL w Redisie?", "pl", "−1", "Redis: PTTL"),
        ("What does Redis key expiry mean?", "en", "−2", "Redis: PTTL"),
        (
            "Co to jest retencja danych?",
            "pl",
            "kopii zapasowych",
            "NIST SP 800-53 Rev. 5: AU-11",
        ),
        (
            "What is data retention?",
            "en",
            "archives and backups",
            "NIST SP 800-53 Rev. 5: AU-11",
        ),
    ],
)
def test_audit_and_retention_explanations_include_primary_sources(
    prompt, language, phrase, source
):
    result = answer(prompt, language)
    assert phrase in result["message"]
    assert result["details"]["sources"][0]["label"] == source


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Integralność dziennika audytu", "get_audit_integrity"),
        ("Check audit log integrity", "get_audit_integrity"),
        ("Czy logi audytu są spójne?", "get_audit_integrity"),
        ("Data retention", "get_retention_status"),
        ("Sprawdź retencję danych", "get_retention_status"),
        ("Kiedy wygasną rekordy w Redisie?", "get_retention_evidence"),
        ("Check live Redis expiry", "get_retention_evidence"),
    ],
)
def test_live_audit_and_retention_questions_keep_their_own_operations(
    prompt, operation
):
    assert answer(prompt, "pl") is None
    command = quick_plan_request(prompt, "admin")
    assert command is not None and command.operation == operation


def test_signature_and_hash_comparison_cites_both_standards():
    result = answer("Czym różni się skrót kryptograficzny od podpisu cyfrowego?", "pl")
    assert "zaufanym skrótem" in result["message"]
    assert "kluczem publicznym" in result["message"]
    assert [source["label"] for source in result["details"]["sources"]] == [
        "NIST FIPS 202",
        "NIST FIPS 186-5",
    ]
    english = answer(
        "What is the difference between a digital signature and a cryptographic hash?",
        "en",
    )
    assert [source["label"] for source in english["details"]["sources"]] == [
        "NIST FIPS 186-5",
        "NIST FIPS 202",
    ]


def test_retention_and_redis_ttl_comparison_deduplicates_shared_source():
    result = answer("Czym różni się retencja danych od TTL w Redisie?", "pl")
    assert "archiwów i kopii zapasowych" in result["message"]
    assert "milisekundy" in result["message"]
    assert [source["label"] for source in result["details"]["sources"]] == [
        "NIST SP 800-53 Rev. 5: AU-11",
        "Redis: PTTL",
        "Redis: EXPIRE",
    ]


@pytest.mark.parametrize("article", _ARTICLES, ids=lambda row: row.aliases[0])
def test_all_topics_are_available_with_sources_in_both_languages(article):
    for language, lead, message in (
        ("pl", "Wyjaśnij", article.pl),
        ("en", "Explain", article.en),
    ):
        result = answer(f"{lead} {article.aliases[0]}", language)
        assert result["message"] == message
        assert result["details"]["sources"][0]["url"] == article.url
        assert all(
            source["url"].startswith("https://") or source["url"] == "/docs"
            for source in result["details"]["sources"]
        )


def test_help_examples_use_educational_intent_before_live_reads():
    from uuid import uuid4

    identifier = uuid4()
    for article, example in zip(_ARTICLES, help_examples(), strict=True):
        assert example["keywords"] == article.aliases
        for language in ("pl", "en"):
            prompt = example[language]
            assert not is_critical_request(prompt), prompt
            result = informational_reply(
                prompt, "test-help-reader", identifier, language
            )
            assert result is not None and result.get("success"), prompt
            assert result["message"] == (article.pl if language == "pl" else article.en)
            assert result["details"]["sources"][0]["url"] == article.url
            assert not result.get("requires_confirmation")


@pytest.mark.parametrize(
    ("prompt", "language", "advice", "source"),
    [
        ("Dostałem SMS z dopłatą do paczki", "pl", "8080", "wiedza.cert.pl"),
        (
            "I got a text asking me to pay a delivery fee",
            "en",
            "carrier's app",
            "wiedza.cert.pl",
        ),
        (
            "Dzwonią z banku i każą mi zrobić przelew",
            "pl",
            "Zakończ rozmowę",
            "cert.pl",
        ),
        (
            "The bank called and asked me to transfer money",
            "en",
            "Hang up",
            "cert.pl",
        ),
        (
            "Ktoś brzmi jak mój syn i prosi o pieniądze",
            "pl",
            "zapisanym wcześniej numerem",
            "consumer.ftc.gov",
        ),
        (
            "Someone sounds like my son and asks for money",
            "en",
            "another family member",
            "consumer.ftc.gov",
        ),
    ],
)
def test_scam_questions_return_specific_defensive_guidance(
    prompt, language, advice, source
):
    from uuid import uuid4

    response = informational_reply(prompt, "test-help-reader", uuid4(), language)
    assert response and response["success"]
    assert advice in response["message"]
    assert response["details"]["sources"][0]["url"].startswith(f"https://{source}/")
    assert not response.get("requires_confirmation")


@pytest.mark.parametrize(
    ("prompt", "transport_source"),
    [
        ("DNSSEC a DoH", "IETF RFC 8484"),
        ("Jaka jest różnica między DNSSEC a szyfrowanym DNS?", "IETF RFC 9076"),
        ("Czym różni się szyfrowany DNS od DNSSEC?", "IETF RFC 9076"),
        ("What's the difference between DNSSEC and encrypted DNS?", "IETF RFC 9076"),
    ],
)
def test_dns_comparison_cites_both_topics(prompt, transport_source):
    result = answer(prompt, "pl")
    assert "integralność" in result["message"]
    assert "HTTPS" in result["message"]
    labels = [source["label"] for source in result["details"]["sources"]]
    assert len(labels) == len(set(labels))
    assert {"IETF RFC 4033", transport_source} <= set(labels)


def test_firewall_engine_comparison_cites_both_projects():
    result = answer("Czym różni się nftables od iptables?", "pl")
    assert "inet" in result["message"] and "iptables-nft" in result["message"]
    assert {
        "https://netfilter.org/projects/nftables/index.html",
        "https://netfilter.org/projects/iptables/index.html",
    } <= {source["url"] for source in result["details"]["sources"]}
    assert answer("Jakiej zapory używa router?", "pl") is None


@pytest.mark.parametrize(
    ("prompt", "language", "phrase", "standard"),
    [
        ("Co to DoH?", "pl", "HTTPS", "IETF RFC 8484"),
        ("What is DoT?", "en", "TCP 853", "IETF RFC 7858"),
        ("Jak działa DoQ?", "pl", "UDP 853", "IETF RFC 9250"),
        (
            "Po co instalować aktualizacje bezpieczeństwa?",
            "pl",
            "według ryzyka",
            "NIST SP 800-40 Rev. 4",
        ),
        (
            "Why should I install security updates?",
            "en",
            "by risk",
            "NIST SP 800-40 Rev. 4",
        ),
    ],
)
def test_protocol_and_patching_questions_have_specific_answers(
    prompt, language, phrase, standard
):
    result = answer(prompt, language)
    assert phrase in result["message"]
    assert result["details"]["sources"][0]["label"] == standard


def test_dot_and_doq_comparison_explains_different_transports():
    result = answer("Czym różni się DoT od DoQ?", "pl")
    assert "TCP 853" in result["message"] and "UDP 853" in result["message"]
    assert [source["label"] for source in result["details"]["sources"]] == [
        "IETF RFC 7858",
        "IETF RFC 9250",
    ]


@pytest.mark.parametrize(
    "prompt",
    [
        "Czym różnią się DoH, DoT i DoQ?",
        "How do DoH, DoT and DoQ differ?",
        "DoH vs DoT vs DoQ",
    ],
)
def test_three_dns_transports_are_explained_with_their_standards(prompt):
    result = answer(prompt, "pl")
    assert all(port in result["message"] for port in ("443", "TCP 853", "UDP 853"))
    assert {source["label"] for source in result["details"]["sources"]} == {
        "IETF RFC 8484",
        "IETF RFC 7858",
        "IETF RFC 9250",
    }


def test_synonym_comparison_uses_one_explanation():
    result = answer("Czym różni się adres WAN od publicznego IP?", "pl")
    assert "100.64.0.0/10" in result["message"]
    assert len(result["details"]["sources"]) == 1


@pytest.mark.parametrize(
    ("prompt", "language", "phrases", "sources"),
    [
        (
            "Jaka jest różnica między NAT-em a zaporą?",
            "pl",
            ("NAPT", "śledzi stan połączeń"),
            {"IETF RFC 3022", "NIST SP 800-41 Rev. 1"},
        ),
        (
            "What's the difference between double NAT and CGNAT?",
            "en",
            ("two address translators", "a provider can assign"),
            {"IETF RFC 3022", "IETF RFC 6598"},
        ),
        (
            "How does port forwarding work?",
            "en",
            ("selected inbound traffic", "firewall policy"),
            {"IETF RFC 3022", "NIST SP 800-41 Rev. 1"},
        ),
        (
            "Czy wyłączyć UPnP?",
            "pl",
            ("aplikacjom", "jeśli jej nie potrzebujesz"),
            {
                "OCF UPnP Internet Gateway Device v2",
                "RFC 6886 (NAT-PMP)",
                "IETF RFC 6887",
            },
        ),
        (
            "NAT-PMP vs PCP",
            "en",
            ("Its successor PCP", "firewall mappings"),
            {
                "OCF UPnP Internet Gateway Device v2",
                "RFC 6886 (NAT-PMP)",
                "IETF RFC 6887",
            },
        ),
        (
            "Does a public IPv6 address expose my device?",
            "en",
            ("routing, firewall rules", "Packet Too Big"),
            {"IETF RFC 6092", "IETF RFC 4890", "IETF RFC 9099"},
        ),
        (
            "Czy po IPv6 widać mnie z internetu?",
            "pl",
            ("trasy", "reguł zapory", "stanowa"),
            {"IETF RFC 6092", "IETF RFC 4890", "IETF RFC 9099"},
        ),
        (
            "Should I block all ICMPv6?",
            "en",
            ("Neighbor Discovery", "Packet Too Big", "Echo"),
            {"IETF RFC 4890", "IETF RFC 9099"},
        ),
    ],
)
def test_wan_exposure_questions_use_sources_and_operating_conditions(
    prompt, language, phrases, sources
):
    result = answer(prompt, language)
    assert all(phrase in result["message"] for phrase in phrases)
    labels = [source["label"] for source in result["details"]["sources"]]
    assert len(labels) == len(sources) and set(labels) == sources


def test_short_cgnat_question_uses_educational_answer():
    assert "100.64.0.0/10" in answer("CGNAT?", "pl")["message"]


@pytest.mark.parametrize("prompt", ["Explain WAN address", "What is a WAN IP?"])
def test_explicit_wan_definitions_keep_the_networking_source(prompt):
    result = answer(prompt, "en")
    assert result["details"]["sources"][0]["label"] == "IETF RFC 6598"


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Adres WAN", "get_wan_address"),
        ("Jaki jest adres WAN", "get_wan_address"),
        ("What is the WAN IP?", "get_wan_address"),
        ("What is WAN address?", "get_wan_address"),
        ("Publiczne IP?", "get_egress_ipv4"),
        ("What is my public IP?", "get_egress_ipv4"),
        ("Jaki publiczny IPv4 mam na WAN?", "get_public_ipv4"),
        ("What is the public IPv4 on WAN?", "get_public_ipv4"),
        ("Czy mam CGNAT?", "get_public_ipv4"),
        ("Am I behind CGNAT?", "get_public_ipv4"),
        ("Czy działa zapora?", "get_firewall_health"),
        ("Which firewall is active?", "get_firewall_backend"),
        ("Is there an IPv6 default route on the WAN?", "get_wan_ipv6_gateway"),
        ("Czy SNI jest monitorowane?", "get_sni_status"),
        ("Czy DNSSEC jest włączony?", "get_dns_protection"),
        ("Czy DNS jest rzeczywiście szyfrowany?", "get_dns_protection"),
        ("Czy działa awaryjny DNS?", "get_dns_protection"),
        ("Is upstream DNS encrypted right now?", "get_dns_protection"),
        ("Is the DNS fallback active?", "get_dns_protection"),
        ("Czy działa DNS?", "get_dns_runtime"),
        ("Czy jest aktualizacja GADNET?", "get_update_availability"),
        ("Ile mam kluczy dostępu?", "get_my_passkeys"),
        ("Łańcuch zaufania", "get_admin_certificate_chain"),
        ("Czy łańcuch zaufania jest poprawny?", "get_admin_certificate_chain"),
        ("Check TLS certificate chain", "get_admin_certificate_chain"),
        ("Czy router udostępnia właściwy certyfikat CA?", "get_distributed_ca_status"),
        ("Czy były nieudane logowania?", "get_sign_in_audit"),
        ("When was the last failed login?", "get_sign_in_audit"),
        ("Show the latest open anomaly alert", "get_latest_anomaly_alert"),
    ],
)
def test_educational_aliases_preserve_live_status_requests(prompt, operation):
    assert answer(prompt, "pl") is None
    assert quick_plan_request(prompt, "admin").operation == operation


def test_public_ipv4_definition_still_uses_sourced_knowledge():
    assert (
        answer("Co to jest publiczne IP?", "pl")["details"]["sources"][0]["label"]
        == "IETF RFC 6598"
    )


@pytest.mark.parametrize(
    "prompt",
    [
        "Porównaj hasła i zmień ustawienia DNS",
        "IDS vs IPS and block the laptop",
        "Czym różni się DNSSEC od DoH? Pokaż stan routera",
        "What is mutual TLS? Check the admin panel certificate chain",
        "Podałem hasło na fałszywej stronie. Zmień hasło administratora",
        "How do I verify a security alert? Block my laptop",
        "What is port forwarding? Disable the firewall",
        "Wyjaśnij NAT i pokaż adres WAN",
        "Disable UPnP",
    ],
)
def test_knowledge_does_not_consume_a_compound_command(prompt):
    assert answer(prompt, "en") is None


@pytest.mark.parametrize(
    "prompt",
    [
        "Podałem hasło na fałszywej stronie. Zmień hasło administratora",
        "I entered my password on a phishing site. Reboot the router",
        "Change my password",
    ],
)
def test_credential_guidance_keeps_system_command_guard(prompt):
    from api.admin.voice.assistant_session import is_critical_request

    assert is_critical_request(prompt)


@pytest.mark.parametrize(
    ("prompt", "language", "phrases", "sources"),
    [
        (
            "Czym różni się główny CA od pośredniego CA?",
            "pl",
            ("kotwicę zaufania", "nadrzędny urząd"),
            {"IETF RFC 5280"},
        ),
        (
            "What's the difference between TLS and mTLS?",
            "en",
            ("confidentiality", "both peers"),
            {"IETF RFC 9846", "IETF RFC 9525"},
        ),
        (
            "Jaka jest różnica między pośrednim CA a głównym CA?",
            "pl",
            ("kotwicę zaufania", "nadrzędny urząd"),
            {"IETF RFC 5280"},
        ),
        (
            "CRL vs OCSP",
            "en",
            ("signed list", "individual certificate"),
            {"IETF RFC 5280", "IETF RFC 6960"},
        ),
    ],
)
def test_pki_comparisons_explain_both_topics_with_distinct_sources(
    prompt, language, phrases, sources
):
    result = answer(prompt, language)
    assert result is not None
    assert all(phrase in result["message"] for phrase in phrases)
    labels = [source["label"] for source in result["details"]["sources"]]
    assert len(labels) == len(sources) and set(labels) == sources


@pytest.mark.parametrize(
    ("prompt", "language", "phrase"),
    [
        ("Dlaczego przeglądarka nie ufa certyfikatowi?", "pl", "niewłaściwego czasu"),
        (
            "Why doesn't my browser trust the certificate?",
            "en",
            "incorrect device clock",
        ),
    ],
)
def test_certificate_warning_questions_explain_possible_causes(
    prompt, language, phrase
):
    result = answer(prompt, language)
    assert phrase in result["message"]
    assert len(result["details"]["sources"]) == 2
