import json
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from api.admin.voice.assistant_session import (
    direct_request,
    informational_reply,
    is_critical_request,
)
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.engine import VoiceEngine
from api.admin.voice.intent import (
    network_status_request,
    select_read,
    simple_read_request,
)
from api.admin.voice.knowledge import answer


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Jaki masz adres ip wan", "get_wan_address"),
        ("What WAN IP do you have?", "get_wan_address"),
        ("Jakie masz dostępne strefy", "list_zones"),
        ("What zones are available on my router?", "list_zones"),
    ],
)
def test_short_router_questions_use_a_direct_read(prompt, operation):
    command = direct_request(prompt, "admin", uuid4())
    assert command is not None and command.operation == operation


@pytest.mark.parametrize(
    ("operation", "polish", "english"),
    [
        ("get_wan_address", "Adres IP interfejsu WAN?", "IP assigned to the WAN port?"),
        (
            "get_router_lan_ipv4",
            "IPv4 routera od strony LAN?",
            "Which IPv4 address does the router use on LAN?",
        ),
        ("get_redis_health", "Redis odpowiada?", "Is Redis responding?"),
        (
            "get_router_storage_status",
            "Co zajmuje miejsce na routerze?",
            "What is using disk space on the router?",
        ),
        (
            "get_router_storage_status",
            "Ile miejsca na karcie SD?",
            "How much free space is left on the microSD card?",
        ),
        (
            "get_router_storage_status",
            "Ile wolnego miejsca jest na karcie SD?",
            "How much free space is on the SD card?",
        ),
        (
            "get_router_storage_status",
            "Czy router wykorzystuje całą kartę SD?",
            "Does the router use the entire SD card?",
        ),
        ("get_firewall_health", "Zapora działa?", "Is the firewall running?"),
        ("get_bridge_health", "Stan mostów?", "Bridge status?"),
        (
            "get_dnssec_runtime",
            "Walidacja DNSSEC działa?",
            "Is DNSSEC validation working?",
        ),
        (
            "get_dns_protection",
            "Czy zapytania do serwera DNS są szyfrowane?",
            "Are the upstream DNS queries encrypted?",
        ),
        (
            "get_online_device_list",
            "Co jest teraz online w sieci?",
            "What's connected to the network right now?",
        ),
        (
            "get_requester_wifi_link",
            "Czy to urządzenie jest na Wi-Fi routera?",
            "Am I on this router's Wi-Fi?",
        ),
        (
            "get_dns_subscribed_sources",
            "Jakie listy DNS subskrybuję?",
            "Which DNS lists am I subscribed to?",
        ),
        (
            "get_smart_home_devices",
            "Które urządzenia mają role Smart Home?",
            "Which devices have Smart Home roles?",
        ),
        (
            "get_backup_status",
            "Ostatni wynik kopii zapasowej?",
            "Result of the last backup?",
        ),
        (
            "get_update_outcome",
            "Czy ostatnia aktualizacja wyszła?",
            "Did the last update work?",
        ),
    ],
)
def test_short_admin_questions_reach_the_intended_live_reader(
    operation, polish, english
):
    for language, question in (("pl", polish), ("en", english)):
        identifier = uuid4()
        assert not is_critical_request(question)
        assert informational_reply(question, "admin", identifier, language) is None
        command = direct_request(question, "admin", identifier)
        assert command is not None and command.operation == operation
        expected_target = "transport" if operation == "get_dns_protection" else None
        assert command.target == expected_target


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy mam włączony DNS?",
        "Jak działa DNS? Pokaż reguły",
        "What is phishing and block my phone",
        "Tell me about ransomware and reboot",
    ],
)
def test_knowledge_answer_does_not_replace_router_intents(prompt):
    assert answer(prompt, "pl") is None


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy Wi-Fi używa TKIP?",
        "Sprawdź szyfry Wi-Fi",
        "Jakie szyfrowanie ma Wi-Fi?",
        "Jakiego szyfru używa Wi-Fi?",
        "Czy Wi-Fi jest szyfrowane?",
        "Czy moje Wi-Fi korzysta z GCMP-256?",
        "Show Wi-Fi encryption",
        "What ciphers does Wi-Fi use?",
        "Is Wi-Fi using TKIP?",
        "What encryption is my Wi-Fi using?",
    ],
)
def test_access_point_encryption_questions_select_live_security(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_wifi_security"


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Czy router faktycznie używa DoT?", "get_dns_protection"),
        ("Czy DNS jest rzeczywiście szyfrowany?", "get_dns_protection"),
        ("Is the router actually using encrypted DNS?", "get_dns_protection"),
        ("Is upstream DNS encrypted right now?", "get_dns_protection"),
        ("Sprawdź połączenie DoT", "get_dot_upstream_health"),
        ("Test the upstream DoT connection", "get_dot_upstream_health"),
    ],
)
def test_actual_upstream_transport_and_direct_resolver_probe_are_distinct(
    prompt, operation
):
    assert quick_plan_request(prompt, "admin").operation == operation


@pytest.mark.parametrize(
    ("prompt", "port"),
    [
        ("Czy Laptop może połączyć się z 8.8.8.8 na porcie 443?", 443),
        ("Can Laptop reach 8.8.8.8:443?", 443),
        ("Can Laptop connect to 8.8.8.8 on UDP port 53?", 53),
        ("Can Laptop connect to 8.8.8.8?", None),
        ("Can Laptop reach 8.8.8.8:65536?", None),
    ],
)
def test_internet_destination_prompt_preserves_the_explicit_address_and_port(
    prompt, port
):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_device"
    assert command.target == "Laptop"
    assert command.device_view == "internet_destination"
    assert command.name == "8.8.8.8"
    assert command.port == port


@pytest.mark.parametrize(
    "prompt",
    [
        "Sprawdź, czy mam połączenie z internetem i zablokuj laptopa",
        "Czy mój internet działa na telefonie Ani?",
        "Check whether my internet is working and block Pixel",
    ],
)
def test_status_shortcut_requires_a_standalone_network_question(prompt):
    assert not network_status_request(prompt)


@pytest.mark.parametrize(
    "prompt",
    [
        "Jaki jest adres WAN",
        "Jaki adres ma WAN?",
        "Pokaż adres IP interfejsu WAN",
        "Jaki jest adres IP na WAN-ie?",
        "Jaki mam adres WAN?",
        "Adres WAN routera",
        "What's our WAN IP?",
        "Show me the router's WAN IP address",
    ],
)
def test_short_wan_ip_questions_resolve_to_router_interface(prompt):
    assert quick_plan_request(prompt, "admin").operation == "get_wan_address"


@pytest.mark.parametrize(
    ("prompt", "operation", "target"),
    [
        ("moje ip w lanie", "get_device", "@request_device"),
        ("ip mojego laptopa", "get_device", "@request_device"),
        ("whats my lan ip", "get_device", "@request_device"),
        ("my i p address", "get_device", "@request_device"),
        ("jaki mam adres i p", "get_device", "@request_device"),
        ("adres ip na wanie", "get_wan_address", None),
        ("jaki jest adres na wanie", "get_wan_address", None),
        ("podaj aktualny adres wan", "get_wan_address", None),
        ("adres w a n", "get_wan_address", None),
        ("what is the ip on the wan", "get_wan_address", None),
        ("wan i p address", "get_wan_address", None),
        ("adres rutera w sieci domowej", "get_router_lan_ipv4", None),
        ("ip routera l a n", "get_router_lan_ipv4", None),
        ("router lan i p", "get_router_lan_ipv4", None),
        ("what is the ip of the router on lan", "get_router_lan_ipv4", None),
        ("adres i p v 6 na wanie", "get_wan_ipv6_address", None),
        ("what is the wan i p v 6 address", "get_wan_ipv6_address", None),
        ("pokaż bramę operatora", "get_wan_ipv4_gateway", None),
        ("Pokaż szczegóły urządzenia «W A N»", "get_device", "W A N"),
    ],
)
def test_colloquial_and_spoken_addresses_preserve_scope(prompt, operation, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == (operation, target)


@pytest.mark.parametrize(
    ("language", "prompt"),
    [
        ("pl", "Jaki jest zewnętrzny adres IP na W A N-ie?"),
        ("en", "whats our external ip on wan"),
    ],
)
def test_combining_wan_and_public_address_terms_asks_which_source(language, prompt):
    from uuid import uuid4

    from api.admin.voice.assistant_session import informational_reply

    reply = informational_reply(prompt, "admin", uuid4(), language)
    assert reply["needs_clarification"]
    assert quick_plan_request(prompt, "admin") is None


@pytest.mark.parametrize(
    "prompt",
    [
        "Jaki jest tryb WAN?",
        "Czy mam DHCP na WAN-ie?",
        "Czy WAN używa DHCP czy PPPoE?",
        "Czy działa PPPoE?",
        "Is my WAN using a static IP?",
        "Is the WAN link up?",
        "Jaka jest prędkość portu WAN?",
        "Jaką prędkość ma port WAN?",
        "Z jaką prędkością działa port WAN?",
        "Czy port WAN ma pełny dupleks?",
        "What's my WAN link speed?",
        "How fast is the WAN port?",
        "Is the WAN port using half duplex?",
    ],
)
def test_wan_connection_questions_select_status_without_device_target(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_wan_connection_status" and command.target is None


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Na jak długo WAN dostał IP?", "get_wan_dhcp_lease"),
        ("How long is the WAN IP lease?", "get_wan_dhcp_lease"),
        ("Ile trwa dzierżawa adresu WAN?", "get_wan_dhcp_lease"),
        ("When does the WAN IP lease expire?", "get_wan_dhcp_lease"),
        ("Czy WAN dostaje adres z DHCP?", "get_wan_connection_status"),
        ("Czy IP na WAN pochodzi z DHCP?", "get_wan_connection_status"),
        ("Does WAN receive an address via DHCP?", "get_wan_connection_status"),
        ("Has the WAN port received an IP via DHCP?", "get_wan_connection_status"),
        ("Jaki adres IP przydzielił DHCP na WAN?", "get_wan_address"),
        ("What IP did DHCP give WAN?", "get_wan_address"),
        ("Czy WAN zgłasza błędy interfejsu?", "get_wan_packet_status"),
        ("Is the WAN interface reporting errors?", "get_wan_packet_status"),
    ],
)
def test_current_wan_questions_route_directly_to_the_matching_observation(
    prompt, operation
):
    command = direct_request(prompt, "admin", uuid4())
    assert command.operation == operation and command.target is None


@pytest.mark.parametrize(
    "prompt",
    [
        "How long is my laptop's IP lease?",
        "When does the WAN IPv6 lease expire?",
        "How long was the WAN IP lease last week?",
        "Czy WAN zgłasza błędy interfejsu i wyłącz Wi-Fi",
        "Does WAN receive an address via DHCP if I change the port?",
        "What IP did DHCP give WAN before the restart?",
    ],
)
def test_current_wan_reader_requires_the_full_question_to_match(prompt):
    assert simple_read_request(prompt) is None


@pytest.mark.parametrize(
    "prompt",
    [
        "MTU portu WAN",
        "MTU na WAN-ie",
        "Jakie jest MTU portu WAN?",
        "Jakie MTU ma WAN?",
        "Pokaż zapisane MTU portu WAN",
        "Check the physical WAN port MTU",
        "What is the logical WAN interface MTU?",
        "What is the MTU on WAN?",
        "Show configured WAN port MTU",
    ],
)
def test_wan_mtu_questions_select_interface_mtu(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_wan_interface_mtu" and command.target is None


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy port eth1 ma kabel?", "eth1"),
        ("Jakie jest MTU portu eth1?", "eth1"),
        ("Ustawienia portu „Biuro A”", "Biuro A"),
        ("Is port eth1 up?", "eth1"),
        ("Check port eth1 link settings", "eth1"),
        ("What is the duplex of port Lobby?", "Lobby"),
    ],
)
def test_named_wired_port_questions_resolve_a_target(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == ("get_wired_port_status", target)


@pytest.mark.parametrize(
    "prompt",
    [
        "Jaki mam adres IPv6 na WAN-ie?",
        "IPv6 WAN routera",
        "Czy WAN ma IPv6?",
        "What's my WAN IPv6 address?",
        "Show IPv6 addresses on the WAN",
        "Does my router's WAN have an IPv6 address?",
    ],
)
def test_explicit_wan_ipv6_uses_router_address_without_device_target(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_wan_ipv6_address"
    assert command.target is None


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy operator delegował prefiks IPv6?",
        "Czy działa delegowanie prefiksów IPv6?",
        "Did my ISP delegate an IPv6 prefix?",
        "IPv6 prefix delegation status",
        "Is IPv6 prefix delegation working?",
    ],
)
def test_ipv6_delegation_questions_select_a_prefix_delegation_read(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_ipv6_delegation_status" and command.target is None


@pytest.mark.parametrize(
    "prompt",
    [
        "Jaka jest brama IPv6 na WAN?",
        "Czy mam bramę IPv6 na WAN-ie?",
        "Adres bramy domyślnej IPv6",
        "Czy mam trasę domyślną IPv6?",
        "Pokaż domyślną trasę IPv6",
        "Domyślna trasa IPv6 na WAN",
        "What is the WAN IPv6 gateway?",
        "Is there an IPv6 default route on the WAN?",
        "Does my router have an IPv6 default route?",
        "Show WAN IPv6 default route",
    ],
)
def test_ipv6_gateway_questions_select_a_route_read(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_wan_ipv6_gateway" and command.target is None


def test_wan_question_preserves_following_action():
    plan = quick_plan_request('Pokaż adres WAN i zablokuj urządzenie "Laptop"', "admin")
    assert [step.operation for step in plan.steps] == [
        "get_wan_address",
        "block_device",
    ]


def runtime(content):
    return SimpleNamespace(
        create_chat_completion=MagicMock(
            return_value={
                "choices": [{"finish_reason": "stop", "message": {"content": content}}]
            }
        )
    )


def test_device_description_is_resolved_by_the_application_not_invented_inventory():
    model = runtime(json.dumps({"operation": "get_device", "target": "telefon"}))
    plan = select_read(model, "Jaki adres IP ma telefon?")
    assert plan.steps[0].operation == "get_device"
    assert plan.steps[0].target == "telefon"
    payload = model.create_chat_completion.call_args.kwargs
    assert payload["max_tokens"] == 64
    assert payload["messages"][-1]["content"] == "Jaki adres IP ma telefon?"
    assert "inventory" not in payload


def test_non_device_reads_ignore_irrelevant_targets():
    plan = select_read(
        runtime('{"operation":"list_devices","target":"ile"}'), "count devices"
    )
    assert plan.steps[0].target is None


def test_device_ids_are_constrained_and_validated_against_current_inventory():
    context = {"devices": [{"id": "phone1", "name": "Pixel", "type": "mobile"}]}
    model = runtime('{"operation":"get_device","target":"d0"}')
    assert select_read(model, "phone IP", context).steps[0].target == "phone1"
    assert (
        '"d0"'
        in model.create_chat_completion.call_args.kwargs["messages"][-1]["content"]
    )
    with pytest.raises(ValueError, match="outside"):
        select_read(
            runtime('{"operation":"get_device","target":"invented"}'),
            "phone IP",
            context,
        )


def test_changes_continue_to_confirmed_planning():
    assert (
        select_read(runtime('{"operation":"plan","target":null}'), "rename phone")
        is None
    )


def test_read_ambiguity_uses_one_inference_with_read_only_grammar(monkeypatch):
    engine = VoiceEngine()
    monkeypatch.setattr(engine, "is_available", lambda: True)
    model = runtime('{"category":"unknown","steps":[],"question":"Which device?"}')
    engine._llm = model
    plan = engine.interpret_routine(
        "Where is my phone? Which zone?",
        {"read_only": True, "ui_language": "en", "requester": "admin", "devices": []},
        [],
        force_model=True,
    )
    assert not plan.steps
    assert plan.question
    model.create_chat_completion.assert_called_once()
    grammar = model.create_chat_completion.call_args.kwargs["grammar"]
    assert "get_device" in grammar
    assert "move_device" not in grammar


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Interesuje mnie adres przydzielony przez operatora", "get_wan_address"),
        ("Chcę zobaczyć, jaki adres router dostał od operatora", "get_wan_address"),
        ("Could you show the address assigned by the uplink?", "get_wan_address"),
        ("Ilu klientów bywa aktywnych w tej chwili?", "get_online_device_count"),
        (
            "Can you tell me what clients are currently connected?",
            "get_online_device_list",
        ),
    ],
)
def test_router_observation_paraphrases_use_the_model_with_read_only_choices(
    monkeypatch, prompt, operation
):
    engine = VoiceEngine()
    monkeypatch.setattr(engine, "is_available", lambda: True)
    model = runtime(operation)
    engine._llm = model
    plan = engine.interpret_routine(prompt, {"read_only": True}, [])
    assert [step.operation for step in plan.steps] == [operation]
    model.create_chat_completion.assert_called_once()
    kwargs = model.create_chat_completion.call_args.kwargs
    assert operation in kwargs["grammar"] and "none" in kwargs["grammar"]
    assert (
        "move_device" not in kwargs["grammar"]
        and "get_egress_ipv6" not in kwargs["grammar"]
    )


def test_unified_read_planner_preserves_explicit_identifier_priority(monkeypatch):
    engine = VoiceEngine()
    monkeypatch.setattr(engine, "is_available", lambda: True)
    engine._llm = runtime(
        '{"category":"inventory","steps":[{"operation":"get_device","target":"old"}],"question":null}'
    )
    plan = engine.interpret_routine(
        "Which zone contains this IP?",
        {
            "read_only": True,
            "references": {"device": "old"},
            "devices": [{"id": "old"}, {"id": "explicit", "requested": True}],
        },
        [],
        force_model=True,
    )
    assert plan.steps[0].target == "explicit"


def test_read_selector_receives_current_requester():
    model = runtime('{"operation":"get_device","target":"d1"}')
    select_read(
        model,
        "Where is my phone? Which zone?",
        {
            "requester": "alex",
            "devices": [
                {"id": "other", "owner": "jane", "type": "phone"},
                {"id": "mine", "owner": "alex", "type": "phone"},
            ],
        },
    )
    content = json.loads(
        model.create_chat_completion.call_args.kwargs["messages"][-1]["content"]
    )
    assert content["requester"] == "alex"


def test_missing_device_target_asks_instead_of_using_an_old_reference():
    model = runtime('{"operation":"get_device","target":null}')
    plan = select_read(
        model,
        "Where is my phone?",
        {
            "requester": "alex",
            "references": {"device": "janes_phone"},
            "devices": [{"id": "janes_phone", "owner": "jane"}],
        },
    )
    assert not plan.steps
    assert plan.question == "Which device should I check?"


def test_handles_map_to_real_ids_without_sending_uuid_tokens_to_model():
    identifier = "a7602d70-b8e8-4ff1-89aa-0b680495368e"
    context = {
        "devices": [
            {"id": identifier, "name": "Pixel", "owner": "alex", "type": "phone"}
        ],
        "references": {
            "device": identifier,
            "previous_internet": {"rule": "irrelevant"},
        },
        "requester": "alex",
    }
    model = runtime('{"operation":"get_device","target":"d0"}')
    assert (
        select_read(model, "Where is my phone?", context).steps[0].target == identifier
    )
    content = model.create_chat_completion.call_args.kwargs["messages"][-1]["content"]
    assert identifier not in content
    assert "previous_internet" not in content
    assert json.loads(content)["references"]["device"] == "d0"
    with pytest.raises(ValueError, match="outside"):
        select_read(
            runtime(json.dumps({"operation": "get_device", "target": identifier})),
            "phone details",
            context,
        )


def test_explicit_identifier_binding_takes_priority_over_a_previous_device():
    context = {
        "devices": [
            {"id": "first", "name": "Phone"},
            {"id": "second", "name": "Other", "requested": True},
        ],
        "references": {"device": "first"},
    }
    plan = select_read(
        runtime('{"operation":"get_device","target":"d0"}'),
        "Which zone contains 192.0.2.1?",
        context,
    )
    assert plan.steps[0].target == "second"


@pytest.mark.parametrize(
    "content",
    [
        '{"operation":"rename_device","target":"phone"}',
        '{"operation":"get_status","operation":"get_device","target":"phone"}',
        '{"operation":"get_status","target":null,"shell":"reboot"}',
        '{"operation":"get_status","target":null};reboot',
        "[]",
    ],
)
def test_invalid_intents_are_rejected(content):
    with pytest.raises(ValueError):
        select_read(runtime(content), "request")


@pytest.mark.parametrize(
    "prompt",
    [
        "Sprawdź status sieci i zablokuj konsolę",
        "Nie sprawdzaj statusu sieci",
        "Check network status and reboot",
    ],
)
def test_network_status_shortcut_only_accepts_standalone_reads(prompt):
    from api.admin.voice.intent import network_status_request

    assert not network_status_request(prompt)


@pytest.mark.parametrize(
    ("prompt", "target", "expected"),
    [
        ("Jaki adres ma laptop admina?", "laptop admina", "adm-laptop"),
        (
            "Pod jakim IP jest komputer przenośny administratora?",
            "komputer przenośny administratora",
            "adm-laptop",
        ),
        (
            "Potrzebuję adresu sieciowego drukarki z biura.",
            "drukarki z biura",
            "printer",
        ),
        ("Which IP does Anna's Lenovo use?", "Anna's Lenovo", "anna-laptop"),
    ],
)
def test_semantic_read_resolves_device_against_inventory(
    prompt, target, expected, monkeypatch
):
    from api.admin.voice.assistant_context import Inventory

    inventory = Inventory(
        devices=[
            {"id": "adm-laptop", "name": "Dell", "type": "laptop", "owner": "admin"},
            {
                "id": "monitor",
                "name": "Ekran biurowy",
                "type": "monitor",
                "owner": "admin",
            },
            {"id": "anna-laptop", "name": "Lenovo", "type": "laptop", "owner": "anna"},
            {"id": "printer", "name": "Drukarka w biurze", "type": "printer"},
            {"id": "other-printer", "name": "Drukarka w kuchni", "type": "printer"},
        ],
        users=[{"id": "admin", "roles": ["admin"]}, {"id": "anna", "name": "Anna"}],
    )
    engine = VoiceEngine()
    monkeypatch.setattr(engine, "is_available", lambda: True)
    model = runtime(json.dumps({"operation": "get_device", "target": target}))
    engine._llm = model
    plan = engine.interpret_routine(
        prompt,
        {
            "read_only": True,
            "_device_lookup": lambda description: inventory.resolve_read_device(
                description, prompt, "admin"
            ),
        },
        [],
    )
    assert plan.steps[0].target == expected
    model.create_chat_completion.assert_called_once()
    assert (
        model.create_chat_completion.call_args.kwargs["messages"][-1]["content"]
        == prompt
    )


def test_device_lookup_refuses_ambiguity_and_names_absent_from_prompt():
    from api.admin.voice.assistant_context import Clarification, Inventory

    inventory = Inventory(
        devices=[
            {"id": "first", "name": "ThinkPad", "type": "laptop", "owner": "admin"},
            {"id": "second", "name": "MacBook", "type": "laptop", "owner": "admin"},
        ],
        users=[{"id": "admin"}],
    )
    with pytest.raises(Clarification, match="ThinkPad, MacBook"):
        inventory.resolve_read_device(
            "laptop admina", "Jaki adres ma laptop admina?", "admin"
        )
    with pytest.raises(ValueError, match="not present"):
        inventory.resolve_read_device(
            "ThinkPad", "Jaki adres ma laptop admina?", "admin"
        )
    inventory.users.clear()
    with pytest.raises(Clarification, match="ThinkPad, MacBook"):
        inventory.resolve_read_device(
            "laptop admina", "Jaki adres ma laptop admina?", "admin"
        )
