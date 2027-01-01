from uuid import uuid4

import pytest

from api.admin.voice.assistant_models import READ_OPERATIONS, RoutinePlan
from api.admin.voice.assistant_session import direct_request, informational_reply
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.help_catalog import READ_EXAMPLES


@pytest.mark.parametrize(
    ("lang", "index", "prefix"),
    [
        ("pl", 0, "Proszę, "),
        ("pl", 0, "Czy mógłbyś "),
        ("en", 1, "Please, "),
        ("en", 1, "Could you please "),
    ],
)
def test_complete_read_catalog_accepts_conversational_prefixes(lang, index, prefix):
    for operation, examples in READ_EXAMPLES.items():
        prompt = prefix + examples[index]
        identifier = uuid4()
        assert informational_reply(prompt, "admin", identifier, lang) is None, prompt
        command = direct_request(prompt, "admin", identifier)
        assert getattr(command, "operation", None) == operation, prompt


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy możesz pokazać rezerwację DHCP dla «Dom i Praca»?", "Dom i Praca"),
        (
            'Could you please show the DHCP reservation for "Work and Home"?',
            "Work and Home",
        ),
    ],
)
def test_polite_read_keeps_a_quoted_target_intact(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_device"
    assert command.device_view == "static_ip"
    assert command.target == target


@pytest.mark.parametrize(
    "prompt",
    [
        "Proszę, pokaż mój adres IP, a następnie pokaż adres WAN.",
        "Please, show my IP address and then show the WAN IP.",
    ],
)
def test_polite_multiple_reads_keep_all_steps(prompt):
    plan = quick_plan_request(prompt, "admin")
    assert isinstance(plan, RoutinePlan)
    assert [step.operation for step in plan.steps] == ["get_device", "get_wan_address"]


@pytest.mark.parametrize(
    "prompt",
    [
        "Please do not disable user Ania and show the WAN IP",
        "Proszę, nie wyłączaj konta Ania",
        "Please, disable user Ania if the router is up",
        "Czy możesz wyłączyć konto Ania lub konto Bo?",
        "Please, disable user Ania and do the other thing",
    ],
)
def test_polite_prefix_preserves_negation_and_unresolved_clauses(prompt):
    plan = quick_plan_request(prompt, "admin")
    assert plan is None or (isinstance(plan, RoutinePlan) and plan.question)


def test_regular_change_still_has_the_existing_plan():
    plan = quick_plan_request("Disable user Ania", "admin")
    assert plan.operation not in READ_OPERATIONS
    assert (plan.operation, plan.target) == ("disable_user", "Ania")


def test_already_supported_mixed_plan_still_requires_both_steps():
    plan = quick_plan_request(
        "Could you show zones and then disable user Ania", "admin"
    )
    assert isinstance(plan, RoutinePlan)
    assert [step.operation for step in plan.steps] == ["list_zones", "disable_user"]


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Czy możesz podać adres WAN?", "get_wan_address"),
        ("Czy mogłabyś sprawdzić maskę na WAN?", "get_wan_ipv4_subnet"),
        ("Czy możesz pokazać pule DHCP?", "get_dhcp_pool_status"),
    ],
)
def test_polish_modal_verb_with_infinitive(question, expected):
    assert quick_plan_request(question, "admin").operation == expected
