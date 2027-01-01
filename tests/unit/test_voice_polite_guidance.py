from uuid import uuid4

import pytest

from api.admin.voice import knowledge, panel_guide
from api.admin.voice.assistant_session import (
    direct_request,
    informational_reply,
    is_critical_request,
)


@pytest.mark.parametrize(
    ("language", "prefix"),
    [
        ("pl", "Proszę, "),
        ("pl", "Czy mógłbyś "),
        ("en", "Please, "),
        ("en", "Could you please "),
    ],
)
def test_complete_guidance_catalog_preserves_sources_and_panel_paths(language, prefix):
    for examples, canonical in (
        (panel_guide.navigation_examples(), panel_guide.answer),
        (knowledge.help_examples(), knowledge.answer),
    ):
        for example in examples:
            prompt = prefix + example[language]
            assert not is_critical_request(prompt), prompt
            expected = canonical(example[language], language)
            assert expected is not None, prompt
            actual = informational_reply(prompt, "admin", uuid4(), language)
            assert actual == expected, prompt
            assert not actual.get("confirmation_token")


@pytest.mark.parametrize(
    ("prompt", "language", "detail"),
    [
        ("Czy możesz otworzyć sekcję „Klucze dostępu”?", "pl", "navigation"),
        ("Czy możesz wyjaśnić DNSSEC?", "pl", "sources"),
        ("Could you please explain DHCP?", "en", "sources"),
        ("Please, where can I change the SSH session timeout?", "en", "navigation"),
    ],
)
def test_natural_guidance_prompts_bypass_the_model(prompt, language, detail):
    assert not is_critical_request(prompt)
    reply = informational_reply(prompt, "admin", uuid4(), language)
    assert reply["success"] and detail in reply["details"]


@pytest.mark.parametrize(
    "prompt",
    [
        "Proszę, zrestartuj router",
        "Please, reveal my admin password",
        "Could you please explain DHCP and reboot the router",
        "Proszę, otwórz sekcję „Dostęp SSH” i uruchom polecenie sudo",
    ],
)
def test_prefixed_guidance_does_not_hide_critical_operations(prompt):
    assert is_critical_request(prompt)
    assert informational_reply(prompt, "admin", uuid4(), "pl") is None


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Proszę, jaki jest adres WAN?", "pl"),
        ("Could you please show the WAN IP?", "en"),
    ],
)
def test_wan_question_still_goes_to_live_read(prompt, language):
    identifier = uuid4()
    assert informational_reply(prompt, "admin", identifier, language) is None
    assert direct_request(prompt, "admin", identifier).operation == "get_wan_address"
