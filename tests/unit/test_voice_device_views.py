import json
from typing import get_args
from uuid import uuid4

import pytest

from api.admin.voice.assistant_context import Inventory
from api.admin.voice.assistant_models import (
    DeviceView,
    RoutineCommand,
    read_grammar,
    routine_grammar,
)
from api.admin.voice.assistant_session import direct_request, informational_reply
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.help_catalog import DEVICE_READ_TEMPLATES, device_read_examples


def test_examples_cover_all_modeled_device_views():
    assert DEVICE_READ_TEMPLATES.keys() == set(get_args(DeviceView))


@pytest.mark.parametrize(
    ("view", "language", "prompt"),
    [
        pytest.param(
            view,
            language,
            template.format(device=name),
            id=f"{view}-{language}-{variant}",
        )
        for view, templates in DEVICE_READ_TEMPLATES.items()
        for language, template in zip(("pl", "en"), templates, strict=True)
        for variant, name in (("plain", "KOMETA-9"), ("quoted", "«KOMETA-9»"))
    ],
)
def test_device_view_question_lands_on_the_named_device(view, language, prompt):
    conversation = uuid4()
    assert informational_reply(prompt, "admin", conversation, language) is None
    command = direct_request(prompt, "admin", conversation)
    assert command is not None
    assert (command.operation, command.device_view, command.target) == (
        "get_device",
        view,
        "KOMETA-9",
    )


@pytest.mark.parametrize(
    ("prompt", "protocol", "port"),
    [
        ("Czy Laptop może dotrzeć do 8.8.8.8 na porcie UDP 443?", "udp", 443),
        ("Czy Laptop może dotrzeć do 8.8.8.8:443/TCP?", "tcp", 443),
        ("Can Laptop reach 8.8.8.8 on UDP port 443?", "udp", 443),
        ("Can Laptop reach 8.8.8.8 on port 443 TCP?", "tcp", 443),
        ("Can Laptop reach 8.8.8.8:443?", None, 443),
        ("Can Laptop reach 8.8.8.8 on TCP port 443/UDP?", "tcp", None),
    ],
)
def test_destination_question_preserves_protocol_and_rejects_conflict(
    prompt, protocol, port
):
    command = quick_plan_request(prompt, "admin")
    assert (
        isinstance(command, RoutineCommand)
        and command.device_view == "internet_destination"
    )
    assert (
        command.target,
        command.name,
        command.port,
        command.destination_protocol,
    ) == ("Laptop", "8.8.8.8", port, protocol)


def test_help_uses_unambiguous_names_and_typed_devices_for_examples():
    inventory = Inventory(
        devices=[
            {"id": "router", "name": "SSH Router", "type": "computer"},
            {"id": "clone-a", "name": "Laptop", "type": "computer"},
            {"id": "clone-b", "name": "Laptop", "type": "computer"},
            {"id": "desk", "name": "Biuro i dom", "type": "computer"},
            {"id": "cam", "name": "Kamera nad drzwiami", "type": "camera"},
        ]
    )
    examples = device_read_examples(inventory)
    assert examples.keys() == DEVICE_READ_TEMPLATES.keys()
    for view, prompts in examples.items():
        expected = {
            "camera": ("Kamera nad drzwiami",) * 2,
            "camera_credentials": ("Kamera nad drzwiami",) * 2,
            "printer": ("nazwa urządzenia", "device name"),
        }.get(view, ("Biuro i dom",) * 2)
        for prompt, target in zip(prompts, expected, strict=True):
            command = quick_plan_request(prompt, "admin")
            assert isinstance(command, RoutineCommand), prompt
            assert (command.operation, command.device_view, command.target) == (
                "get_device",
                view,
                target,
            ), prompt


@pytest.mark.parametrize(
    "grammar",
    [routine_grammar(), read_grammar(("KOMETA-9",), (), ())],
    ids=["routine", "read-only"],
)
def test_planner_grammars_preserve_device_view_argument_boundaries(grammar):
    line = next(
        line for line in grammar.splitlines() if line.startswith("device-view ::=")
    )
    for view, parameter in (
        ("internet_destination", "destination-port"),
        ("traffic", "traffic-filters"),
        ("destination_history", "traffic-range"),
    ):
        assert f"{json.dumps(json.dumps(view))} {parameter}?" in line
    port_definition = next(
        line for line in grammar.splitlines() if line.startswith("destination-port ::=")
    )
    assert r"\"destination_protocol\"" in port_definition
