import json
import shutil
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is required")
def test_dashboard_voice_transitions():
    root = Path(__file__).resolve().parents[3]
    result = subprocess.run(
        ["node", str(root / "tests/js/dashboard_voice_harness.cjs")],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS:" in result.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is required")
def test_every_navigation_answer_renders_in_dashboard():
    from api.admin.voice.assistant_session import informational_reply
    from api.admin.voice.panel_guide import PANEL_DESTINATIONS, navigation_examples

    root = Path(__file__).resolve().parents[3]
    catalog = []
    for destination, example in zip(
        PANEL_DESTINATIONS, navigation_examples(), strict=True
    ):
        for language in ("pl", "en"):
            reply = informational_reply(example[language], "admin", uuid4(), language)
            assert reply and reply["success"], example[language]
            navigation = reply["details"]["navigation"]
            assert navigation["label"] == getattr(destination, language)
            path = destination.path
            expected_path = path if path.startswith("/") else "/admin"
            if path and not path.startswith("/"):
                expected_path += f"/{path}"
            assert navigation["path"] == expected_path
            catalog.append({"language": language, "navigation": navigation})
    result = subprocess.run(
        [
            "node",
            str(root / "tests/js/dashboard_voice_harness.cjs"),
            "--navigation-catalog",
        ],
        cwd=root,
        input=json.dumps(catalog),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"PASS: rendered {len(catalog)} navigation replies" in result.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is required")
def test_rendered_dashboard_examples_resolve_to_the_advertised_operations():
    from api.admin.voice.assistant_models import (
        OPERATIONS,
        READ_OPERATIONS,
        RoutinePlan,
    )
    from api.admin.voice.assistant_session import direct_request, informational_reply

    root = Path(__file__).resolve().parents[3]
    result = subprocess.run(
        [
            "node",
            str(root / "tests/js/dashboard_voice_harness.cjs"),
            "--help-examples",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    examples = json.loads(result.stdout)
    for language in ("pl", "en"):
        assert set(OPERATIONS) - READ_OPERATIONS <= {
            entry["operation"] for entry in examples if entry["language"] == language
        }
    for example in examples:
        operation, prompt, language = (
            example["operation"],
            example["prompt"],
            example["language"],
        )
        conversation = uuid4()
        assert (
            informational_reply(prompt, "admin", conversation, language) is None
        ), prompt
        command = direct_request(prompt, "admin", conversation)
        assert command is not None, prompt
        steps = command.steps if isinstance(command, RoutinePlan) else [command]
        expected = (
            ["create_user", "assign_owner", "move_device"]
            if operation == "create_user"
            and ("a następnie" in prompt or ", then" in prompt)
            else [operation]
        )
        assert [step.operation for step in steps] == expected, prompt


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is required")
def test_voice_capture_lifecycle_and_resampling():
    root = Path(__file__).resolve().parents[3]
    result = subprocess.run(
        ["node", str(root / "tests/js/voice_recorder_harness.cjs")],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS:" in result.stdout
