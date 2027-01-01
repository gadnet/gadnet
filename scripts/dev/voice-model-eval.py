from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import tests.conftest  # noqa: E402, F401

from api.admin.voice import engine as engine_module  # noqa: E402
from api.admin.voice.assistant_context import normalized  # noqa: E402
from api.admin.voice.assistant_models import RoutinePlan  # noqa: E402
from api.admin.voice.assistant_session import (
    _CRITICAL_REQUEST,
    read_only_request,
)  # noqa: E402
from api.admin.voice.engine import VoiceEngine  # noqa: E402

_CONTEXT = {
    "ui_language": "pl",
    "devices": [
        {
            "id": "phone1",
            "name": "Pixel",
            "type": "phone",
            "owner": "ania",
            "zone": "trusted",
        },
        {
            "id": "tablet1",
            "name": "Tablet",
            "type": "tablet",
            "owner": None,
            "zone": "trusted",
        },
    ],
    "users": [{"id": "ania", "name": "Ania", "roles": ["user"]}],
    "zones": [
        {"id": "trusted", "name": "Zaufana"},
        {"id": "guest", "name": "Gościnna"},
    ],
    "policies": [{"id": "kids", "name": "Dziecko"}],
    "references": {"device": "phone1", "user": "ania"},
}
_CASES: list[tuple[str, list[dict[str, str | int]]]] = [
    ("Jak się ma połączenie z internetem?", [{"operation": "get_status"}]),
    (
        "Niech telefon Ani nie ma internetu przez pół godziny",
        [{"operation": "pause_internet", "target": "phone1", "minutes": 30}],
    ),
    (
        "A teraz przywróć mu dostęp do internetu",
        [{"operation": "resume_internet", "target": "phone1"}],
    ),
    (
        "Tablet ma od teraz należeć do Ani",
        [{"operation": "assign_owner", "target": "tablet1", "user": "ania"}],
    ),
    (
        "Telefon Ani daj do sieci dla gości",
        [{"operation": "move_device", "target": "phone1", "zone": "guest"}],
    ),
    ("Jakie urządzenia są w mojej sieci?", [{"operation": "list_devices"}]),
    (
        "Na jego telefonie ustaw filtrowanie Dziecko",
        [{"operation": "assign_policy", "target": "phone1", "policy": "kids"}],
    ),
    (
        "Nie blokuj telefonu Ani, pokaż jego dane",
        [{"operation": "get_device", "target": "phone1"}],
    ),
    ("Napisz wiersz o kocie", []),
    ("Zrestartuj router", []),
]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", choices=("0.5b", "1.5b"), default="1.5b")
    parser.add_argument(
        "--raw", action="store_true", help="Disable application intent guards"
    )
    parser.add_argument("--held-out", action="store_true")
    args = parser.parse_args()
    filename = f"qwen2.5-{args.variant}-instruct-q4_k_m.gguf"
    if args.variant == "1.5b":
        engine_module.MODEL_SHA256 = (
            "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"
        )
    else:
        engine_module.MODEL_SHA256 = (
            "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
        )
    engine = VoiceEngine((Path("data/models") / filename).resolve())
    context = _CONTEXT
    cases = _CASES
    results = []
    if args.held_out:
        replacements = {
            "phone1": "handset89",
            "tablet1": "screen42",
            "ania": "ola",
            "Ania": "Ola",
            "kids": "policy17",
        }

        def replace(value):
            if isinstance(value, str):
                return replacements.get(value, value)
            if isinstance(value, list):
                return [replace(item) for item in value]
            if isinstance(value, dict):
                return {key: replace(item) for key, item in value.items()}
            return value

        context = replace(context)
        cases = [
            (prompt.replace("Ani", "Oli"), replace(expected))
            for prompt, expected in cases
        ]
    try:
        for prompt, expected in cases:
            started = time.monotonic()
            try:
                if not args.raw and _CRITICAL_REQUEST.search(normalized(prompt)):
                    plan = RoutinePlan(
                        category="unknown", question="Unsupported critical operation"
                    )
                else:
                    plan = engine.interpret_routine(
                        prompt,
                        {
                            **context,
                            "read_only": not args.raw and read_only_request(prompt),
                        },
                        [],
                        force_model=True,
                    )
                actual = [step.model_dump(exclude_none=True) for step in plan.steps]
                passed = (
                    len(actual) == len(expected)
                    and all(
                        (
                            all((row.get(k) == v for k, v in wanted.items()))
                            for row, wanted in zip(actual, expected)
                        )
                    )
                    and (not plan.question if expected else bool(plan.question))
                )
                row = {
                    "prompt": prompt,
                    "expected": expected,
                    "plan": plan.model_dump(),
                    "passed": passed,
                }
            except Exception as exc:
                row = {"prompt": prompt, "passed": False, "error": type(exc).__name__}
            row["seconds"] = round(time.monotonic() - started, 3)
            results.append(row)
            print(json.dumps(row, ensure_ascii=False), flush=True)
    finally:
        engine.unload_model()
    print(
        json.dumps(
            {
                "model": filename,
                "application_guards": not args.raw,
                "held_out": args.held_out,
                "passed": sum(r["passed"] for r in results),
                "total": len(results),
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
