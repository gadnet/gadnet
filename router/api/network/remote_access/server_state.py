import json
from pathlib import Path
from typing import Any

from .models import ServerPlan

STATE_NAME = "server.json"
PENDING_NAME = "server-pending.json"


def read_state(directory: Path, name: str, default: Any) -> Any:
    path = directory / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def read_plan(directory: Path) -> dict:
    plan = ServerPlan.model_validate(read_state(directory, STATE_NAME, {}))
    return {
        "plan": plan.model_dump(),
        "pending": read_state(directory, PENDING_NAME, None) is not None,
    }
