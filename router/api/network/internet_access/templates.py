from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ...core.exceptions import StorageError
from ...infrastructure.logging.logger_factory import get_module_logger
from . import service
from .models import MAX_PROFILES, InternetPolicy, InternetProfile

_logger = get_module_logger(__name__)

SEEDED_KEY = "internet_access:seeded_templates"
_BUNDLED = (
    Path(__file__).resolve().parents[2] / "data" / "internet_profile_templates.json"
)


def load_templates() -> list[dict[str, Any]]:
    from ...core.config import _get_system_value

    configured = str(_get_system_value("INTERNET_ACCESS_TEMPLATES_PATH", "") or "")
    path = Path(configured.strip()) if configured.strip() else _BUNDLED
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        items = doc.get("templates") if isinstance(doc, dict) else None
        return [t for t in (items or []) if isinstance(t, dict)]
    except (OSError, ValueError) as exc:
        _logger.warning(f"internet profile templates unreadable ({path}): {exc}")
        return []


def _profile_from(template: dict[str, Any]) -> InternetProfile:
    return InternetProfile(
        template_id=template["id"],
        name=template["name"],
        description=template.get("description") or "",
        domains=template.get("domains") or [],
        cidrs=template.get("cidrs") or [],
        ports=template.get("ports") or [],
    )


def _adopt_or_create(
    profiles: list[InternetProfile], template: dict[str, Any]
) -> list[InternetProfile]:
    if any(p.template_id == template["id"] for p in profiles):
        return profiles
    legacy = set(template.get("legacy_names") or [])
    for i, profile in enumerate(profiles):
        if profile.template_id is None and profile.name in legacy:
            adopted = profile.model_copy(update={"template_id": template["id"]})
            return [*profiles[:i], adopted, *profiles[i + 1 :]]
    if len(profiles) >= MAX_PROFILES:
        return profiles
    return [*profiles, _profile_from(template)]


@service.policy_mutation
async def seed_ready_profiles() -> None:
    ready = [t for t in load_templates() if t.get("ready") is True and t.get("id")]
    (raw_seeded,) = await service.db.mget_primary([SEEDED_KEY])
    if raw_seeded is None and not await service.db.absence_confirmed_primary(
        SEEDED_KEY
    ):
        raise StorageError("Seeded internet profile templates could not be read")
    seeded = list(raw_seeded or [])
    pending = [t for t in ready if t["id"] not in seeded]
    if not pending:
        return
    policy = await service.load_policy(primary_only=True)
    profiles = policy.profiles
    for template in pending:
        try:
            profiles = _adopt_or_create(profiles, template)
        except (KeyError, ValidationError) as exc:
            _logger.warning(f"internet profile template {template['id']}: {exc}")
    if profiles is not policy.profiles:
        await service.save_policy(
            InternetPolicy(profiles=profiles, rules=policy.rules), "system"
        )
    await service.db.set(SEEDED_KEY, seeded + [t["id"] for t in pending])


__all__ = ["SEEDED_KEY", "load_templates", "seed_ready_profiles"]
