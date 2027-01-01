#!/usr/bin/env python3

from __future__ import annotations

from ...core.config import _get_system_value
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from .models import (
    RoleCreateRequest,
    RoleDefaults,
    RoleDefinition,
    RoleSessionDefaults,
)
from .store import RoleExistsError, role_store

_logger = get_module_logger(__name__)

CHILD_SLUG = "child"
ASSISTED_SLUG = "assisted"

CHILD_SESSION = RoleSessionDefaults(
    session_mode="per_user",
    timeout_minutes=480,
    allowed_zones=["guest"],
    unauthorized_action="quarantine",
)
ASSISTED_SESSION = RoleSessionDefaults(
    session_mode="per_user",
    timeout_minutes=1440,
    allowed_zones=["trusted"],
    unauthorized_action="quarantine",
)

BUILTIN_TEMPLATES: dict[str, RoleCreateRequest] = {
    CHILD_SLUG: RoleCreateRequest(
        slug=CHILD_SLUG,
        name="Child",
        description=(
            "Hard control: Family-Safe DNS policy, SafeSearch, GADNET Browser "
            "only, keyword rules on URL, page metadata and content, guardian "
            "approval for unlocks."
        ),
        defaults=RoleDefaults(
            browser_mode="browser",
            browser_only_default=True,
            keyword_match_default=["url", "metadata", "text"],
            block_page_style="standard",
            guardian_ask=True,
            session_policy=CHILD_SESSION,
        ),
    ),
    ASSISTED_SLUG: RoleCreateRequest(
        slug=ASSISTED_SLUG,
        name="Assisted adult",
        description=(
            "Soft control: SafeSearch, scam and remote-desktop protection, "
            "large-type block page, keyword rules on URL and metadata only. "
            "Never restricts the device to the browser, so banking and "
            "messaging apps keep working."
        ),
        defaults=RoleDefaults(
            browser_mode="browser",
            browser_only_default=False,
            keyword_match_default=["url", "metadata"],
            block_page_style="large",
            guardian_ask=True,
            session_policy=ASSISTED_SESSION,
        ),
    ),
}

_SESSION_FILL_MARKER = "role_seed:session_policy_filled:{slug}"

_ASSISTED_PRESETS = ("banking_protection", "investment_protection")


def seed_enabled() -> bool:
    return bool(_get_system_value("ROLE_SEED_ENABLED", True, bool))


async def seed_builtin_roles(
    *, only: str | None = None, reset: bool = False, created_by: str = "system"
) -> list[str]:
    if only is None and not reset and not seed_enabled():
        _logger.info("policy-role seed disabled (ROLE_SEED_ENABLED=false)")
        return []

    written: list[str] = []
    for slug, template in BUILTIN_TEMPLATES.items():
        if only is not None and slug != only:
            continue
        if reset:
            await role_store.replace_definition(
                RoleDefinition(
                    slug=slug,
                    name=template.name,
                    description=template.description,
                    builtin=True,
                    defaults=template.defaults.model_copy(deep=True),
                    created_by=created_by,
                )
            )
            written.append(slug)
        else:
            try:
                await role_store.create_role(template, created_by, builtin=True)
                written.append(slug)
            except RoleExistsError:
                if await _fill_missing_session_policy(slug, template):
                    written.append(slug)
        try:
            await _attach_template_policies(slug, created_by)
        except Exception as exc:
            _logger.warning("policy attach for built-in role %s failed: %s", slug, exc)

    if written:
        _logger.info("policy-role seed wrote: %s", ", ".join(written))
    return written


async def _fill_missing_session_policy(slug: str, template: RoleCreateRequest) -> bool:
    if template.defaults.session_policy is None:
        return False
    marker = _SESSION_FILL_MARKER.format(slug=slug)
    if not await db.set_nx(marker, {"at": _now_iso()}):
        return False
    role = await role_store.get_role(slug)
    if role is None or not role.builtin or role.defaults.session_policy is not None:
        return False
    role.defaults.session_policy = template.defaults.session_policy.model_copy(
        deep=True
    )
    await role_store.replace_definition(role)
    _logger.info("policy-role seed: %s gained the template session policy", slug)
    return True


def _now_iso() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat()


async def _attach_template_policies(slug: str, created_by: str) -> None:
    from ...network.dns_filter.category_manager import category_manager
    from ...network.dns_filter.manager import dns_filter_manager
    from ...network.dns_filter.models import PolicyAssignmentScope

    if slug == CHILD_SLUG:
        if not getattr(category_manager, "_initialized", False):
            return
        existing = await category_manager._find_assignment_for_target(
            PolicyAssignmentScope.ROLE, None, None, None, role=slug
        )
        if existing is None:
            await category_manager.create_policy_from_kids_preset(
                role=slug,
                policy_name="Family-Safe (Kids) - child role",
                created_by=created_by,
            )
        return

    if slug == ASSISTED_SLUG:
        if getattr(dns_filter_manager, "_initialized", False):
            settings = await dns_filter_manager.get_settings()
            roles = list(getattr(settings, "safe_search_roles", []) or [])
            if slug not in roles:
                from ...network.dns_filter.models import DNSFilterSettingsUpdate

                await dns_filter_manager.update_settings(
                    DNSFilterSettingsUpdate(safe_search_roles=[*roles, slug])
                )
        await _ensure_push_protection_presets()


async def _ensure_push_protection_presets() -> None:
    from ...network.dns_filter.conditional_manager import (
        PRESET_TEMPLATES,
        conditional_block_manager,
    )

    if not getattr(conditional_block_manager, "_initialized", False):
        return
    existing = {r.name for r in await conditional_block_manager.get_rules()}
    for preset in _ASSISTED_PRESETS:
        name = PRESET_TEMPLATES.get(preset, {}).get("name")
        if name and name not in existing:
            await conditional_block_manager.create_from_preset(preset)
