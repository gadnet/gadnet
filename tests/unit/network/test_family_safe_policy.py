from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.dns_filter.category_manager import (
    CategoryManager,
    safe_search_targets,
)
from api.network.dns_filter.models import (
    DomainFilterPolicy,
    DomainFilterPolicyCreate,
    PolicyAssignment,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import (
    SAFE_SEARCH_REDIRECTS,
    YOUTUBE_RESTRICT_STRICT,
    build_safe_search_redirects,
)
from api.updates.models import CatalogPolicy


def _policy(pid: str, *, safe: bool, enabled: bool = True) -> DomainFilterPolicy:
    return DomainFilterPolicy(
        policy_id=pid, name=pid, safe_search=safe, enabled=enabled
    )


def _assign(pid: str, *, enabled: bool = True, **target) -> PolicyAssignment:
    scope = (
        PolicyAssignmentScope.ZONE
        if "zone_id" in target
        else (
            PolicyAssignmentScope.DEVICE
            if "device_uuid" in target
            else PolicyAssignmentScope.USER
        )
    )
    return PolicyAssignment(policy_id=pid, scope=scope, enabled=enabled, **target)


def test_every_target_of_a_safe_policy_gets_safe_search():
    policies = [_policy("family", safe=True)]
    assignments = [
        _assign("family", zone_id="kids"),
        _assign("family", device_uuid="dev-1"),
        _assign("family", username="ola"),
    ]
    assert safe_search_targets(policies, assignments) == (
        {"kids"},
        {"dev-1"},
        {"ola"},
    )


def test_a_policy_without_the_flag_brings_nothing():
    policies = [_policy("plain", safe=False)]
    assert safe_search_targets(policies, [_assign("plain", zone_id="kids")]) == (
        set(),
        set(),
        set(),
    )


def test_disabled_policies_and_assignments_bring_nothing():
    policies = [_policy("off", safe=True, enabled=False), _policy("on", safe=True)]
    assignments = [
        _assign("off", zone_id="a"),
        _assign("on", zone_id="b", enabled=False),
    ]
    assert safe_search_targets(policies, assignments) == (set(), set(), set())


def test_the_family_safe_preset_forces_safe_search():
    assert CategoryManager._build_kids_preset_template().safe_search is True


@pytest.mark.asyncio
async def test_create_policy_keeps_the_flag():
    mgr = CategoryManager.__new__(CategoryManager)
    with patch.object(mgr, "_save_policy", AsyncMock(), create=True):
        policy = await mgr.create_policy(
            DomainFilterPolicyCreate(name="Kids", safe_search=True)
        )
    assert policy.safe_search is True


@pytest.mark.asyncio
async def test_a_policy_made_from_the_preset_keeps_the_flag():
    mgr = CategoryManager.__new__(CategoryManager)
    with (
        patch.object(mgr, "_save_policy", AsyncMock(), create=True),
        patch.object(
            mgr, "_check_kids_preset_recommendations", AsyncMock(return_value=[])
        ),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger",
            MagicMock(log_security_event=AsyncMock()),
        ),
    ):
        policy, _ = await mgr.create_policy_from_kids_preset()
    assert policy.safe_search is True


def _sources(redirects) -> dict[str, str]:
    return dict(redirects)


def test_google_country_domains_are_redirected():
    src = _sources(SAFE_SEARCH_REDIRECTS)
    for name in ("google.pl.", "www.google.pl.", "google.com.", "www.google.de."):
        assert src[name] == "forcesafesearch.google.com.", name


def test_embedded_youtube_and_yandex_are_covered():
    src = _sources(SAFE_SEARCH_REDIRECTS)
    assert src["www.youtube-nocookie.com."] == "restrictmoderate.youtube.com."
    assert src["yandex.ru."] == "familysearch.yandex.ru."
    assert src["www.yandex.com."] == "familysearch.yandex.com."


def test_strict_youtube_reaches_the_embed_host_too():
    strict = _sources(build_safe_search_redirects(True))
    assert strict["www.youtube-nocookie.com."] == YOUTUBE_RESTRICT_STRICT


def test_no_name_is_redirected_twice():
    names = [name for name, _ in SAFE_SEARCH_REDIRECTS]
    assert len(names) == len(set(names))


def _catalog_policy(**extra) -> dict:
    return {
        "id": "family-safe",
        "name": "Family safe",
        "category_rules": [{"category": "adult", "action": "block"}],
        **extra,
    }


def test_an_older_catalogue_without_the_field_still_parses():
    assert CatalogPolicy(**_catalog_policy()).safe_search is False


@pytest.mark.asyncio
async def test_installing_a_catalogue_policy_carries_safe_search(monkeypatch):
    from api.updates import policy_catalog as pc

    store: dict = {}
    fake_db = MagicMock()
    fake_db.get = AsyncMock(side_effect=lambda k: store.get(k))
    fake_db.set = AsyncMock(side_effect=lambda k, v, **_: store.__setitem__(k, v))
    monkeypatch.setattr(pc, "db", fake_db)

    created = {}

    async def _create_policy(request, created_by=None):
        created["request"] = request
        return MagicMock(policy_id="pol-1")

    fake_cm = MagicMock(create_policy=AsyncMock(side_effect=_create_policy))
    with patch("api.network.dns_filter.category_manager.category_manager", fake_cm):
        await pc.install_policy(
            CatalogPolicy(**_catalog_policy(safe_search=True)), installed_by="admin"
        )
    assert created["request"].safe_search is True
