import pytest

from api.auth.models import User
from api.auth.roles.models import RoleDefaults, RoleSessionDefaults, merge_role_defaults
from api.auth.roles.store import normalise_slugs

_ROW = {
    "username": "kid_one",
    "full_name": "Kid One",
    "email": "kid_one@gadnet.local",
    "hashed_password": "",
}


def test_policy_roles_keeps_well_formed_slugs_and_drops_the_rest():
    user = User(**_ROW, policy_roles=["child", "Bad Slug!", " CHILD ", "teen", 42, "x"])
    assert user.policy_roles == ["child", "teen"]
    assert user.has_policy_role("child")
    assert not user.has_policy_role("x")


def test_policy_roles_absent_or_garbage_never_raises():
    assert User(**_ROW).policy_roles == []
    assert User(**_ROW, policy_roles=None).policy_roles == []
    assert User(**_ROW, policy_roles="child").policy_roles == []


def test_access_roles_stay_closed_to_policy_slugs():
    with pytest.raises(ValueError):
        User(**_ROW, roles=["child"])
    with pytest.raises(ValueError):
        User(**_ROW, roles=["user", "assisted"])


def test_normalise_slugs_lowercases_dedupes_and_filters():
    assert normalise_slugs(["Child", "child", "te en", "assisted", None]) == [
        "child",
        "assisted",
    ]
    assert normalise_slugs(None) == []


def test_merge_role_defaults_takes_the_more_restrictive_value_per_field():
    child = RoleDefaults(
        browser_mode="browser",
        browser_only_default=True,
        keyword_match_default=["url", "metadata", "text"],
        block_page_style="standard",
        guardian_ask=True,
    )
    assisted = RoleDefaults(
        browser_mode="router_only",
        browser_only_default=False,
        keyword_match_default=["url"],
        block_page_style="large",
        guardian_ask=False,
        session_policy=RoleSessionDefaults(timeout_minutes=60),
    )
    merged = merge_role_defaults([assisted, child])
    assert merged.browser_mode == "browser"
    assert merged.browser_only_default is True
    assert merged.keyword_match_default == ["url", "metadata", "text"]
    assert merged.block_page_style == "large"
    assert merged.guardian_ask is True
    assert merged.session_policy is not None
    assert merged.session_policy.timeout_minutes == 60


def test_merge_role_defaults_of_nothing_is_the_default():
    assert merge_role_defaults([]) == RoleDefaults()
