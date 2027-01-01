from __future__ import annotations

import pytest

from api.dev import seed


@pytest.mark.parametrize(
    ("admin", "data", "expected"),
    [("1", None, True), ("1", "1", True), ("1", "0", False), (None, None, False)],
)
def test_mock_data_follows_its_own_switch(monkeypatch, admin, data, expected) -> None:
    monkeypatch.setattr(seed, "IS_DEVELOPMENT", True)
    for name, value in (
        ("GADNET_TEST_MOCK_ADMIN", admin),
        ("GADNET_DEV_MOCK_DATA", data),
    ):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    assert seed.mock_data_enabled() is expected
    assert seed._seed_is_enabled() is (admin == "1")


def test_never_on_outside_development(monkeypatch) -> None:
    monkeypatch.setattr(seed, "IS_DEVELOPMENT", False)
    monkeypatch.setenv("GADNET_TEST_MOCK_ADMIN", "1")
    monkeypatch.setenv("GADNET_DEV_MOCK_DATA", "1")
    assert seed.mock_data_enabled() is False


def test_base_template_publishes_the_data_switch() -> None:
    from api.admin.pwa import templates

    source = templates.env.loader.get_source(templates.env, "base.html")[0]
    assert "window.GADNET_DEV_MOCK_ENABLED = {{ (dev_mock_data_enabled()" in source
    assert "dev_mock_data_enabled" in templates.env.globals
