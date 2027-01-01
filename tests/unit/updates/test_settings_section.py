from __future__ import annotations

import pytest

from api.admin.routes.settings_schema import (
    SECTION_LABELS,
    SECTION_ORDER,
    SETTINGS_FIELDS,
    fields_for_section,
)

UPDATE_KEYS = {
    "UPDATE_ENABLED",
    "UPDATE_MANIFEST_URL",
    "UPDATE_CHANNEL",
    "UPDATE_KEYSET_ENABLED",
    "UPDATE_AUTO_SECURITY",
    "UPDATE_AUTO_FEATURE",
    "UPDATE_AUTO_REBOOT",
    "UPDATE_WINDOW_START",
    "UPDATE_WINDOW_END",
}


def test_section_is_registered_everywhere_it_must_be() -> None:
    assert "updates" in SECTION_ORDER
    assert "updates" in SECTION_LABELS
    assert {f.key for f in fields_for_section("updates")} == UPDATE_KEYS


def test_every_field_belongs_to_the_section_it_claims() -> None:
    for key in UPDATE_KEYS:
        assert SETTINGS_FIELDS[key].section == "updates"


@pytest.mark.parametrize(
    "value",
    [
        "http://updates.gadnet.pl/v1/manifest.json",
        "ftp://updates.gadnet.pl/v1/manifest.json",
        "updates.gadnet.pl/v1/manifest.json",
        "https://",
        "",
        None,
        123,
    ],
)
def test_update_server_rejects_anything_but_a_full_https_url(value) -> None:
    with pytest.raises(ValueError):
        SETTINGS_FIELDS["UPDATE_MANIFEST_URL"].validator(value)


def test_update_server_accepts_and_trims_a_valid_url() -> None:
    validator = SETTINGS_FIELDS["UPDATE_MANIFEST_URL"].validator
    assert (
        validator("  https://updates.example.test/v1/manifest.json  ")
        == "https://updates.example.test/v1/manifest.json"
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [("03:10", "03:10"), ("3:10", "03:10"), (" 23:59 ", "23:59"), ("00:00", "00:00")],
)
def test_window_times_are_canonicalised(value: str, expected: str) -> None:
    assert SETTINGS_FIELDS["UPDATE_WINDOW_START"].validator(value) == expected


@pytest.mark.parametrize("value", ["24:00", "03:60", "0310", "3", "noon", "", None])
def test_window_times_reject_nonsense(value) -> None:
    with pytest.raises(ValueError):
        SETTINGS_FIELDS["UPDATE_WINDOW_END"].validator(value)


def test_channel_is_an_enum_not_free_text() -> None:
    field = SETTINGS_FIELDS["UPDATE_CHANNEL"]
    assert field.choices == ("stable", "beta")
    assert field.validator("STABLE") == "stable"
    with pytest.raises(ValueError):
        field.validator("nightly")


@pytest.mark.parametrize(
    "key", ["UPDATE_ENABLED", "UPDATE_AUTO_SECURITY", "UPDATE_AUTO_REBOOT"]
)
def test_boolean_knobs_round_trip(key: str) -> None:
    validator = SETTINGS_FIELDS[key].validator
    assert validator(True) == "true"
    assert validator("no") == "false"
    with pytest.raises(ValueError):
        validator("maybe")


def test_auto_reboot_defaults_on_and_says_what_it_will_not_do() -> None:
    field = SETTINGS_FIELDS["UPDATE_AUTO_REBOOT"]
    assert field.default is True
    lowered = field.description_key.lower()
    assert "library" in lowered or "musl" in lowered
    assert "busybox" in lowered
