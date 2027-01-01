import pytest
from pydantic import ValidationError

from api.admin.models.requests import UserCreateRequest, UserUpdateRequest


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("Jan", "jan"), ("  ola  ", "ola"), ("jan-kowalski_2", "jan-kowalski_2")],
)
def test_username_is_normalised(raw: str, expected: str) -> None:
    assert UserCreateRequest(username=raw).username == expected


@pytest.mark.parametrize(
    "raw",
    [
        "Michał",
        "jan kowalski",
        "ola!",
        "",
        "   ",
        "ab",
        "1jan",
        "-jan",
        "a" * 51,
        "zośka",
    ],
)
def test_username_rejects_non_ascii_spaces_and_specials(raw: str) -> None:
    with pytest.raises(ValidationError) as exc:
        UserCreateRequest(username=raw)
    assert "no spaces or accented letters" in str(exc.value)


def test_display_name_keeps_any_unicode() -> None:
    req = UserCreateRequest(username="michal", display_name="  Michał Żółć 🎉 ")
    assert req.display_name == "Michał Żółć 🎉"


def test_display_name_blank_becomes_none_on_create() -> None:
    assert UserCreateRequest(username="ola", display_name="   ").display_name is None


def test_display_name_drops_control_characters() -> None:
    req = UserCreateRequest(username="ola", display_name="Ola\u0000\n\u202eNowak")
    assert req.display_name == "OlaNowak"


def test_update_blank_display_name_means_reset() -> None:
    assert UserUpdateRequest(display_name="  ").display_name == ""
    assert UserUpdateRequest().display_name is None
    assert UserUpdateRequest(display_name="Łucja\t").display_name == "Łucja"
