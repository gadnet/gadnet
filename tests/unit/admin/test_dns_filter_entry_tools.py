from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.admin.routes import dns_filter as routes


class _User:
    username = "admin"
    roles = ["admin"]


@pytest.mark.asyncio
async def test_parse_previews_each_line_with_the_list_validators():
    result = await routes.parse_list_entries(
        request=routes.EntryParseRequest(
            entry_type="social_handle",
            lines=[
                "https://www.tiktok.com/@kid/video/1",
                "",
                "https://youtube.com/@kid",
                "reddit:bob",
            ],
        ),
        current_user=_User(),
        _csrf=True,
    )
    answer = routes.EntryParseResponse.model_validate(result)
    assert [(e.input, e.entry_type, e.value) for e in answer.entries] == [
        ("https://www.tiktok.com/@kid/video/1", "social_handle", "tiktok:kid"),
        ("https://youtube.com/@kid", None, None),
        ("reddit:bob", "social_handle", "reddit:bob"),
    ]


@pytest.mark.asyncio
async def test_parse_without_a_type_guesses_it():
    result = await routes.parse_list_entries(
        request=routes.EntryParseRequest(lines=["https://youtu.be/dQw4w9WgXcQ"]),
        current_user=_User(),
        _csrf=True,
    )
    assert result["entries"][0]["entry_type"] == "youtube_video"


def test_parse_caps_the_number_of_lines():
    with pytest.raises(ValueError):
        routes.EntryParseRequest(lines=["x"] * 501)


@pytest.mark.asyncio
async def test_resolve_channel_answers_found_or_not():
    found = {
        "channel_id": "UCabcdefghijklmnopqrstuv",
        "handle": "@kid",
        "title": "Kid",
        "entry": "UCabcdefghijklmnopqrstuv|@kid",
    }
    with patch(
        "api.network.dns_filter.social_resolve.resolve_youtube_channel",
        AsyncMock(side_effect=[found, None]),
    ):
        hit = await routes.resolve_channel(
            request=routes.ChannelResolveRequest(value="@kid"),
            current_user=_User(),
            _csrf=True,
        )
        miss = await routes.resolve_channel(
            request=routes.ChannelResolveRequest(value="@nobody"),
            current_user=_User(),
            _csrf=True,
        )
    assert routes.ChannelResolveResponse.model_validate(hit).entry == found["entry"]
    assert routes.ChannelResolveResponse.model_validate(miss).found is False


@pytest.mark.asyncio
async def test_creator_lists_of_an_unknown_user_or_role_are_404():
    from api.core.exceptions import HTTPNotFoundError

    with patch.object(routes.db, "get_user_by_username", AsyncMock(return_value=None)):
        with pytest.raises(HTTPNotFoundError):
            await routes.get_creator_lists(
                scope="user", target="ghost", current_user=_User()
            )
    with patch("api.auth.roles.store.role_store.exists", AsyncMock(return_value=False)):
        with pytest.raises(HTTPNotFoundError):
            await routes.get_creator_lists(
                scope="role", target="ghost", current_user=_User()
            )


@pytest.mark.asyncio
async def test_creator_lists_save_one_mode_and_answer_the_model():
    saved = {
        "saved": [{"entry_type": "youtube_channel", "value": "@good"}],
        "rejected": ["Minecraft"],
    }
    with patch.object(
        routes.db, "get_user_by_username", AsyncMock(return_value={"username": "kid"})
    ), patch(
        "api.network.dns_filter.creator_lists.set_creators",
        AsyncMock(return_value=saved),
    ) as setter, patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        AsyncMock(),
    ):
        result = await routes.put_creator_lists(
            body=routes.CreatorListsUpdate(mode="allow", lines=["@good", "Minecraft"]),
            scope="user",
            target="kid",
            current_user=_User(),
            _csrf=True,
        )
    setter.assert_awaited_once_with("user", "kid", "allow", ["@good", "Minecraft"], [])
    answer = routes.CreatorListsSaved.model_validate(result)
    assert answer.mode == "allow" and answer.rejected == ["Minecraft"]


@pytest.mark.asyncio
async def test_a_tiktok_share_link_is_previewed_as_its_author():
    async def expand(text):
        return "https://www.tiktok.com/@some_creator/video/7300000000000000000"

    with patch(
        "api.network.dns_filter.social_resolve.expand_short_link", side_effect=expand
    ):
        result = await routes.parse_list_entries(
            routes.EntryParseRequest(
                lines=["https://vm.tiktok.com/ZMabc/", "https://www.tiktok.com/@x"]
            ),
            current_user=_User(),
            _csrf=True,
        )
    assert [(e["entry_type"], e["value"]) for e in result["entries"]] == [
        ("social_handle", "tiktok:some_creator"),
        ("social_handle", "tiktok:x"),
    ]
