from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from api.network.dns_filter import creator_lists as cl
from api.network.dns_filter.entry_types import normalise_entries
from api.network.dns_filter.models import (
    CustomDomainList,
    CustomListAction,
    CustomListAssignment,
    CustomListAssignmentScope,
    ListType,
)


class _FakeManager:
    def __init__(self):
        self.lists: dict[str, CustomDomainList] = {}
        self.assignments: dict[str, CustomListAssignment] = {}

    async def get_assignments_for_user(self, username):
        return [a for a in self.assignments.values() if a.username == username]

    async def get_assignments_for_role(self, role):
        return [a for a in self.assignments.values() if a.role == role]

    async def get_custom_list(self, list_id):
        return self.lists.get(list_id)

    async def create_custom_list(self, request, created_by=None):
        ok, bad = normalise_entries(request.entry_type, request.domains)
        dl = CustomDomainList(
            name=request.name,
            description=request.description,
            list_type=request.list_type,
            entry_type=request.entry_type,
            domains=ok,
            domain_count=len(ok),
            rejected_domains=bad,
            created_by=created_by,
        )
        self.lists[dl.list_id] = dl
        return dl

    async def update_custom_list(self, list_id, updates):
        dl = self.lists[list_id]
        ok, bad = normalise_entries(dl.entry_type, updates.domains)
        dl = dl.model_copy(
            update={"domains": ok, "domain_count": len(ok), "rejected_domains": bad}
        )
        self.lists[list_id] = dl
        return dl

    async def delete_custom_list(self, list_id):
        return self.lists.pop(list_id, None) is not None

    async def create_assignment(self, request, created_by=None):
        data = request.model_dump()
        data["created_by"] = created_by or data.get("created_by")
        a = CustomListAssignment(**data)
        self.assignments[a.assignment_id] = a
        return a

    async def delete_assignment(self, assignment_id):
        return self.assignments.pop(assignment_id, None) is not None


@pytest.fixture
def mgr():
    fake = _FakeManager()
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake):
        yield fake


@pytest.mark.asyncio
async def test_a_mixed_paste_lands_in_one_managed_list_per_kind(mgr):
    result = await cl.set_creators(
        "user",
        "kid",
        "block",
        [
            "https://www.youtube.com/@Bad.Channel",
            "https://youtu.be/dQw4w9WgXcQ",
            "https://www.tiktok.com/@badguy",
            "",
            "Minecraft",
            "example.com",
        ],
    )
    assert result["rejected"] == ["Minecraft", "example.com"]
    kinds = sorted({(dl.entry_type, tuple(dl.domains)) for dl in mgr.lists.values()})
    assert kinds == [
        ("social_handle", ("tiktok:badguy",)),
        ("youtube_channel", ("@Bad.Channel",)),
        ("youtube_video", ("dQw4w9WgXcQ",)),
    ]
    assert all(dl.created_by == cl.MANAGED_BY for dl in mgr.lists.values())
    assert {a.action for a in mgr.assignments.values()} == {CustomListAction.BLOCK}
    assert {a.username for a in mgr.assignments.values()} == {"kid"}

    shown = await cl.get_creators("user", "kid")
    assert {(e["entry_type"], e["value"]) for e in shown["block"]} == {
        ("youtube_channel", "@Bad.Channel"),
        ("youtube_video", "dQw4w9WgXcQ"),
        ("social_handle", "tiktok:badguy"),
    }
    assert shown["allow"] == [] and shown["other_lists"] == []


@pytest.mark.asyncio
async def test_only_these_is_an_allow_whitelist_for_a_role(mgr):
    await cl.set_creators("role", "child", "allow", ["@good.channel", "x:friend"])
    assert {dl.list_type for dl in mgr.lists.values()} == {ListType.WHITELIST}
    assert {a.action for a in mgr.assignments.values()} == {CustomListAction.ALLOW}
    assert {a.scope for a in mgr.assignments.values()} == {
        CustomListAssignmentScope.ROLE
    }
    shown = await cl.get_creators("role", "child")
    assert {e["value"] for e in shown["allow"]} == {"@good.channel", "x:friend"}


@pytest.mark.asyncio
async def test_saving_again_rewrites_and_an_emptied_kind_is_removed(mgr):
    await cl.set_creators("user", "kid", "block", ["@one.channel", "tiktok:someone"])
    first_ids = set(mgr.lists)
    await cl.set_creators("user", "kid", "block", ["@two.channel"])
    assert len(mgr.lists) == 1
    (only,) = mgr.lists.values()
    assert only.list_id in first_ids and only.domains == ["@two.channel"]
    assert len(mgr.assignments) == 1
    await cl.set_creators("user", "kid", "block", [])
    assert mgr.lists == {} and mgr.assignments == {}


@pytest.mark.asyncio
async def test_lists_assigned_by_hand_are_reported_never_touched(mgr):
    hand = await mgr.create_custom_list(
        type(
            "R",
            (),
            {
                "name": "Admin channels",
                "description": None,
                "list_type": ListType.BLACKLIST,
                "entry_type": "youtube_channel",
                "domains": ["@manual"],
            },
        )(),
        created_by="admin",
    )
    await mgr.create_assignment(
        CustomListAssignment(
            list_id=hand.list_id,
            scope=CustomListAssignmentScope.USER,
            action=CustomListAction.BLOCK,
            username="kid",
        )
    )
    await cl.set_creators("user", "kid", "block", [])
    assert hand.list_id in mgr.lists
    shown = await cl.get_creators("user", "kid")
    assert shown["block"] == []
    assert shown["other_lists"][0]["name"] == "Admin channels"
    assert shown["other_lists"][0]["count"] == 1


def _hand_list(mgr, created_by, values, entry_type="youtube_channel"):
    return mgr.create_custom_list(
        type(
            "R",
            (),
            {
                "name": "By hand",
                "description": None,
                "list_type": ListType.BLACKLIST,
                "entry_type": entry_type,
                "domains": values,
            },
        )(),
        created_by=created_by,
    )


@pytest.mark.asyncio
async def test_what_the_editor_got_saves_back_unchanged(mgr):
    await cl.set_creators(
        "user",
        "kid",
        "block",
        [
            "https://youtu.be/dQw4w9WgXcQ",
            "https://www.youtube.com/shorts/aBcDeFgHiJk",
            "https://www.youtube.com/@Bad.Channel",
            "https://www.tiktok.com/@badguy/video/7300000000000000000",
        ],
    )
    shown = await cl.get_creators("user", "kid")
    before = {(e["entry_type"], e["value"]) for e in shown["block"]}
    assert ("youtube_video", "aBcDeFgHiJk") in before

    again = await cl.set_creators(
        "user", "kid", "block", [], [(t, v) for t, v in sorted(before)]
    )
    assert again["rejected"] == []
    after = await cl.get_creators("user", "kid")
    assert {(e["entry_type"], e["value"]) for e in after["block"]} == before


@pytest.mark.asyncio
async def test_a_typed_entry_keeps_its_type_and_a_wrong_one_is_refused(mgr):
    result = await cl.set_creators(
        "user",
        "kid",
        "block",
        [],
        [
            ("youtube_video", "dQw4w9WgXcQ"),
            ("youtube_video", "too-short"),
            ("keyword", "Minecraft"),
        ],
    )
    assert result["saved"] == [{"entry_type": "youtube_video", "value": "dQw4w9WgXcQ"}]
    assert result["rejected"] == ["too-short", "Minecraft"]


_PLATFORM_LINKS = [
    ("https://www.youtube.com/@MrBeast", "youtube_channel", "@MrBeast"),
    ("https://m.youtube.com/@MrBeast/videos", "youtube_channel", "@MrBeast"),
    (
        "https://www.youtube.com/channel/UCX6OQ3DkcsbYNE6H8uQQuVA",
        "youtube_channel",
        "UCX6OQ3DkcsbYNE6H8uQQuVA",
    ),
    ("https://youtu.be/dQw4w9WgXcQ?si=abc", "youtube_video", "dQw4w9WgXcQ"),
    (
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42",
        "youtube_video",
        "dQw4w9WgXcQ",
    ),
    (
        "https://youtube.com/shorts/aBcDeFgHiJk?feature=share",
        "youtube_video",
        "aBcDeFgHiJk",
    ),
    ("https://www.facebook.com/zuck", "social_handle", "facebook:zuck"),
    ("https://m.facebook.com/zuck/posts/123456", "social_handle", "facebook:zuck"),
    (
        "https://www.facebook.com/profile.php?id=100012345678901",
        "social_handle",
        "facebook:100012345678901",
    ),
    (
        "https://www.facebook.com/people/Jan-Kowalski/100012345678901/",
        "social_handle",
        "facebook:100012345678901",
    ),
    (
        "https://www.facebook.com/permalink.php?story_fbid=987&id=100012345678901",
        "social_handle",
        "facebook:100012345678901",
    ),
    ("https://fb.com/zuck", "social_handle", "facebook:zuck"),
    ("https://www.instagram.com/instagram/", "social_handle", "instagram:instagram"),
    (
        "https://www.instagram.com/instagram?igsh=MWQ1ZGUxMzBkMA==",
        "social_handle",
        "instagram:instagram",
    ),
    (
        "https://www.instagram.com/some.creator/reel/C0abcdEFG12/",
        "social_handle",
        "instagram:some.creator",
    ),
    (
        "https://www.instagram.com/stories/some.creator/3200000000000000000/",
        "social_handle",
        "instagram:some.creator",
    ),
    (
        "https://instagram.com/_u/some.creator",
        "social_handle",
        "instagram:some.creator",
    ),
    ("https://www.tiktok.com/@tiktok", "social_handle", "tiktok:tiktok"),
    (
        "https://www.tiktok.com/@some_creator/video/7300000000000000000?lang=pl",
        "social_handle",
        "tiktok:some_creator",
    ),
    ("https://m.tiktok.com/@some.creator", "social_handle", "tiktok:some.creator"),
    ("tiktok:@some_creator", "social_handle", "tiktok:some_creator"),
]


@pytest.mark.parametrize(("link", "kind", "value"), _PLATFORM_LINKS)
@pytest.mark.asyncio
async def test_links_of_each_site_land_as_their_author(mgr, link, kind, value):
    result = await cl.set_creators("user", "kid", "block", [link])
    assert result["rejected"] == []
    assert result["saved"] == [{"entry_type": kind, "value": value}]


@pytest.mark.parametrize(
    "link",
    [
        "https://www.instagram.com/reel/C0abcdEFG12/",
        "https://www.facebook.com/watch/?v=123",
        "https://www.facebook.com/groups/somegroup",
        "https://www.tiktok.com/foryou",
    ],
)
@pytest.mark.asyncio
async def test_a_link_that_names_no_author_is_refused(mgr, link):
    result = await cl.set_creators("user", "kid", "block", [link])
    assert result["saved"] == [] and result["rejected"] == [link]


@pytest.mark.asyncio
async def test_a_list_by_an_admin_named_creators_is_not_managed(mgr):
    hand = await _hand_list(mgr, "creators", ["@manual"])
    await mgr.create_assignment(
        CustomListAssignment(
            list_id=hand.list_id,
            scope=CustomListAssignmentScope.USER,
            action=CustomListAction.BLOCK,
            username="kid",
        ),
        created_by="creators",
    )
    await cl.set_creators("user", "kid", "block", [])
    assert hand.list_id in mgr.lists
    assert ":" in cl.MANAGED_BY


@pytest.mark.asyncio
async def test_a_duplicate_managed_list_is_shown_and_folded_on_save(mgr):
    await cl.set_creators("user", "kid", "block", ["@one.channel"])
    dup = await _hand_list(mgr, cl.MANAGED_BY, ["@two.channel"])
    await mgr.create_assignment(
        CustomListAssignment(
            list_id=dup.list_id,
            scope=CustomListAssignmentScope.USER,
            action=CustomListAction.BLOCK,
            username="kid",
        ),
        created_by=cl.MANAGED_BY,
    )
    shown = await cl.get_creators("user", "kid")
    values = [(e["entry_type"], e["value"]) for e in shown["block"]]
    assert {v for _, v in values} == {"@one.channel", "@two.channel"}

    await cl.set_creators("user", "kid", "block", [], values)
    assert len(mgr.lists) == 1 and len(mgr.assignments) == 1
    (only,) = mgr.lists.values()
    assert sorted(only.domains) == ["@one.channel", "@two.channel"]


@pytest.mark.asyncio
async def test_concurrent_saves_of_one_person_make_one_list(mgr):
    original = mgr.create_custom_list

    async def slow_create(request, created_by=None):
        await asyncio.sleep(0.01)
        return await original(request, created_by=created_by)

    mgr.create_custom_list = slow_create
    await asyncio.gather(
        cl.set_creators("user", "kid", "block", ["@one.channel"]),
        cl.set_creators("user", "kid", "block", ["@one.channel"]),
    )
    assert len(mgr.lists) == 1 and len(mgr.assignments) == 1


@pytest.mark.asyncio
async def test_a_failed_assignment_leaves_no_orphan_list(mgr):
    async def broken(request, created_by=None):
        raise RuntimeError("redis down")

    mgr.create_assignment = broken
    with pytest.raises(RuntimeError):
        await cl.set_creators("user", "kid", "block", ["@one.channel"])
    assert mgr.lists == {}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "list_by,assignment_by",
    [(cl.MANAGED_BY, "admin"), ("admin", cl.MANAGED_BY)],
)
async def test_a_half_managed_pair_is_still_hand_made(mgr, list_by, assignment_by):
    hand = await _hand_list(mgr, list_by, ["@manual"])
    await mgr.create_assignment(
        CustomListAssignment(
            list_id=hand.list_id,
            scope=CustomListAssignmentScope.USER,
            action=CustomListAction.BLOCK,
            username="kid",
        ),
        created_by=assignment_by,
    )
    await cl.set_creators("user", "kid", "block", [])
    assert mgr.lists[hand.list_id].domains == ["@manual"]
    shown = await cl.get_creators("user", "kid")
    assert shown["block"] == []
    assert [o["list_id"] for o in shown["other_lists"]] == [hand.list_id]
