from __future__ import annotations

import fnmatch
from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter import entry_types as et
from api.network.dns_filter.models import (
    CustomDomainListCreate,
    CustomDomainListUpdate,
    CustomListAction,
    CustomListAssignment,
    CustomListAssignmentScope,
    ListType,
)

def test_keywords_fold_accents_and_case_and_reject_markup():
    ok, bad = et.normalise_entries(
        "keyword",
        [
            "Kowałski",
            "kowalski",
            "  Some  Creator  ",
            "x",
            "<script>",
            "a/b",
            "Minecraft",
        ],
    )
    assert ok == ["Kowałski", "Some Creator", "Minecraft"]
    assert bad == ["x", "<script>", "a/b"]


def test_keyword_cap_reports_the_overflow():
    with patch.object(et, "keyword_rules_max", return_value=2):
        ok, bad = et.normalise_entries("keyword", ["one1", "two2", "three"])
    assert ok == ["one1", "two2"] and bad == ["three"]


@pytest.mark.parametrize(
    ("entry_type", "good", "bad"),
    [
        (
            "youtube_channel",
            ["UCabcdefghijklmnopqrstuv", "@some.creator"],
            ["UCshort", "@x", "channel"],
        ),
        ("youtube_video", ["dQw4w9WgXcQ"], ["dQw4w9WgXc", "dQw4w9WgXcQQ"]),
        (
            "social_handle",
            ["tiktok:@name", "Instagram:someone"],
            ["myspace:x", "tiktok", "x:"],
        ),
        (
            "url_pattern",
            ["https://Example.com/watch*", "youtube.com/@creator"],
            ["no spaces allowed.com/ x", "nodot/path"],
        ),
    ],
)
def test_each_type_has_its_own_validator(entry_type, good, bad):
    ok, rejected = et.normalise_entries(entry_type, good + bad)
    assert len(ok) == len(good)
    assert len(rejected) == len(bad)


def test_url_pattern_drops_scheme_and_lowercases_host_and_social_platform():
    assert et.normalise_entries("url_pattern", ["HTTPS://Example.COM/Path"])[0] == [
        "example.com/Path"
    ]
    assert et.normalise_entries("social_handle", ["Instagram:Someone"])[0] == [
        "instagram:Someone"
    ]


def test_domain_type_keeps_the_existing_normaliser():
    ok, bad = et.normalise_entries("domain", ["Example.COM", "not a domain"])
    assert ok == ["example.com"] and bad == ["not a domain"]


def test_unknown_type_is_an_error():
    with pytest.raises(ValueError):
        et.normalise_entries("emoji", ["x"])


def test_entry_type_is_not_updatable():
    assert "entry_type" not in CustomDomainListUpdate.model_fields
    assert (
        CustomDomainListCreate(name="n", list_type=ListType.BLACKLIST).entry_type
        == "domain"
    )


class _FakeDB:
    def __init__(self):
        self.kv: dict = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        return True

    async def delete(self, key):
        return self.kv.pop(key, None) is not None

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.kv if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]


@pytest.fixture
def mgr():
    from api.network.dns_filter import _storage
    from api.network.dns_filter import manager as m

    db = _FakeDB()
    with patch.object(m, "db", db), patch.object(_storage, "db", db):
        yield m.dns_filter_manager, db


@pytest.mark.asyncio
async def test_keyword_list_is_validated_and_keeps_its_type(mgr):
    manager, _db = mgr
    created = await manager.create_custom_list(
        CustomDomainListCreate(
            name="Words",
            list_type=ListType.BLACKLIST,
            entry_type="keyword",
            domains=["Kowałski", "kowalski", "<b>"],
            keyword_match=["url", "text"],
            keyword_action="hide_element",
        )
    )
    assert created.entry_type == "keyword"
    assert created.domains == ["Kowałski"] and created.rejected_domains == ["<b>"]
    stored = await manager.get_custom_list(created.list_id)
    assert stored.entry_type == "keyword"
    assert (
        stored.keyword_match == ["url", "text"]
        and stored.keyword_action == "hide_element"
    )

    updated = await manager.update_custom_list(
        created.list_id, CustomDomainListUpdate(domains=["Roblox", "example.com"])
    )
    assert updated.entry_type == "keyword"
    assert updated.domains == ["Roblox", "example.com"]


@pytest.mark.asyncio
async def test_non_domain_lists_never_reach_the_rpz_render(mgr):
    manager, db = mgr
    words = await manager.create_custom_list(
        CustomDomainListCreate(
            name="Words",
            list_type=ListType.BLACKLIST,
            entry_type="keyword",
            domains=["youtube.com is fun", "roblox"],
        )
    )
    urls = await manager.create_custom_list(
        CustomDomainListCreate(
            name="URLs",
            list_type=ListType.BLACKLIST,
            entry_type="url_pattern",
            domains=["youtube.com/shorts*"],
        )
    )
    domains = await manager.create_custom_list(
        CustomDomainListCreate(
            name="Domains", list_type=ListType.BLACKLIST, domains=["games.example.com"]
        )
    )
    legacy = await manager.create_custom_list(
        CustomDomainListCreate(
            name="Legacy", list_type=ListType.BLACKLIST, domains=["old.example.com"]
        )
    )
    meta_key = f"dns:custom_list:{legacy.list_id}"
    db.kv[meta_key] = {k: v for k, v in db.kv[meta_key].items() if k != "entry_type"}

    def _assign(list_id):
        return CustomListAssignment(
            list_id=list_id,
            scope=CustomListAssignmentScope.ROLE,
            action=CustomListAction.BLOCK,
            role="child",
        )

    blacklist, whitelist = await manager.get_domains_from_assignments(
        [
            _assign(words.list_id),
            _assign(urls.list_id),
            _assign(domains.list_id),
            _assign(legacy.list_id),
        ]
    )
    assert blacklist == {"games.example.com", "old.example.com"}
    assert whitelist == set()

    with patch.object(
        manager,
        "list_assignments",
        AsyncMock(return_value=[_assign(words.list_id), _assign(urls.list_id)]),
    ), patch.object(
        manager, "list_zone_assignments", AsyncMock(return_value=[])
    ), patch.object(
        manager, "list_device_overrides", AsyncMock(return_value=[])
    ), patch.object(
        manager, "_collect_source_lists", AsyncMock(return_value=[])
    ), patch(
        "api.auth.guardian.active_grants", AsyncMock(return_value={})
    ):
        lists = await manager.collect_scoped_domain_lists()
    assert [sl for sl in lists if sl.scope == "role"] == []


@pytest.mark.asyncio
async def test_a_list_without_metadata_is_not_rendered(mgr):
    manager, db = mgr
    db.kv["dns:custom_list_domains:ghost"] = ["ghost.example.com"]
    blacklist, _ = await manager.get_domains_from_assignments(
        [
            CustomListAssignment(
                list_id="ghost",
                scope=CustomListAssignmentScope.USER,
                action=CustomListAction.BLOCK,
                username="kid",
            )
        ]
    )
    assert blacklist == set()


_SHA = "a" * 64


def _entry(**kw):
    from api.updates.models import CatalogSource

    base = {
        "id": "creators-kids",
        "name": "Creators unsuitable for kids",
        "url": "https://lists.example.org/creators.txt",
        "format": "txt",
        "entry_type": "keyword",
        "origin": "gadnet",
        "mirror": {
            "path": f"lists/creators-kids/{_SHA}.txt",
            "sha256": _SHA,
            "size": 26,
        },
    }
    base.update(kw)
    return CatalogSource(**base)


def test_catalogue_parses_an_unknown_entry_type_for_forward_compatibility():
    assert _entry(entry_type="future-thing").entry_type == "future-thing"
    assert _entry(entry_type="domain").entry_type == "domain"


@pytest.mark.asyncio
async def test_keyword_feed_installs_as_a_named_list_from_the_verified_mirror():
    from api.updates import policy_catalog as pc

    created = type(
        "L", (), {"list_id": "L1", "domain_count": 2, "rejected_domains": []}
    )()
    with patch.object(
        pc,
        "download_mirror",
        AsyncMock(return_value=b"# header\nSome Creator\n\nAnother One\n"),
    ) as dl, patch.object(
        pc, "installed_map", AsyncMock(return_value={})
    ), patch.object(
        pc, "_remember", AsyncMock()
    ) as remember, patch(
        "api.network.dns_filter.manager.dns_filter_manager.create_custom_list",
        AsyncMock(return_value=created),
    ) as create, patch(
        "api.network.dns_filter.manager.dns_filter_manager.create_source", AsyncMock()
    ) as create_source:
        local_id = await pc.install_source(_entry(), installed_by="root")

    assert local_id == "L1"
    dl.assert_awaited_once_with(f"lists/creators-kids/{_SHA}.txt", _SHA)
    request = create.await_args.args[0]
    assert request.entry_type == "keyword"
    assert request.domains == ["Some Creator", "Another One"]
    create_source.assert_not_awaited()
    remember.assert_awaited_once_with("creators-kids", "list", "L1")


@pytest.mark.asyncio
async def test_unverifiable_or_unknown_non_domain_feeds_are_refused():
    from api.updates import policy_catalog as pc

    with patch.object(pc, "download_mirror", AsyncMock()) as dl, patch(
        "api.network.dns_filter.manager.dns_filter_manager.create_source", AsyncMock()
    ) as create_source:
        with pytest.raises(ValueError, match="GADNET-signed mirror"):
            await pc.install_source(
                _entry(origin="external", mirror=None), installed_by="root"
            )
        with pytest.raises(ValueError, match="not supported"):
            await pc.install_source(
                _entry(entry_type="future-thing"), installed_by="root"
            )
    dl.assert_not_awaited()
    create_source.assert_not_awaited()


@pytest.mark.asyncio
async def test_uninstalling_a_catalogue_list_deletes_it():
    from api.updates import policy_catalog as pc

    with patch.object(
        pc,
        "installed_map",
        AsyncMock(return_value={"creators-kids": {"kind": "list", "local_id": "L1"}}),
    ), patch.object(pc, "forget", AsyncMock()), patch(
        "api.network.dns_filter.manager.dns_filter_manager.delete_custom_list",
        AsyncMock(return_value=True),
    ) as delete:
        assert await pc.uninstall("creators-kids", removed_by="root") is True
    delete.assert_awaited_once_with("L1")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "https://www.youtube.com/@Some.Creator/videos",
            ("youtube_channel", "@Some.Creator"),
        ),
        (
            "youtube.com/channel/UCabcdefghijklmnopqrstuv",
            ("youtube_channel", "UCabcdefghijklmnopqrstuv"),
        ),
        ("https://www.youtube.com/c/Legacy", ("youtube_channel", "c:Legacy")),
        ("https://www.youtube.com/user/Old_Name", ("youtube_channel", "user:Old_Name")),
        ("https://youtu.be/dQw4w9WgXcQ?t=3", ("youtube_video", "dQw4w9WgXcQ")),
        ("https://m.youtube.com/watch?v=dQw4w9WgXcQ", ("youtube_video", "dQw4w9WgXcQ")),
        (
            "https://www.youtube.com/shorts/dQw4w9WgXcQ",
            ("youtube_video", "dQw4w9WgXcQ"),
        ),
        ("https://x.com/someone/status/1", ("social_handle", "x:someone")),
        ("https://twitter.com/someone", ("social_handle", "x:someone")),
        (
            "https://www.instagram.com/some.one/",
            ("social_handle", "instagram:some.one"),
        ),
        (
            "https://www.instagram.com/stories/kid/123",
            ("social_handle", "instagram:kid"),
        ),
        ("https://www.tiktok.com/@kid/video/1", ("social_handle", "tiktok:kid")),
        ("https://www.reddit.com/user/bob_1/", ("social_handle", "reddit:bob_1")),
        ("https://old.reddit.com/u/bob-2", ("social_handle", "reddit:bob-2")),
        ("https://www.threads.net/@zuck", ("social_handle", "threads:zuck")),
        ("https://www.twitch.tv/streamer", ("social_handle", "twitch:streamer")),
        (
            "https://www.facebook.com/profile.php?id=1000123",
            ("social_handle", "facebook:1000123"),
        ),
        ("https://www.snapchat.com/add/snappy", ("social_handle", "snapchat:snappy")),
        (
            "https://www.youtube.com/@%C5%BC%C3%B3%C5%82w123",
            ("youtube_channel", "@żółw123"),
        ),
        ("tiktok:@name", ("social_handle", "tiktok:name")),
        ("@handle", ("youtube_channel", "@handle")),
        ("example.com", ("domain", "example.com")),
        ("Minecraft", ("keyword", "Minecraft")),
        ("https://example.com/path*", ("url_pattern", "example.com/path*")),
    ],
)
def test_pasted_links_become_entries(text, expected):
    assert et.parse_entry_input(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "https://twitter.com/home",
        "https://www.instagram.com/p/abc/",
        "https://www.instagram.com/explore",
        "https://www.facebook.com/groups/123",
        "https://www.youtube.com/feed/subscriptions",
        "https://www.twitch.tv/directory",
    ],
)
def test_site_pages_are_never_read_as_a_profile(text):
    found = et.parse_entry_input(text)
    assert found is None or found[0] == "url_pattern"
    assert et.parse_entry_input(text, "social_handle") is None
    assert et.parse_entry_input(text, "youtube_channel") is None


def test_a_typed_list_refuses_a_link_of_another_kind():
    assert et.parse_entry_input("https://x.com/someone", "youtube_channel") is None
    assert et.parse_entry_input("https://x.com/someone", "social_handle") == (
        "social_handle",
        "x:someone",
    )
    assert et.parse_entry_input("https://x.com/someone", "url_pattern") == (
        "url_pattern",
        "x.com/someone",
    )


def test_validators_accept_pasted_links_of_their_own_type():
    ok, bad = et.normalise_entries(
        "social_handle",
        ["https://www.tiktok.com/@kid", "https://youtube.com/@kid", "reddit:bob"],
    )
    assert ok == ["tiktok:kid", "reddit:bob"]
    assert bad == ["https://youtube.com/@kid"]
    ok, _ = et.normalise_entries("youtube_video", ["https://youtu.be/dQw4w9WgXcQ"])
    assert ok == ["dQw4w9WgXcQ"]


def test_channel_aliases_lead_with_the_id_and_merge_duplicates():
    uc = "UCabcdefghijklmnopqrstuv"
    ok, bad = et.normalise_entries(
        "youtube_channel",
        [f"@foo|{uc}", f"{uc}|@bar", "@solo", "https://youtube.com/@SOLO"],
    )
    assert ok == [f"{uc}|@foo|@bar", "@solo"]
    assert bad == []
    assert et.channel_aliases(ok[0]) == [uc, "@foo", "@bar"]


@pytest.mark.parametrize(
    "value",
    [
        "UCabcdefghijklmnopqrstuv|UCbbcdefghijklmnopqrstuv",
        "@a1|@b2|@c3|@d4|@e5",
        "@ok|not a handle",
    ],
)
def test_bad_channel_alias_entries_are_rejected(value):
    assert et.normalise_entries("youtube_channel", [value]) == ([], [value])
