import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.fixture
def backend(tmp_path):
    return EncryptedFileBackend(data_dir=tmp_path)


@pytest.mark.asyncio
async def test_keys_finds_written_key(backend):
    await backend.set("users:alice", {"name": "alice"})
    assert "users:alice" in await backend.keys("users:*")


@pytest.mark.asyncio
async def test_keys_excludes_non_matching_prefix(backend):
    await backend.set("users:alice", {"name": "alice"})
    await backend.set("device:aa:bb:cc", {"mac": "aa:bb:cc"})
    found = await backend.keys("users:*")
    assert "users:alice" in found
    assert "device:aa:bb:cc" not in found


@pytest.mark.asyncio
async def test_star_pattern_still_returns_everything(backend):
    await backend.set("users:alice", {"n": 1})
    await backend.set("device:aa", {"n": 2})
    found = await backend.keys("*")
    assert {"users:alice", "device:aa"} <= set(found)


@pytest.mark.asyncio
async def test_exact_pattern_matches_only_that_key(backend):
    await backend.set("users:alice", {"n": 1})
    await backend.set("users:alicia", {"n": 2})
    assert await backend.keys("users:alice") == ["users:alice"]


@pytest.mark.asyncio
async def test_expires_metadata_is_never_returned_as_a_key(backend):
    await backend.set("users:alice", {"n": 1}, ex=3600)
    assert not [k for k in await backend.keys("*") if k.endswith(":expires")]


class TestPreFilterSafety:

    def test_long_hashed_filenames_always_stay_candidates(self, backend, tmp_path):
        long_key = "general:" + ("x" * 250) + ":admin"
        path = backend._get_file_path(long_key)
        assert backend._filename_could_match(path, "*:admin") is True

    def test_prefix_pattern_skips_unrelated_file(self, backend):
        path = backend._get_file_path("device:aa:bb")
        assert backend._filename_could_match(path, "users:*") is False

    def test_prefix_pattern_keeps_matching_file(self, backend):
        path = backend._get_file_path("users:alice")
        assert backend._filename_could_match(path, "users:*") is True

    def test_lossy_collision_is_kept_as_candidate(self, backend):
        path = backend._get_file_path("users_bob")
        assert backend._filename_could_match(path, "users:*") is True


@pytest.mark.asyncio
async def test_lossy_collision_is_rejected_after_decrypt(backend):
    await backend.set("users_bob", {"n": 1})
    assert "users_bob" not in await backend.keys("users:*")


@pytest.mark.parametrize("prefix", ["", "x", "x" * 240])
@pytest.mark.parametrize("tail", ["", "\n"])
def test_hash_filter_preserves_end_anchor_semantics(backend, tmp_path, prefix, tail):
    path = tmp_path / (prefix + "_" + "a" * 64 + tail + ".enc")
    assert backend._filename_could_match(path, "unrelated:*") is True


async def test_candidate_scan_keeps_hash_and_refreshes_directory(backend):
    key = "general:" + "x" * 250 + ":admin"
    await backend.set(key, {"n": 1})
    assert key in await backend.keys("*:admin")
    await backend.set("users:new", {"n": 2})
    assert "users:new" in await backend.keys("users:*")
    await backend.delete("users:new")
    assert "users:new" not in await backend.keys("users:*")


@pytest.mark.parametrize(
    "pattern",
    [
        "users:*",
        "browser:session:*",
        "unrelated:*",
        "*:admin",
        "user[ab]:*",
        ".enc*",
        "*",
    ],
)
def test_streaming_candidates_match_reference_filter(backend, tmp_path, pattern):
    category = backend.data_dir / "general"
    category.mkdir(exist_ok=True)
    names = {
        ".enc",
        "users_alice.enc",
        "users_bob.enc",
        "users_alice.enc.enc",
        "browser_session_probe.enc",
        "unrelated_record.enc",
        "usera_one.enc",
        "users_" + "x" * 80 + ".enc",
        "x" * 64 + ".enc",
        "_" + "a" * 63 + ".enc",
        "_" + "a" * 64 + ".enc",
        "x_" + "a" * 64 + ".enc",
        "_" + "A" * 64 + ".enc",
        "_" + "g" * 64 + ".enc",
        "x" * 100 + "_" + "a" * 64 + ".enc",
        "ignored.txt",
        "users_alice.enc.tmp",
    }
    import os

    if os.name != "nt":
        names.add("_" + "a" * 64 + "\n.enc")
    for name in names:
        (category / name).touch()
    (category / "users_directory.enc").mkdir()
    expected = {
        path
        for path in category.glob("*.enc")
        if pattern == "*" or backend._filename_could_match(path, pattern)
    }
    assert set(backend._key_file_candidates(pattern)) == expected


def test_prefix_candidates_refresh_after_add_remove(backend, tmp_path):
    category = backend.data_dir / "general"
    category.mkdir(exist_ok=True)
    first = category / "users_first.enc"
    second = category / "users_second.enc"
    first.touch()
    assert set(backend._key_file_candidates("users:*")) == {first}
    first.unlink()
    second.touch()
    assert set(backend._key_file_candidates("users:*")) == {second}
