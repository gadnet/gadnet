import asyncio
import hashlib
import importlib
import io
import json
import tarfile
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import fake_db  # noqa: F401

ut1 = importlib.import_module("api.network.dns_filter.ut1_parser")
ec = importlib.import_module("api.network.dns_filter.enforcement_control")


def _tgz(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_parse_ut1_archive_maps_and_filters(monkeypatch):
    archive = _tgz(
        [
            ("blacklists", None, "dir"),
            (
                "blacklists/porn/domains",
                b"a.example\n#c\nb.example # note\n!!\n",
                "file",
            ),
            ("blacklists/agressif/domains", b"hate.example\n", "file"),
            ("blacklists/adult/domains", b"c.example\n", "file"),
            ("blacklists/adult/usage", b"text", "file"),
            ("blacklists/adult/link", None, "sym"),
            ("../evil/domains", b"x.example\n", "file"),
            ("domains", b"root.example\n", "file"),
        ]
    )
    result = ut1.parse_ut1_archive(archive)
    assert sorted(result["adult"]) == ["a.example", "b.example", "c.example"]
    assert result["violence"] == ["hate.example"]
    assert "evil" not in result
    only = ut1.parse_ut1_archive(archive, {"violence"})
    assert set(only) == {"violence"}
    monkeypatch.setattr(ut1, "_UT1_MEMBER_SIZE_CAP", 5)
    assert ut1.parse_ut1_archive(archive) == {}
    with pytest.raises(ValueError, match="Invalid UT1"):
        ut1.parse_ut1_archive(b"not a tarball")


def test_single_category_and_detection():
    archive = _tgz(
        [
            ("adult", None, "dir"),
            ("adult/domains", b"a.example\nb.example\n", "file"),
            ("adult/urls", b"a.example/x\n", "file"),
        ]
    )
    assert sorted(ut1.parse_ut1_single_category(archive, "adult")) == [
        "a.example",
        "b.example",
    ]
    assert ut1.parse_ut1_single_category(archive, "adult", max_domains=1) != []
    with pytest.raises(ValueError):
        ut1.parse_ut1_single_category(b"junk", "adult")
    assert ut1.detect_ut1_format(archive) is True
    assert ut1.detect_ut1_format(_tgz([("x/usage", b"u", "file")])) is False
    assert ut1.detect_ut1_format(b"junk") is False


def test_parse_domains_limit_and_helpers():
    assert len(ut1.parse_ut1_domains("a.example\nb.example\nc.example\n", 2)) == 2
    urls = ut1.get_ut1_category_urls()
    assert urls["adult"].endswith("/adult.tar.gz")
    assert ut1.get_ut1_full_archive_url().endswith("blacklists.tar.gz")
    assert ut1.map_ut1_category("Porn") == "adult"
    assert ut1.map_ut1_category("unknown") == "unknown"


def test_verify_hash_pins(monkeypatch, tmp_path):
    pin_file = tmp_path / "pins.json"
    monkeypatch.setattr(ut1, "_UT1_HASH_FILE", pin_file)
    monkeypatch.setattr(ut1, "_UT1_HASH_FILE_DEV", tmp_path / "none.json")
    content = b"archive"
    url = "https://dsi.example/blacklists.tar.gz"
    monkeypatch.setattr(ut1, "_ENFORCE_SHA256", False)
    assert ut1.verify_ut1_archive_hash(content, url) is True
    monkeypatch.setattr(ut1, "_ENFORCE_SHA256", True)
    with pytest.raises(ValueError, match="no hash pins"):
        ut1.verify_ut1_archive_hash(content, url)
    pin_file.write_text(json.dumps({url: hashlib.sha256(content).hexdigest().upper()}))
    assert ut1.verify_ut1_archive_hash(content, url) is True
    with pytest.raises(ValueError, match="no SHA-256 pin"):
        ut1.verify_ut1_archive_hash(content, "https://other.example/")
    with pytest.raises(ValueError, match="mismatch"):
        ut1.verify_ut1_archive_hash(b"tampered", url)
    monkeypatch.setattr(ut1, "_ENFORCE_SHA256", False)
    assert ut1.verify_ut1_archive_hash(b"tampered", url) is False
    assert ut1.verify_ut1_archive_hash(content, "https://other.example/") is True
    pin_file.write_text("{broken")
    assert ut1._load_hash_pins() == {}


async def test_publish_command(fake_db):  # noqa: F811
    assert await ec.publish_command(ec.ACTION_RESYNC, reason="x") is True
    channel, message = fake_db.client.published[0]
    assert channel == ec.ENFORCEMENT_CONTROL_CHANNEL
    assert json.loads(message) == {"action": "resync", "reason": "x"}
    fake_db.client.fail = True
    assert await ec.publish_command(ec.ACTION_RESYNC) is False
    fake_db.redis_backend = None
    assert ec._client() is None
    assert await ec.publish_command(ec.ACTION_RESYNC) is False


async def test_apply_command_dispatch():
    mgr = SimpleNamespace(
        resync_enforcement=AsyncMock(),
        activate_rule=AsyncMock(),
        deactivate=AsyncMock(),
    )
    await ec._apply_command(mgr, {"action": "resync"})
    await ec._apply_command(mgr, {"action": "activate", "rule_id": "r"})
    await ec._apply_command(mgr, {"action": "deactivate", "activation_id": "a"})
    await ec._apply_command(mgr, {"action": "bogus"})
    mgr.resync_enforcement.assert_awaited_once()
    mgr.activate_rule.assert_awaited_once_with("r", "default", "", "manual")
    mgr.deactivate.assert_awaited_once_with("a")


class FakePubSub:
    def __init__(self, fail_close=False):
        self.subscribed: list = []
        self.closed = False
        self.fail_close = fail_close

    async def subscribe(self, channel):
        self.subscribed.append(channel)

    async def aclose(self):
        self.closed = True
        if self.fail_close:
            raise RuntimeError("close")


async def test_subscriber_applies_and_reconnects(fake_db, monkeypatch):  # noqa: F811
    pubsubs = [FakePubSub(fail_close=True), FakePubSub()]
    fake_db.client.pubsub = lambda: pubsubs.pop(0)
    rounds = {"n": 0}

    async def _iter(pubsub):
        rounds["n"] += 1
        if rounds["n"] == 1:
            yield {"data": json.dumps({"action": "resync"}).encode()}
            yield {"data": "not json"}
            raise RuntimeError("connection reset")
        yield {"data": json.dumps({"action": "deactivate", "activation_id": "a1"})}
        raise asyncio.CancelledError

    pu = importlib.import_module("api.core.pubsub_utils")
    monkeypatch.setattr(pu, "iter_pubsub_messages", _iter)
    cm = importlib.import_module("api.network.dns_filter.conditional_manager")
    mgr = SimpleNamespace(resync_enforcement=AsyncMock(), deactivate=AsyncMock())
    monkeypatch.setattr(cm, "conditional_block_manager", mgr)
    sleeps: list = []

    async def _sleep(s):
        sleeps.append(s)

    monkeypatch.setattr(asyncio, "sleep", _sleep)
    with pytest.raises(asyncio.CancelledError):
        await ec.enforcement_control_subscriber()
    mgr.resync_enforcement.assert_awaited_once()
    mgr.deactivate.assert_awaited_once_with("a1")
    assert sleeps == [1.0]


async def test_subscriber_waits_without_redis(fake_db, monkeypatch):  # noqa: F811
    fake_db.redis_backend = None
    sleeps: list = []

    async def _sleep(s):
        sleeps.append(s)
        if len(sleeps) == 3:
            raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "sleep", _sleep)
    with pytest.raises(asyncio.CancelledError):
        await ec.enforcement_control_subscriber()
    assert sleeps == [1.0, 2.0, 4.0]
