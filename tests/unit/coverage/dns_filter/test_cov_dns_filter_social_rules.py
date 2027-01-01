import copy
import importlib
import json

import pytest

from api.core.config import SYSTEM_CONFIG

srl = importlib.import_module("api.network.dns_filter.social_rules")


def _doc():
    return {
        "rules_version": 1,
        "platforms": [
            {
                "platform": "youtube",
                "hosts": ["youtube.com"],
                "profile_paths": [
                    {"path": "/@{h}", "key": "@{h}"},
                    {"path": "/results", "param": "channel"},
                ],
                "site_paths": ["feed"],
                "page_owner": [
                    {"paths": ["/watch"], "selector": "a.owner", "attr": None},
                    "ignored",
                ],
                "items": [
                    {"container": "div.card", "author": "a.author", "attr": "href"}
                ],
            }
        ],
    }


def test_parse_valid_document():
    out = srl.parse_rules(_doc())
    yt = out["platforms"][0]
    assert yt["profile_paths"][1] == {"path": "/results", "param": "channel"}
    assert yt["page_owner"] == [
        {"paths": ["/watch"], "selector": "a.owner", "attr": "href"}
    ]
    assert yt["items"][0]["author"] == "a.author"


def _mutate(path, value):
    doc = _doc()
    target = doc
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return doc


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ([], "object expected"),
        ({"rules_version": 0}, "rules_version"),
        ({"rules_version": 1, "platforms": []}, "platforms expected"),
        (_mutate(["platforms", 0, "platform"], "myspace"), "unknown platform"),
        (_mutate(["platforms", 0, "hosts"], ["Bad Host"]), "bad entry"),
        (_mutate(["platforms", 0, "profile_paths"], []), "profile_paths"),
        (_mutate(["platforms", 0, "profile_paths"], ["x"]), "path expected"),
        (_mutate(["platforms", 0, "profile_paths"], [{"path": "/*/{h}"}]), "bad path"),
        (
            _mutate(
                ["platforms", 0, "profile_paths"], [{"path": "/{h}", "param": "x"}]
            ),
            "bad param",
        ),
        (
            _mutate(["platforms", 0, "profile_paths"], [{"path": "/x"}]),
            "one {h} expected",
        ),
        (
            _mutate(
                ["platforms", 0, "profile_paths"], [{"path": "/{h}", "key": "BAD"}]
            ),
            "bad key",
        ),
        (_mutate(["platforms", 0, "page_owner"], "nope"), "page_owner"),
        (
            _mutate(
                ["platforms", 0, "page_owner"], [{"paths": ["/w"], "selector": "a{}"}]
            ),
            "bad selector",
        ),
        (
            _mutate(
                ["platforms", 0, "page_owner"],
                [{"paths": ["/w"], "selector": "a", "attr": "BAD"}],
            ),
            "bad attribute",
        ),
        (_mutate(["platforms", 0, "items"], "nope"), "items: list"),
        (_mutate(["platforms", 0, "items"], ["x"]), "object expected"),
    ],
)
def test_parse_rejections(doc, message):
    with pytest.raises(srl.RulesError, match=message):
        srl.parse_rules(doc)


def test_duplicate_platform():
    doc = _doc()
    doc["platforms"].append(copy.deepcopy(doc["platforms"][0]))
    with pytest.raises(srl.RulesError, match="twice"):
        srl.parse_rules(doc)


def test_load_operator_then_bundled(monkeypatch, tmp_path):
    monkeypatch.setattr(srl, "_cached", None)
    op = tmp_path / "rules.json"
    monkeypatch.setitem(SYSTEM_CONFIG, "SOCIAL_SITE_RULES_PATH", str(op))
    bundled = srl.load_social_rules()
    assert bundled["platforms"][0]["platform"] == "youtube"
    op.write_text(json.dumps(_doc()))
    first = srl.load_social_rules()
    assert first["platforms"][0]["hosts"] == ["youtube.com"]
    assert srl.load_social_rules() is first
    op.write_text("{broken")
    monkeypatch.setattr(srl, "_cached", None)
    assert srl.load_social_rules()["platforms"][0]["hosts"] != ["youtube.com"]
    monkeypatch.setattr(srl, "BUNDLED_RULES_PATH", tmp_path / "missing.json")
    assert srl.load_social_rules() is None
