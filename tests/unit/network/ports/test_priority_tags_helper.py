import importlib.util
from pathlib import Path
from unittest.mock import Mock

import pytest

spec = importlib.util.spec_from_file_location(
    "priority_tags_helper",
    Path(__file__).resolve().parents[4] / "router/scripts/network/priority-tags.py",
)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def redirect(**changes):
    rule = {
        "pref": 1,
        "protocol": "all",
        "kind": "matchall",
        "options": {
            "handle": 1,
            "actions": [
                {
                    "kind": "mirred",
                    "mirred_action": "redirect",
                    "direction": "egress",
                    "to_dev": "ifb-lan",
                    "control_action": {"type": "stolen"},
                }
            ],
        },
    }
    rule.update(changes)
    return rule


def test_migration_installs_replacement_before_removing_exact_legacy_filter(
    monkeypatch,
):
    run = Mock()
    monkeypatch.setattr(helper, "run", run)
    helper.migrate_redirect("eth1", [redirect(), {"pref": 500, "kind": "flower"}])
    add, delete = [c.args for c in run.call_args_list]
    assert add[1:3] == ("filter", "add") and "100" in add
    assert add[-1] == "ifb-lan"
    assert delete[1:3] == ("filter", "del") and delete[-3:] == (
        "handle",
        "0x1",
        "matchall",
    )


@pytest.mark.parametrize(
    "rules", [[redirect(kind="flower")], [], [{"pref": 100, "kind": "matchall"}]]
)
def test_no_legacy_redirect_leaves_unrelated_filters_untouched(monkeypatch, rules):
    run = Mock()
    monkeypatch.setattr(helper, "run", run)
    helper.migrate_redirect("eth1", rules)
    run.assert_not_called()


def test_failed_replacement_keeps_working_legacy_redirect(monkeypatch):
    run = Mock(side_effect=OSError("unavailable"))
    monkeypatch.setattr(helper, "run", run)
    with pytest.raises(OSError):
        helper.migrate_redirect("eth1", [redirect()])
    assert run.call_count == 1


@pytest.mark.parametrize("rule", [redirect(kind="u32"), redirect(protocol="ip")])
def test_unknown_legacy_owner_is_never_deleted(monkeypatch, rule):
    run = Mock()
    monkeypatch.setattr(helper, "run", run)
    with pytest.raises(ValueError):
        helper.migrate_redirect("eth1", [rule])
    run.assert_not_called()


def test_migration_recovers_when_replacement_was_already_installed(monkeypatch):
    run = Mock()
    monkeypatch.setattr(helper, "run", run)
    helper.migrate_redirect("eth1", [redirect(), redirect(pref=100)])
    assert run.call_count == 1 and run.call_args.args[1:3] == ("filter", "del")


def test_migration_preserves_unknown_filter_at_destination(monkeypatch):
    run = Mock()
    monkeypatch.setattr(helper, "run", run)
    with pytest.raises(ValueError):
        helper.migrate_redirect("eth1", [redirect(), redirect(pref=100, kind="u32")])
    run.assert_not_called()
