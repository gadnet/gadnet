import hashlib
import json
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "router/system/first-boot"))
import setup_config as config


@pytest.fixture
def store():
    (ROOT / ".tmp").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="setup-config-", dir=ROOT / ".tmp") as d:
        tmp_path = Path(d)
        content = (ROOT / "config/system.conf").read_text(encoding="utf-8")
        for name in ("primary", "fallback", "factory"):
            (tmp_path / name).write_text(content, encoding="utf-8")
        yield config.ConfigStore(
            tmp_path / "primary", tmp_path / "fallback", tmp_path / "factory"
        )


def test_image_defaults_are_valid(store):
    assert len(store.document.settings) > 900
    assert not config.validate(store.saved, store.document)


def test_save_both_files_alias_and_reload(store):
    values = store.saved | {"GADNET_HOSTNAME": "house.lan", "UI_LANGUAGE": "pl"}
    store.save(values)
    assert store.paths[0].read_bytes() == store.paths[1].read_bytes()
    assert store.saved["DEFAULT_HOSTNAME"] == "house.lan"
    assert not store.journal.exists()
    assert store.paths[0].with_suffix(".prestage.bak").exists()
    again = config.ConfigStore(*store.paths, store.paths[0].parent / "factory")
    assert again.saved["GADNET_HOSTNAME"] == "house.lan"


@pytest.mark.parametrize(
    "value", ["$(touch /tmp/x)", "`id`", 'bad"name', "two\nlines", r"bad\name"]
)
def test_reject_shell_characters_without_writing(store, value):
    before = store.paths[0].read_bytes()
    with pytest.raises(config.ConfigError):
        store.save(store.saved | {"CERT_SUBJECT_ORGANIZATION": value})
    assert store.paths[0].read_bytes() == before
    assert not store.journal.exists()


def test_changed_subnet_requires_matching_pools(store):
    errors = config.validate(
        store.saved | {"ROUTER_SUBNET": "10.24.0.0/24"}, store.document
    )
    assert "ROUTER_IP" in errors
    assert "LAN_DHCP_START" in errors
    assert "SETUP_LAN_DHCP_START" in errors


def test_external_edit_is_not_overwritten(store):
    store.paths[1].write_text("# external edit\n", encoding="utf-8")
    with pytest.raises(config.ConfigError, match="outside"):
        store.save(store.saved)
    assert store.paths[1].read_text(encoding="utf-8") == "# external edit\n"


def test_duplicate_last_definition_and_comments():
    doc = config.Document('# preserve\nexport X="first"\nexport X="last"\n')
    assert doc.render({"X": "new"}) == '# preserve\nexport X="first"\nexport X="new"\n'


def test_second_file_failure_rolls_back(store, monkeypatch):
    before = [p.read_bytes() for p in store.paths]
    original = config.atomic_write
    failed = False

    def fail_once(path, data, mode=0o600):
        nonlocal failed
        if path == store.paths[1] and not failed:
            failed = True
            raise OSError("simulated full storage")
        return original(path, data, mode)

    monkeypatch.setattr(config, "atomic_write", fail_once)
    with pytest.raises(OSError, match="full storage"):
        store.save(store.saved | {"GADNET_HOSTNAME": "house.lan"})
    assert [p.read_bytes() for p in store.paths] == before
    assert not store.journal.exists()


@pytest.mark.parametrize("state", ["pending", "committed"])
def test_recover_after_power_loss(store, state):
    before = [
        {"text": p.read_text(encoding="utf-8"), "mode": 0o600} for p in store.paths
    ]
    after = store.document.render(store.saved | {"GADNET_HOSTNAME": "house.lan"})
    store.journal.write_text(
        json.dumps(
            {
                "version": 1,
                "state": state,
                "before": before,
                "after": after,
                "sha256": hashlib.sha256(after.encode()).hexdigest(),
            }
        ),
        encoding="utf-8",
    )
    store.paths[0].write_text(after, encoding="utf-8")
    recovered = config.ConfigStore(*store.paths, store.paths[0].parent / "factory")
    expected = after if state == "committed" else before[0]["text"]
    assert all(p.read_text(encoding="utf-8") == expected for p in store.paths)
    assert not recovered.journal.exists()


def test_preview_cannot_save(store):
    preview = config.ConfigStore(
        *store.paths, store.paths[0].parent / "factory", read_only=True
    )
    with pytest.raises(config.ConfigError, match="preview"):
        preview.save(preview.saved)


def test_corrupt_transaction_never_changes_configs(store):
    before = [p.read_bytes() for p in store.paths]
    store.journal.write_text(
        '{"version":1,"state":"pending","before":[null]}', encoding="utf-8"
    )
    with pytest.raises(config.ConfigError):
        config.ConfigStore(*store.paths, store.paths[0].parent / "factory")
    assert [p.read_bytes() for p in store.paths] == before


def test_gate_precedes_stage1_timeout_and_has_no_gui_deadline():
    source = (ROOT / "router/system/init.d/first-boot").read_text(encoding="utf-8")
    assert "rc_start_timeout=0" in source
    assert source.index('_run_config_launcher "$_config_launcher"') < source.index(
        '"$_timeout_bin" $_preserve'
    )
    bound = source[source.index("_run_config_launcher() {") :]
    bound = bound[: bound.index("\n    }\n")]
    active = bound.index("if [ -e /run/gadnet/config-gui.active ]")
    assert bound.index('wait "$_pid"', active) < bound.index("_limit", active)
    launcher = (ROOT / "router/system/first-boot/config-gui-start.sh").read_text(
        encoding="utf-8"
    )
    assert "config-gui-result" in launcher
    assert "0) exit 0" in launcher
    assert "trap cleanup EXIT" in launcher


def test_timezone_list_offers_region_city_zones():
    zones = config.timezones()
    assert zones[0] == "UTC"
    assert "Europe/Warsaw" in zones
    assert not any(z.startswith(("posix/", "right/", "Etc/", "US/")) for z in zones)


@pytest.mark.parametrize(
    "value", ["", "Europe/Nowhere", "../etc/passwd", "Europe/../../x", "Warsaw"]
)
def test_unknown_timezone_is_refused(store, value):
    errors = config.validate(store.saved | {"TIMEZONE": value}, store.document)
    assert "TIMEZONE" in errors


def test_chosen_timezone_is_saved(store):
    store.save(store.saved | {"TIMEZONE": "America/New_York"})
    assert store.saved["TIMEZONE"] == "America/New_York"
    assert 'export TIMEZONE="America/New_York"' in store.paths[0].read_text(
        encoding="utf-8"
    )
