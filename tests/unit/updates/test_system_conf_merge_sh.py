from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATE_LIB = Path("scripts/lib/update-state.sh").resolve()
APPLIER = Path("router/scripts/service/gadnet-update-apply.sh").resolve()
SHIPPED_CONF = Path("config/system.conf").resolve()

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None, reason="POSIX sh unavailable on this host"
)

TREE = "20260929T120000Z-0.1.23"

DEVICE_CONF = """\
# GADNET system configuration (device copy)
export GADNET_HOSTNAME="gadnet"
export GADNET_VERSION="0.1.22"
export GADNET_FRONTEND_VERSION="0.1.22"
# Operator changed this one away from the release default.
export UPDATE_CHANNEL="beta"
SOME_UNEXPORTED="kept"
"""

SHIPPED = """\
# ============================================================================
# SYSTEM IDENTITY
# ============================================================================
# Router FQDN.
export GADNET_HOSTNAME="gadnet"
export GADNET_VERSION="0.1.23"
export UPDATE_CHANNEL="stable"

# ============================================================================
# BROWSER
# ============================================================================
# Serve the GADNET Browser installers.
# Values: true|false
export CLIENT_APPS_ENABLED="true"
export CLIENT_APPS_DIR='/var/lib/gadnet/updates/apps'

# Bare word value.
NEW_BARE=42
"""


def _lib(script: str) -> subprocess.CompletedProcess:
    body = f". '{STATE_LIB.as_posix()}'\n{script}\n"
    return subprocess.run(
        ["sh", "-c", body], capture_output=True, text=True, timeout=60, check=False
    )


def _write(path: Path, text: str) -> Path:
    path.write_bytes(text.encode("utf-8"))
    return path


def _merge(ship: Path, conf: Path, rec: Path, tag: str = TREE):
    return _lib(
        f"ust_sysconf_merge_new_keys '{ship.as_posix()}' '{conf.as_posix()}' "
        f"'{tag}' '{rec.as_posix()}'; echo rc=$?"
    )


def _remove(conf: Path, rec: Path, tag: str = TREE):
    return _lib(
        f"ust_sysconf_remove_added '{conf.as_posix()}' '{tag}' '{rec.as_posix()}'; "
        "echo rc=$?"
    )


def _values(conf: Path) -> dict[str, str]:
    keys = sorted(
        set(re.findall(r"(?m)^(?:export\s+)?([A-Z][A-Z0-9_]*)=", conf.read_text()))
    )
    script = f". '{conf.as_posix()}'\n" + "".join(
        f'printf "%s=%s\\n" {k} "${k}"\n' for k in keys
    )
    out = subprocess.run(
        ["sh", "-s"],
        input=script,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout
    return dict(line.split("=", 1) for line in out.splitlines())


@pytest.fixture
def files(tmp_path: Path) -> tuple[Path, Path, Path]:
    ship = _write(tmp_path / "shipped.conf", SHIPPED)
    conf = _write(tmp_path / "system.conf", DEVICE_CONF)
    return ship, conf, tmp_path / "system-conf.added"


def test_new_keys_are_appended_with_their_comments(files) -> None:
    ship, conf, rec = files
    result = _merge(ship, conf, rec)
    assert "rc=0" in result.stdout, result.stderr
    assert result.stdout.splitlines()[0] == "3"

    text = conf.read_text()
    assert text.startswith(DEVICE_CONF)
    added = text[len(DEVICE_CONF) :].splitlines()
    assert added == [
        f"# >>> gadnet-update {TREE}: keys new in this release, with release defaults",
        "# Serve the GADNET Browser installers.",
        "# Values: true|false",
        'export CLIENT_APPS_ENABLED="true"',
        "export CLIENT_APPS_DIR='/var/lib/gadnet/updates/apps'",
        "# Bare word value.",
        "NEW_BARE=42",
        f"# <<< gadnet-update {TREE}",
    ]
    assert rec.read_text().split() == [
        "CLIENT_APPS_ENABLED",
        "CLIENT_APPS_DIR",
        "NEW_BARE",
    ]

    values = _values(conf)
    assert values["CLIENT_APPS_ENABLED"] == "true"
    assert values["CLIENT_APPS_DIR"] == "/var/lib/gadnet/updates/apps"
    assert values["NEW_BARE"] == "42"


def test_an_existing_key_is_never_touched_even_when_the_default_differs(files) -> None:
    ship, conf, rec = files
    _merge(ship, conf, rec)

    values = _values(conf)
    assert values["UPDATE_CHANNEL"] == "beta", "the operator's value was overwritten"
    assert (
        values["GADNET_VERSION"] == "0.1.22"
    ), "the version keys are set_version_keys' job"
    assert values["SOME_UNEXPORTED"] == "kept"
    assert conf.read_text().count("UPDATE_CHANNEL=") == 1


def test_a_rerun_appends_nothing_and_keeps_the_record(files) -> None:
    ship, conf, rec = files
    _merge(ship, conf, rec)
    after_first = conf.read_bytes()
    record = rec.read_bytes()

    again = _merge(ship, conf, rec)
    assert "rc=0" in again.stdout, again.stderr
    assert again.stdout.splitlines()[0] == "0"
    assert conf.read_bytes() == after_first
    assert rec.read_bytes() == record


def test_rollback_removes_exactly_the_appended_lines(files) -> None:
    ship, conf, rec = files
    _merge(ship, conf, rec)

    result = _remove(conf, rec)
    assert "rc=0" in result.stdout, result.stderr
    assert conf.read_text() == DEVICE_CONF
    assert not rec.exists(), "the record must go once its keys are gone"

    again = _remove(conf, rec)
    assert "rc=0" in again.stdout
    assert conf.read_text() == DEVICE_CONF


def test_rollback_keeps_what_others_wrote_after_the_merge(files) -> None:
    ship, conf, rec = files
    _merge(ship, conf, rec)
    text = conf.read_text()
    text = text.replace('export UPDATE_CHANNEL="beta"', 'export UPDATE_CHANNEL="edge"')
    text = text.replace(
        'export CLIENT_APPS_ENABLED="true"', 'export CLIENT_APPS_ENABLED="false"'
    )
    text += 'export OPERATOR_KEY="set-later"\n'
    _write(conf, text)

    _remove(conf, rec)

    values = _values(conf)
    assert values["UPDATE_CHANNEL"] == "edge"
    assert values["OPERATOR_KEY"] == "set-later"
    assert "CLIENT_APPS_ENABLED" not in values
    assert "gadnet-update" not in conf.read_text()


def test_rollback_of_another_tree_leaves_this_block_alone(files) -> None:
    ship, conf, rec = files
    _merge(ship, conf, rec)
    merged = conf.read_text()
    other = rec.parent / "other.added"
    _write(other, "UNRELATED_KEY\n")

    _remove(conf, other, tag="20260101T000000Z-0.1.9")
    assert conf.read_text() == merged


def test_unsafe_and_malformed_lines_never_get_in(tmp_path: Path) -> None:
    lines = [
        'export EXPANDS="$(id)"',
        "export TICKS=`id`",
        'export ESCAPED="a\\"; id; \\""',
        'export SELF_REF="${SELF_REF:-}"',
        "export lower_case=1",
        "export SPACED= value",
        "not an assignment at all",
        "export =nokey",
        'export CHAINED="x"; id',
        'export CHAINED2="x"#id',
        "# export COMMENTED_OUT=1",
        'export GOOD="fine"',
        'export NOTED="60"   # seconds; `backticks` in a comment are inert',
        "",
    ]
    ship = _write(tmp_path / "shipped.conf", "\n".join(lines))
    conf = _write(tmp_path / "system.conf", 'export GADNET_VERSION="1"\n')
    rec = tmp_path / "rec"

    result = _merge(ship, conf, rec)
    assert "rc=0" in result.stdout, result.stderr
    assert rec.read_text().split() == ["GOOD", "NOTED"]
    skipped = set(re.findall(r"skipped (\w+)", result.stderr))
    assert skipped == {
        "EXPANDS",
        "TICKS",
        "ESCAPED",
        "SELF_REF",
        "SPACED",
        "CHAINED",
        "CHAINED2",
    }
    values = _values(conf)
    assert values["GOOD"] == "fine"
    assert values["NOTED"] == "60"
    for bad in skipped | {"lower_case", "COMMENTED_OUT"}:
        assert bad not in values
    assert "# export COMMENTED_OUT=1" in conf.read_text()


def test_a_file_without_a_final_newline_keeps_its_last_line(tmp_path: Path) -> None:
    ship = _write(tmp_path / "shipped.conf", 'export NEW_KEY="1"\n')
    conf = _write(tmp_path / "system.conf", 'export GADNET_VERSION="1"')
    rec = tmp_path / "rec"

    _merge(ship, conf, rec)
    lines = conf.read_text().splitlines()
    assert lines[0] == 'export GADNET_VERSION="1"'
    assert 'export NEW_KEY="1"' in lines


def test_crlf_in_the_shipped_file_does_not_leak(tmp_path: Path) -> None:
    ship = _write(tmp_path / "shipped.conf", '# Help.\r\nexport NEW_KEY="1"\r\n')
    conf = _write(tmp_path / "system.conf", 'export GADNET_VERSION="1"\n')
    _merge(ship, conf, tmp_path / "rec")
    assert "\r" not in conf.read_text()
    assert _values(conf)["NEW_KEY"] == "1"


def test_nothing_new_leaves_the_file_and_record_untouched(
    files, tmp_path: Path
) -> None:
    _, conf, rec = files
    ship = _write(tmp_path / "same.conf", DEVICE_CONF)
    before = conf.read_bytes()
    result = _merge(ship, conf, rec)
    assert result.stdout.splitlines()[0] == "0"
    assert conf.read_bytes() == before
    assert not rec.exists()


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX file modes")
def test_the_files_mode_survives(files) -> None:
    ship, conf, rec = files
    conf.chmod(0o640)
    _merge(ship, conf, rec)
    assert conf.stat().st_mode & 0o777 == 0o640
    _remove(conf, rec)
    assert conf.stat().st_mode & 0o777 == 0o640


def test_a_bad_tree_id_is_refused(files) -> None:
    ship, conf, rec = files
    before = conf.read_bytes()
    result = _merge(ship, conf, rec, tag="x; rm -rf /")
    assert "rc=1" in result.stdout
    assert conf.read_bytes() == before


def test_the_real_shipped_file_merges_cleanly(tmp_path: Path) -> None:
    conf = _write(tmp_path / "system.conf", 'export GADNET_VERSION="0"\n')
    rec = tmp_path / "rec"
    result = _merge(SHIPPED_CONF, conf, rec)
    assert "rc=0" in result.stdout, result.stderr
    assert set(re.findall(r"skipped (\w+)", result.stderr)) == {
        "EXPECTED_WAN_INTERFACE"
    }

    shipped_keys = set(
        re.findall(
            r"(?m)^(?:export\s+)?([A-Z][A-Z0-9_]*)=", SHIPPED_CONF.read_text("utf-8")
        )
    )
    appended = set(rec.read_text().split())
    assert appended == shipped_keys - {"GADNET_VERSION", "EXPECTED_WAN_INTERFACE"}

    merged = _values(conf)
    reference = _values(SHIPPED_CONF)
    for key in appended:
        assert merged[key] == reference[key], key

    image = _write(tmp_path / "image.conf", SHIPPED_CONF.read_text("utf-8"))
    again = _merge(SHIPPED_CONF, image, tmp_path / "rec2")
    assert again.stdout.splitlines()[0] == "0"


def _applier(script: str, home: Path, conf: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.update(
        {
            "GADNET_UPDATE_APPLY_LIB_ONLY": "1",
            "GADNET_HOME": home.as_posix(),
            "UPDATE_STAGING_DIR": (home / "updates").as_posix(),
            "UPDATE_ROOT_STAGING_DIR": (home / "root-updates").as_posix(),
        }
    )
    body = f". '{APPLIER.as_posix()}'\nSYSTEM_CONF='{conf.as_posix()}'\n{script}\n"
    return subprocess.run(
        ["sh", "-c", body],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )


@pytest.fixture
def home(tmp_path: Path) -> Path:
    root = tmp_path / "opt-gadnet"
    (root / "scripts" / "lib").mkdir(parents=True)
    lib = root / "scripts" / "lib" / "update-state.sh"
    shutil.copy(STATE_LIB, lib)
    conf_lib = lib.with_name("load-system-conf.sh")
    shutil.copy(STATE_LIB.with_name(conf_lib.name), conf_lib)
    conf_lib.chmod(0o644)
    for path in (root, root / "scripts", root / "scripts" / "lib"):
        path.chmod(0o755)
    lib.chmod(0o644)
    (root / "updates").mkdir()
    (root / "root-updates" / "rollback").mkdir(parents=True, mode=0o700)
    (root / "root-updates").chmod(0o700)
    return root


@pytest.mark.skipif(
    os.name == "nt", reason="the applier's ownership gate needs POSIX modes"
)
def test_the_applier_takes_the_file_out_merges_and_rolls_back(
    home: Path, tmp_path: Path
) -> None:
    conf = _write(tmp_path / "system.conf", DEVICE_CONF)
    api_new = home / "root-updates" / "api.new" / "api"
    (api_new / ".gadnet-config").mkdir(parents=True)
    _write(api_new / ".gadnet-config" / "system.conf", SHIPPED)
    rollback = home / "root-updates" / "rollback"

    result = _applier(
        f"take_shipped_system_conf || echo take-failed\n"
        f"merge_shipped_system_conf '{TREE}' || echo merge-failed\n",
        home,
        conf,
    )
    assert "failed" not in result.stdout, result.stdout + result.stderr
    assert not (api_new / ".gadnet-config").exists()
    assert "CLIENT_APPS_ENABLED" in _values(conf)
    assert (rollback / f"system-conf-{TREE}.added").is_file()

    result = _applier(
        f"restore_system_conf_keys '{TREE}' || echo restore-failed", home, conf
    )
    assert "restore-failed" not in result.stdout, result.stderr
    assert conf.read_text() == DEVICE_CONF


@pytest.mark.skipif(
    os.name == "nt", reason="the applier's ownership gate needs POSIX modes"
)
def test_a_release_without_the_file_changes_nothing(home: Path, tmp_path: Path) -> None:
    conf = _write(tmp_path / "system.conf", DEVICE_CONF)
    (home / "root-updates" / "api.new" / "api").mkdir(parents=True)
    result = _applier(
        f"take_shipped_system_conf && merge_shipped_system_conf '{TREE}' && echo ok",
        home,
        conf,
    )
    assert "ok" in result.stdout, result.stderr
    assert conf.read_text() == DEVICE_CONF


@pytest.mark.skipif(
    os.name == "nt", reason="the applier's ownership gate needs POSIX modes"
)
def test_prune_takes_the_record_with_its_archive(home: Path, tmp_path: Path) -> None:
    rollback = home / "root-updates" / "rollback"
    for tree in ("20260101T000000Z-0.1.1", "20260102T000000Z-0.1.2"):
        _write(rollback / f"api-{tree}.tar.gz", "x")
        _write(rollback / f"system-conf-{tree}.added", "KEY\n")
    conf = _write(tmp_path / "system.conf", DEVICE_CONF)
    _applier("RETAIN_ROLLBACKS=1; prune_rollbacks", home, conf)
    assert not (rollback / "system-conf-20260101T000000Z-0.1.1.added").exists()
    assert (rollback / "system-conf-20260102T000000Z-0.1.2.added").exists()
