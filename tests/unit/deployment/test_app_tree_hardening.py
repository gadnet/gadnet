from __future__ import annotations

import gzip
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_LIB = _ROOT / "scripts" / "lib"
_PRIV = _LIB / "privileged-tree.sh"
_RENDER = _LIB / "render-logrotate.sh"
_SYNC = _ROOT / "scripts" / "deployment" / "sync-initd-from-gadnet-tree.sh"
_TEMPLATE = _ROOT / "config" / "logrotate.d" / "gadnet"


@pytest.mark.skipif(shutil.which("logrotate") is None, reason="needs logrotate")
def test_service_log_rotation_compresses_on_first_rotation(tmp_path: Path) -> None:
    template = _TEMPLATE.read_text(encoding="utf-8")
    rule = re.search(
        r'^"\$\{GADNET_LOG_DIR\}/stdout\.log"\n[\s\S]*?^}', template, re.MULTILINE
    )
    assert rule is not None
    fixture = rule[0].replace("${GADNET_LOG_DIR}", str(tmp_path))
    fixture = fixture.replace("    su gadnet gadnet\n", "")
    fixture = fixture.replace("    create 644 gadnet gadnet\n", "")
    conf = tmp_path / "logrotate.conf"
    conf.write_text("delaycompress\n" + fixture + "\n", encoding="utf-8")
    active = tmp_path / "enforcer-stdout.log"
    original = b"router service diagnostic\n" * 100
    active.write_bytes(original)
    inode = active.stat().st_ino

    result = subprocess.run(
        ["logrotate", "--force", "--state", str(tmp_path / "state"), str(conf)],
        capture_output=True,
        text=True,
        timeout=5,
    )

    assert result.returncode == 0, result.stderr
    assert active.stat().st_ino == inode
    assert active.read_bytes() == b""
    archived = tmp_path / "enforcer-stdout.log.1.gz"
    assert gzip.decompress(archived.read_bytes()) == original


@pytest.mark.skipif(shutil.which("logrotate") is None, reason="needs logrotate")
def test_unbound_logrotate_rule_matches_each_log_once(tmp_path: Path) -> None:
    template = _TEMPLATE.read_text(encoding="utf-8")
    rule = re.search(r"^/var/log/unbound/[^\n]*\{\n[\s\S]*?^}", template, re.MULTILINE)
    assert rule is not None
    fixture = rule[0].replace("/var/log/unbound/", f"{tmp_path}/")
    fixture = fixture.replace("${UNBOUND_LOG_BACKUPS}", "7")
    fixture = fixture.replace("${UNBOUND_LOG_MAX_MB}", "100")
    fixture = fixture.replace("    create 0640 unbound unbound\n", "")
    conf = tmp_path / "logrotate.conf"
    conf.write_text(fixture + "\n", encoding="utf-8")
    paths = [tmp_path / "unbound.log", tmp_path / "resolver.log"]
    for path in paths:
        path.write_text("fixture\n", encoding="utf-8")

    result = subprocess.run(
        ["logrotate", "--debug", "--state", str(tmp_path / "state"), str(conf)],
        capture_output=True,
        text=True,
        timeout=5,
    )

    assert result.returncode == 0, result.stderr
    for path in paths:
        assert result.stderr.count(f"considering log {path}") == 1, result.stderr


ROOT_TAB = (
    "*/5 * * * * /usr/local/sbin/gadnet-log-sync.sh >/dev/null 2>&1\n"
    "HOME=/var/lib/gadnet\n"
    "XDG_CACHE_HOME=/var/lib/gadnet/.cache\n"
    "* * * * * /bin/sh /opt/gadnet/scripts/maintenance/check-active-sessions.sh\n"
    "* * * * * /usr/local/sbin/gadnet-service-guard.sh >/dev/null 2>&1\n"
)


def _find_sh() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/sh.exe", "Git/usr/bin/sh.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        return None
    return shutil.which("sh")


SH = _find_sh()
pytestmark = pytest.mark.skipif(SH is None, reason="no POSIX sh")


def _sh(
    script: str,
    env: dict[str, str] | None = None,
    *,
    prefix: tuple[str, ...] = (),
) -> subprocess.CompletedProcess:
    full_env = dict(os.environ)
    full_env.update(env or {})
    return subprocess.run(
        [*prefix, str(SH), "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=full_env,
    )


def _cron_env(tmp_path: Path) -> dict[str, str]:
    crontabs = tmp_path / "crontabs"
    crontabs.mkdir(exist_ok=True)
    return {
        "GADNET_CRONTAB": (crontabs / "root").as_posix(),
        "GADNET_SESSION_CHECKER_LOG": (tmp_path / "session-checker.log").as_posix(),
    }


def _move(tmp_path: Path) -> subprocess.CompletedProcess:
    return _sh(
        f". '{_PRIV.as_posix()}' && install_session_checker_cron /opt/gadnet",
        _cron_env(tmp_path),
    )


def test_session_checker_leaves_root_crontab(tmp_path: Path) -> None:
    root = tmp_path / "crontabs" / "root"
    root.parent.mkdir()
    root.write_bytes(ROOT_TAB.encode())

    result = _move(tmp_path)
    assert result.returncode == 0, result.stderr

    root_after = root.read_bytes().decode()
    assert "check-active-sessions" not in root_after
    assert "HOME=/var/lib/gadnet" not in root_after
    assert root_after == (
        "*/5 * * * * /usr/local/sbin/gadnet-log-sync.sh >/dev/null 2>&1\n"
        "* * * * * /usr/local/sbin/gadnet-service-guard.sh >/dev/null 2>&1\n"
    )

    user_tab = (tmp_path / "crontabs" / "gadnet").read_bytes().decode()
    assert user_tab.splitlines() == [
        "HOME=/var/lib/gadnet",
        "XDG_CACHE_HOME=/var/lib/gadnet/.cache",
        "* * * * * /bin/sh /opt/gadnet/scripts/maintenance/check-active-sessions.sh",
    ]
    update = (tmp_path / "crontabs" / "cron.update").read_bytes().decode().split()
    assert sorted(update) == ["gadnet", "root"]


def test_session_checker_move_is_idempotent(tmp_path: Path) -> None:
    root = tmp_path / "crontabs" / "root"
    root.parent.mkdir()
    root.write_bytes(ROOT_TAB.encode())

    assert _move(tmp_path).returncode == 0
    first_root = root.read_bytes()
    first_user = (tmp_path / "crontabs" / "gadnet").read_bytes()
    (tmp_path / "crontabs" / "cron.update").unlink()

    assert _move(tmp_path).returncode == 0
    assert root.read_bytes() == first_root
    assert (tmp_path / "crontabs" / "gadnet").read_bytes() == first_user
    assert not (tmp_path / "crontabs" / "cron.update").exists()


def test_session_checker_installed_on_card_without_root_job(tmp_path: Path) -> None:
    root = tmp_path / "crontabs" / "root"
    root.parent.mkdir()
    root.write_bytes(b"* * * * * /usr/local/sbin/gadnet-service-guard.sh\n")

    assert _move(tmp_path).returncode == 0
    assert root.read_bytes() == b"* * * * * /usr/local/sbin/gadnet-service-guard.sh\n"
    assert "check-active-sessions.sh" in (
        (tmp_path / "crontabs" / "gadnet").read_bytes().decode()
    )


def test_session_checker_only_job_leaves_valid_empty_root_crontab(
    tmp_path: Path,
) -> None:
    root = tmp_path / "crontabs" / "root"
    root.parent.mkdir()
    root.write_bytes(
        b"HOME=/var/lib/gadnet\n"
        b"XDG_CACHE_HOME=/var/lib/gadnet/.cache\n"
        b"* * * * * /bin/sh /opt/gadnet/scripts/maintenance/check-active-sessions.sh\n"
    )
    result = _sh(
        f"set -e; . '{_PRIV.as_posix()}'; install_session_checker_cron /opt/gadnet; echo done",
        _cron_env(tmp_path),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "done"
    assert root.read_bytes() == b""


def _chmod_sticks(path: Path) -> bool:
    path.chmod(0o777)
    return stat.S_IMODE(path.stat().st_mode) & 0o022 == 0o022


@pytest.mark.skipif(sys.platform == "win32", reason="NTFS has no POSIX modes")
def test_harden_app_tree_clears_group_and_other_write(tmp_path: Path) -> None:
    home = tmp_path / "gadnet"
    (home / "api" / "core").mkdir(parents=True)
    module = home / "api" / "core" / "x.py"
    module.write_bytes(b"x = 1\n")
    data_file = home / "data" / "state.json"
    data_file.parent.mkdir()
    data_file.write_bytes(b"{}")
    if not _chmod_sticks(module):
        pytest.skip("filesystem does not keep POSIX modes")
    (home / "api").chmod(0o777)
    data_file.chmod(0o777)

    prefix: tuple[str, ...] = ()
    if os.geteuid() != 0:
        unshare = shutil.which("unshare")
        if unshare is None:
            pytest.skip("test needs root or a user namespace for ownership changes")
        prefix = (unshare, "--map-root-user")
        probe = _sh(":", prefix=prefix)
        if probe.returncode:
            pytest.skip(f"cannot create a user namespace: {probe.stderr.strip()}")

    result = _sh(
        f". '{_PRIV.as_posix()}' && harden_app_tree '{home.as_posix()}'", prefix=prefix
    )
    assert result.returncode == 0, result.stderr

    assert stat.S_IMODE(module.stat().st_mode) & 0o022 == 0
    assert stat.S_IMODE((home / "api").stat().st_mode) & 0o022 == 0
    assert stat.S_IMODE(data_file.stat().st_mode) & 0o002 == 0


def test_render_logrotate_refuses_template_not_owned_by_root(tmp_path: Path) -> None:
    tpl_dir = tmp_path / "logrotate.d"
    tpl_dir.mkdir()
    tpl = tpl_dir / "gadnet"
    tpl.write_bytes(_TEMPLATE.read_bytes())
    dest = tmp_path / "out"

    refused = _sh(
        f". '{_RENDER.as_posix()}' && render_logrotate '{tpl.as_posix()}' '{dest.as_posix()}'",
        {"GADNET_LOGROTATE_OWNER_UID": "0"},
    )
    if os.name != "nt" and os.geteuid() == 0:
        pytest.skip("running as root: the template is root-owned")
    assert refused.returncode != 0
    assert "refusing" in refused.stderr
    assert not dest.exists()

    uid = _sh("id -u").stdout.strip()
    accepted = _sh(
        "command -v envsubst >/dev/null || exit 77; "
        f". '{_RENDER.as_posix()}' && render_logrotate '{tpl.as_posix()}' '{dest.as_posix()}'",
        {"GADNET_LOGROTATE_OWNER_UID": uid},
    )
    if accepted.returncode == 77:
        pytest.skip("no envsubst in the test shell")
    assert accepted.returncode == 0, accepted.stderr
    rendered = dest.read_bytes().decode()
    assert "${SESSION_CHECKER_LOG_BACKUPS}" not in rendered
    assert "/var/log/gadnet/session-checker.log" in rendered


def test_render_logrotate_refuses_symlinked_template(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.write_bytes(b"/var/log/x {\n}\n")
    tpl_dir = tmp_path / "logrotate.d"
    tpl_dir.mkdir()
    link = tpl_dir / "gadnet"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("no symlinks here")
    uid = _sh("id -u").stdout.strip()
    result = _sh(
        f". '{_RENDER.as_posix()}' && render_logrotate '{link.as_posix()}' '{(tmp_path / 'out').as_posix()}'",
        {"GADNET_LOGROTATE_OWNER_UID": uid},
    )
    assert result.returncode != 0
    assert not (tmp_path / "out").exists()


def test_boot_sync_moves_session_checker(tmp_path: Path) -> None:
    home = tmp_path / "gadnet"
    (home / "scripts" / "deployment" / "init.d").mkdir(parents=True)
    (home / "scripts" / "lib").mkdir(parents=True)
    shutil.copyfile(_PRIV, home / "scripts" / "lib" / "privileged-tree.sh")
    initd = tmp_path / "initd"
    initd.mkdir()
    env = _cron_env(tmp_path)
    Path(env["GADNET_CRONTAB"]).write_bytes(ROOT_TAB.encode())
    env.update(
        {
            "GADNET_HOME": home.as_posix(),
            "GADNET_INITD_DST": initd.as_posix(),
            "GADNET_LOCAL_PREFIX": (tmp_path / "usr-local").as_posix(),
        }
    )
    full_env = dict(os.environ)
    full_env.update(env)
    result = subprocess.run(
        [str(SH), _SYNC.as_posix()],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=full_env,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "check-active-sessions" not in Path(env["GADNET_CRONTAB"]).read_text()
    user_tab = tmp_path / "crontabs" / "gadnet"
    assert (
        f"/bin/sh {home.as_posix()}/scripts/maintenance/check-active-sessions.sh"
        in (user_tab.read_text())
    )
