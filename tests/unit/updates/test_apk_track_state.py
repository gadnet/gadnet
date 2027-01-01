from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from api.updates import state
from api.updates.state import UpdateState

APK_SCRIPT = Path("router/scripts/maintenance/gadnet-apk-update.sh").resolve()
STATE_LIB = Path("scripts/lib/update-state.sh").resolve()

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None, reason="POSIX sh unavailable on this host"
)

FAKE_APK = """#!/bin/sh
d="$FAKE_APK_DIR"
case "$1" in
  info)
    if [ -f "$d/upgraded" ]; then
      printf 'busybox-1.37.0-r12\\nopenssl-3.5.1-r0\\n'
    else
      printf 'busybox-1.37.0-r12\\nopenssl-3.5.0-r0\\n'
    fi ;;
  update) exit 0 ;;
  fetch)
    shift
    out=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --output) out="$2"; shift 2 ;;
        --recursive|-R) shift ;;
        *) spec="$1"; : > "$out/${spec%%=*}-${spec#*=}.apk"; shift ;;
      esac
    done ;;
  index) exit 0 ;;
  upgrade)
    case " $* " in
      *" --simulate "*)
         # The script asks twice: once with the never-auto class ignored (the
         # upgrade set) and once without it (what that class is hiding). busybox
         # is in the default never-auto list, so its presence tells the two
         # calls apart.
         case " $* " in
           *" --ignore busybox "*) cat "$d/simulate" 2>/dev/null ;;
           *) if [ -f "$d/simulate_held" ]; then
                cat "$d/simulate_held"
              else
                cat "$d/simulate" 2>/dev/null
              fi ;;
         esac ;;
      *) : > "$d/upgraded"
         # What an avahi upgrade does to GADNET's gated script.
         printf '#!/sbin/openrc-run\n# stock avahi\n' > "$FAKE_INITD/avahi-daemon" ;;
    esac ;;
  add) [ -f "$d/add_fails" ] && exit 1; rm -f "$d/upgraded" ;;
esac
exit 0
"""


SYNC_INITD = Path("scripts/deployment/sync-initd-from-gadnet-tree.sh").resolve()
GADNET_AVAHI_INITD = Path("router/system/init.d/avahi-daemon").resolve()


def _home(tmp_path: Path) -> Path:
    root = tmp_path / "opt-gadnet"
    lib_dir = root / "scripts" / "lib"
    lib_dir.mkdir(parents=True)
    lib = lib_dir / "update-state.sh"
    shutil.copy(STATE_LIB, lib)
    deploy = root / "scripts" / "deployment"
    (deploy / "init.d").mkdir(parents=True)
    shutil.copy(SYNC_INITD, deploy / "sync-initd-from-gadnet-tree.sh")
    shutil.copy(GADNET_AVAHI_INITD, deploy / "init.d" / "avahi-daemon")
    for path in (root, root / "scripts", lib_dir, deploy, deploy / "init.d"):
        path.chmod(0o755)
    for path in (
        lib,
        deploy / "sync-initd-from-gadnet-tree.sh",
        deploy / "init.d" / "avahi-daemon",
    ):
        path.chmod(0o644)
    return root


def _bin(tmp_path: Path, *, wget_ok: bool) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "apk").write_text(FAKE_APK, encoding="utf-8")
    (bindir / "rc-service").write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
    (bindir / "wget").write_text(
        (
            "#!/bin/sh\nexit 0\n"
            if wget_ok
            else '#!/bin/sh\n[ -f "$FAKE_APK_DIR/upgraded" ] && exit 1\nexit 0\n'
        ),
        encoding="utf-8",
    )
    for name in ("logger", "nslookup", "redis-cli"):
        (bindir / name).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    for entry in bindir.iterdir():
        entry.chmod(0o755)
    return bindir


def _run(
    tmp_path: Path,
    *,
    simulate: str,
    wget_ok: bool = True,
    add_fails: bool = False,
    simulate_held: str | None = None,
):
    home = _home(tmp_path)
    bindir = _bin(tmp_path, wget_ok=wget_ok)
    fake = tmp_path / "fake-apk"
    fake.mkdir()
    (fake / "simulate").write_text(simulate, encoding="utf-8")
    if simulate_held is not None:
        (fake / "simulate_held").write_text(simulate_held, encoding="utf-8")
    if add_fails:
        (fake / "add_fails").write_text("", encoding="utf-8")
    index = tmp_path / "apk-cache"
    index.mkdir()
    (index / "APKINDEX.0.tar.gz").write_bytes(b"")
    initd = tmp_path / "etc-init.d"
    initd.mkdir()

    staging = tmp_path / "updates"
    state.save(
        staging,
        UpdateState(
            phase="pending_approval",
            target_version="2.0.1",
            last_error="bundle signature did not verify",
            reboot_required=True,
        ),
    )
    raw = json.loads((staging / "state.json").read_text(encoding="utf-8"))
    for key in [k for k in raw if k.startswith("apk_")]:
        del raw[key]
    (staging / "state.json").write_text(
        json.dumps(raw, indent=2, sort_keys=True), encoding="utf-8"
    )

    env = dict(os.environ)
    env.update(
        {
            "GADNET_HOME": home.as_posix(),
            "UPDATE_STAGING_DIR": staging.as_posix(),
            "UPDATE_ROOT_STAGING_DIR": (tmp_path / "root-updates").as_posix(),
            "APK_INDEX_DIRS": index.as_posix(),
            "FAKE_APK_DIR": fake.as_posix(),
            "FAKE_INITD": initd.as_posix(),
            "GADNET_INITD_DST": initd.as_posix(),
            "UPDATE_AUTO_REBOOT": "false",
            "PATH": f"{bindir.as_posix()}{os.pathsep}{env.get('PATH', '')}",
            "APK_BACKGROUND_UPGRADE": "true",
        }
    )
    result = subprocess.run(
        ["sh", APK_SCRIPT.as_posix()],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env=env,
    )
    doc = json.loads((staging / "state.json").read_text(encoding="utf-8"))
    return result, doc, staging


def _assert_app_track_untouched(doc: dict) -> None:
    assert doc["phase"] == "pending_approval"
    assert doc["last_error"] == "bundle signature did not verify"
    assert doc["reboot_required"] is True


def test_a_quiet_night_records_no_updates_in_the_apk_fields(tmp_path: Path) -> None:
    result, doc, staging = _run(tmp_path, simulate="OK: 240 packages\n")

    assert result.returncode == 0, result.stdout + result.stderr
    assert doc["apk_last_result"] == "no_updates"
    assert doc["apk_last_error"] == ""
    assert doc["apk_last_run_at"]
    _assert_app_track_untouched(doc)
    loaded = state.load(staging)
    assert loaded.apk_last_result == "no_updates"
    assert loaded.last_error == "bundle signature did not verify"


def test_a_quiet_night_still_names_what_the_ignore_list_is_hiding(
    tmp_path: Path,
) -> None:
    result, doc, staging = _run(
        tmp_path,
        simulate="OK: 240 packages\n",
        simulate_held="(1/1) Upgrading busybox (1.37.0-r12 -> 1.37.0-r31)\n",
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert doc["apk_last_result"] == "no_updates"
    assert doc["apk_held_back"].split() == ["busybox"]
    _assert_app_track_untouched(doc)
    assert state.load(staging).apk_held_back == "busybox "


def test_a_package_the_run_can_install_is_not_reported_as_held_back(
    tmp_path: Path,
) -> None:
    _, doc, _ = _run(
        tmp_path,
        simulate="(1/1) Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)\n",
        simulate_held="(1/1) Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)\n",
    )

    assert doc["apk_changed"].split() == ["openssl"]
    assert doc["apk_held_back"] == ""


def test_held_back_is_recorded_alongside_an_upgrade_that_did_run(
    tmp_path: Path,
) -> None:
    _, doc, _ = _run(
        tmp_path,
        simulate="(1/1) Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)\n",
        simulate_held=(
            "(1/2) Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)\n"
            "(2/2) Upgrading busybox (1.37.0-r12 -> 1.37.0-r31)\n"
        ),
    )

    assert doc["apk_held_back"].split() == ["busybox"]
    assert "openssl" not in doc["apk_held_back"]


def test_unparseable_output_is_a_package_error_not_an_install_error(
    tmp_path: Path,
) -> None:
    result, doc, _ = _run(tmp_path, simulate="Upgrading\n")

    assert result.returncode == 4, result.stdout + result.stderr
    assert doc["apk_last_result"] == "parse_error"
    assert "could not parse" in doc["apk_last_error"]
    _assert_app_track_untouched(doc)


def test_a_rolled_back_upgrade_stays_in_the_apk_fields(tmp_path: Path) -> None:
    result, doc, _ = _run(
        tmp_path,
        simulate="(1/1) Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)\n",
        wget_ok=False,
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert doc["apk_last_result"] == "rolled_back"
    assert "health gate" in doc["apk_last_error"]
    assert "openssl" in doc["apk_changed"]
    _assert_app_track_untouched(doc)


def test_a_failed_rollback_does_not_claim_the_release_failed(tmp_path: Path) -> None:
    result, doc, _ = _run(
        tmp_path,
        simulate="(1/1) Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)\n",
        wget_ok=False,
        add_fails=True,
    )

    assert result.returncode == 3, result.stdout + result.stderr
    assert doc["apk_last_result"] == "rollback_failed"
    assert doc["phase"] != "failed_unrecoverable"
    _assert_app_track_untouched(doc)


def test_a_healthy_upgrade_records_what_changed(tmp_path: Path) -> None:
    result, doc, _ = _run(
        tmp_path, simulate="(1/1) Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)\n"
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert doc["apk_last_result"] == "ok"
    assert doc["apk_changed"].split() == ["openssl"]
    assert doc["apk_reboot_required"] in (True, False)
    _assert_app_track_untouched(doc)


def test_an_upgrade_that_lays_a_stock_init_script_back_is_undone(
    tmp_path: Path,
) -> None:
    result, _doc, _ = _run(
        tmp_path, simulate="(1/1) Upgrading avahi (0.8-r1 -> 0.8-r2)\n"
    )

    assert result.returncode == 0, result.stdout + result.stderr
    installed = (tmp_path / "etc-init.d" / "avahi-daemon").read_text(encoding="utf-8")
    assert "stock avahi" not in installed
    assert installed == GADNET_AVAHI_INITD.read_text(encoding="utf-8").replace(
        "\r\n", "\n"
    )


def _lib(script: str, home: Path) -> subprocess.CompletedProcess:
    body = (
        f". '{(home / 'scripts' / 'lib' / 'update-state.sh').as_posix()}'\n{script}\n"
    )
    return subprocess.run(
        ["sh", "-c", body], capture_output=True, text=True, timeout=30, check=False
    )


def test_ensure_key_adds_once_and_keeps_the_document_valid(tmp_path: Path) -> None:
    home = _home(tmp_path)
    staging = tmp_path / "updates"
    state.save(staging, UpdateState(last_error="kept"))
    doc_path = (staging / "state.json").as_posix()

    for _ in range(2):
        result = _lib(f"ust_ensure_key '{doc_path}' brand_new '\"\"'; echo rc=$?", home)
        assert "rc=0" in result.stdout, result.stdout + result.stderr

    text = (staging / "state.json").read_text(encoding="utf-8")
    assert text.count('"brand_new"') == 1
    doc = json.loads(text)
    assert doc["brand_new"] == ""
    assert doc["last_error"] == "kept"

    result = _lib(f"ust_set '{doc_path}' brand_new hello; echo rc=$?", home)
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert (
        json.loads((staging / "state.json").read_text(encoding="utf-8"))["brand_new"]
        == "hello"
    )


@pytest.mark.parametrize(
    ("key", "default"),
    [("Bad-Key", '""'), ("fine", "not-json"), ("", '""')],
)
def test_ensure_key_refuses_odd_keys_and_defaults(
    tmp_path: Path, key: str, default: str
) -> None:
    home = _home(tmp_path)
    staging = tmp_path / "updates"
    state.save(staging, UpdateState())
    before = (staging / "state.json").read_text(encoding="utf-8")
    doc_path = (staging / "state.json").as_posix()

    result = _lib(f"ust_ensure_key '{doc_path}' '{key}' '{default}'; echo rc=$?", home)

    assert "rc=2" in result.stdout, result.stdout + result.stderr
    assert (staging / "state.json").read_text(encoding="utf-8") == before
