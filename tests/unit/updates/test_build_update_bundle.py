from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Mapping
from io import BytesIO
from pathlib import Path

import pytest
from babel.messages.catalog import Catalog
from babel.messages.mofile import write_mo

from api.i18n import translator

_BUILDER_PATH = Path("release/ota/build_update_bundle.py").resolve()
_spec = importlib.util.spec_from_file_location("build_update_bundle", _BUILDER_PATH)
assert _spec is not None and _spec.loader is not None
builder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(builder)

APPLIER = Path("router/scripts/service/gadnet-update-apply.sh").resolve()
STATE_LIB = Path("scripts/lib/update-state.sh").resolve()

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or shutil.which("sh") is None,
    reason="needs git and POSIX sh",
)


def _repo(tmp_path: Path, files: Mapping[str, str | bytes]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    for rel, text in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode() if isinstance(text, str) else text)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "release"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, env=env)
    return repo


BASE_FILES = {
    "requirements.txt": "fastapi==1\n",
    "requirements.lock": "fastapi==1 --hash=sha256:00\nstarlette==2 --hash=sha256:11\n",
    "api/main.py": "print('app')\n",
    "api/static/app.js": "// js\n",
    "scripts/service/gadnet-update-apply.sh": "#!/bin/sh\n# applier\n",
    "scripts/deployment/init.d/gadnet": "#!/sbin/openrc-run\n",
    "scripts/lib/security-apk/nmap-7.99-r1.apk": "signed package fixture\n",
    "scripts/lib/security-apk/keys/-release.rsa.pub": "public key fixture\n",
    "scripts/deployment/maintenance/gadnet-backup.sh": "#!/bin/sh\n# deployment copy\n",
    "scripts/maintenance/show-wifi-credentials.sh": "#!/bin/sh\n# runtime\n",
    "scripts/maintenance/gadnet-backup.sh": "#!/bin/sh\n# runtime wins\n",
    "scripts/tests/test_x.sh": "#!/bin/sh\n# never ships\n",
    "scripts/deployment/build-lib/image.sh": "#!/bin/sh\n# build only\n",
    "config/system.conf": (
        "# Router FQDN.\n"
        'export GADNET_HOSTNAME="gadnet"\n'
        'export GADNET_VERSION="0.1.2"\n'
        "# Serve the installers.\n"
        'export CLIENT_APPS_ENABLED="true"\n'
    ),
}


def _build(tmp_path: Path, files: Mapping[str, str | bytes], *extra: str) -> Path:
    repo = _repo(tmp_path, files)
    out = tmp_path / "out"
    rc = builder.main(
        ["--version", "0.1.2", "--repo", str(repo), "--output", str(out), *extra]
    )
    assert rc == 0
    return out / "gadnet-0.1.2.tar.gz"


def _names(bundle: Path) -> set[str]:
    with tarfile.open(bundle) as tar:
        return {m.name for m in tar.getmembers() if m.isfile()}


@pytest.mark.parametrize("system_tree", ["scripts/deployment", "router/system"])
def test_layout_mirrors_the_image(tmp_path: Path, system_tree: str) -> None:
    notices = {"LICENSE": "license", "NOTICE": "notice", "TRADEMARK.md": "policy"}
    system_files = {
        f"{system_tree}/config-templates/unbound.conf": "server:",
        f"{system_tree}/udev/99-gadnet-standard-devices.rules": "# device rules",
        f"{system_tree}/modules-load.d/wifi.conf": "brcmfmac",
        f"{system_tree}/sysctl.d/40-conntrack.conf": "# connection tracking",
        f"{system_tree}/init.d/example": "#!/sbin/openrc-run\n",
        f"{system_tree}/first-boot/first-boot-stage1.sh": "#!/bin/bash\n",
        f"{system_tree}/conf.d/example": "EXAMPLE=yes\n",
        f"{system_tree}/lbu-hooks/99-verify-critical-files.sh": "#!/bin/sh\n",
        f"{system_tree}/nftables/gadnet.nft": "# firewall skeleton\n",
    }
    files = {**BASE_FILES, **notices, **system_files}
    firmware_pin = "scripts/deployment/firmware-pin.sh"
    implementation = "#!/bin/bash\n# firmware pin implementation\n"
    files[firmware_pin] = implementation
    maintenance = "scripts/deployment/maintenance/gadnet-backup.sh"
    runtime = "scripts/maintenance/check_active_sessions.py"
    validation = "scripts/deployment/validation/lib/health-probes.sh"
    network = "scripts/network/dhcp-hook.sh"
    line_endings = "scripts/deployment/validation/validate-line-endings.sh"
    recovery = "scripts/deployment/recovery/restore-gadnet-mbr.ps1"
    reflash = "scripts/deployment/sd-reflash-keep-data.sh"
    files[recovery] = "# restore partition table\n"
    files[reflash] = "#!/bin/bash\n# reflash implementation\n"
    files[validation] = "#!/bin/sh\n# health probe functions\n"
    files[network] = "#!/bin/bash\n# DHCP hook\n"
    files[runtime] = "# runtime session checker\n"
    validator_implementation = "#!/bin/bash\n# line ending validator\n"
    files[line_endings] = validator_implementation
    if system_tree == "router/system":
        service = "scripts/service/gadnet-update-apply.sh"
        files[f"router/{service}"] = files.pop(service)
        files[firmware_pin] = "#!/bin/bash\n# checkout wrapper\n"
        files["image/tools/firmware-pin.sh"] = implementation
        files["router/scripts/maintenance/gadnet-backup.sh"] = files.pop(maintenance)
        files["router/scripts/maintenance/runtime/check_active_sessions.py"] = (
            files.pop(runtime)
        )
        files["router/scripts/validation/lib/health-probes.sh"] = files.pop(validation)
        files["router/scripts/network/dhcp-hook.sh"] = files.pop(network)
        files["image/tools/validate-line-endings.sh"] = validator_implementation
        files[line_endings] = "#!/bin/bash\n# validator wrapper\n"
        files["tools/router-recovery/windows/restore-gadnet-mbr.ps1"] = files.pop(
            recovery
        )
        files["tools/router-recovery/sd-reflash-keep-data.sh"] = files[reflash]
        files[reflash] = "#!/bin/bash\n# reflash wrapper\n"
    bundle = _build(tmp_path, files)
    names = _names(bundle)
    with tarfile.open(bundle) as archive:
        for name, content in notices.items():
            entry = archive.extractfile(f"api/static/licenses/gadnet/{name}")
            assert entry is not None and entry.read() == content.encode()

    assert "api/main.py" in names
    overlay = builder.OVERLAY_PREFIX
    with tarfile.open(bundle) as archive:
        entry = archive.extractfile(f"{overlay}/deployment/firmware-pin.sh")
        assert entry is not None and entry.read() == implementation.encode()
        entry = archive.extractfile(f"{overlay}/deployment/sd-reflash-keep-data.sh")
        assert (
            entry is not None
            and entry.read() == b"#!/bin/bash\n# reflash implementation\n"
        )
        entry = archive.extractfile(
            f"{overlay}/deployment/recovery/restore-gadnet-mbr.ps1"
        )
        assert entry is not None and entry.read() == b"# restore partition table\n"
        entry = archive.extractfile(
            f"{overlay}/{line_endings.removeprefix('scripts/')}"
        )
        assert entry is not None and entry.read() == validator_implementation.encode()
    for path in system_files:
        assert f"{overlay}/deployment/{path.removeprefix(system_tree + '/')}" in names
    assert f"{overlay}/service/gadnet-update-apply.sh" in names
    assert f"{overlay}/deployment/maintenance/gadnet-backup.sh" in names
    assert f"{overlay}/maintenance/gadnet-backup.sh" in names
    assert f"{overlay}/{runtime.removeprefix('scripts/')}" in names
    assert (
        f"{overlay}/deployment/maintenance/runtime/check_active_sessions.py"
        not in names
    )
    assert f"{overlay}/{validation.removeprefix('scripts/')}" in names
    assert f"{overlay}/{network.removeprefix('scripts/')}" in names
    assert f"{overlay}/deployment/init.d/gadnet" in names
    assert f"{overlay}/maintenance/show-wifi-credentials.sh" in names
    assert not any("/tests/" in n or "/build-lib/" in n for n in names)
    assert not any(n.startswith("scripts/") for n in names), "nothing outside api/"


def test_factory_and_ota_serve_the_same_committed_source(tmp_path: Path) -> None:
    files = {
        **BASE_FILES,
        "SOURCE.md": "source guide",
        "image/build-lib/image.sh": "# build only",
        "image/build-alpine-image.sh": "#!/bin/bash\n",
        "router/system/config-templates/unbound.conf": "server:",
        "release/publishing/sign_release.py": "# signing helper",
        "release/publishing/vps_install_release.sh": "# VPS helper",
        "LICENSE": "license",
        "services/code-portal/server.py": "separate service",
    }
    repo = _repo(tmp_path, files)
    (repo / "api/main.py").write_text("uncommitted")
    (repo / "api/.env").write_text("local configuration")
    common = ["--version", "0.1.2", "--repo", str(repo)]
    image = tmp_path / "factory"
    assert builder.main([*common, "--release-files-only", str(image)]) == 0
    assert builder.main([*common, "--output", str(tmp_path)]) == 0
    with tarfile.open(tmp_path / "gadnet-0.1.2.tar.gz") as ota:
        for name in ("sign_release.py", "vps_install_release.sh"):
            member = ota.extractfile(f"api/.gadnet-scripts/deployment/release/{name}")
            assert (
                member and member.read() == files[f"release/publishing/{name}"].encode()
            )
        for path in image.iterdir():
            member = ota.extractfile(f"api/static/licenses/gadnet/{path.name}")
            assert member and member.read() == path.read_bytes()
    with tarfile.open(image / "core-source.tar.gz") as source:
        app = source.extractfile("gadnet/api/main.py")
        assert app and app.read() == files["api/main.py"].encode()
        assert "gadnet/image/build-alpine-image.sh" in source.getnames()
        assert "gadnet/router/system/config-templates/unbound.conf" in source.getnames()
        assert "gadnet/release/publishing/sign_release.py" in source.getnames()
        assert "gadnet/image/build-lib/image.sh" in source.getnames()
        assert "gadnet/scripts/deployment/build-lib/image.sh" in source.getnames()
        assert "gadnet/services/code-portal/server.py" not in source.getnames()
        assert "gadnet/api/.env" not in source.getnames()
        assert not any(name.endswith(".apk") for name in source.getnames())


def test_runtime_maintenance_copy_wins_over_the_deployment_one(tmp_path: Path) -> None:
    bundle = _build(tmp_path, BASE_FILES)
    with tarfile.open(bundle) as tar:
        member = tar.extractfile(
            f"{builder.OVERLAY_PREFIX}/maintenance/gadnet-backup.sh"
        )
        assert member is not None
        assert b"runtime wins" in member.read()


def test_no_scripts_ships_api_only(tmp_path: Path) -> None:
    names = _names(_build(tmp_path, BASE_FILES, "--no-scripts"))
    assert names == {
        "api/main.py",
        "api/static/app.js",
        builder.SYSTEM_CONF_MEMBER,
        builder.SYSTEM_MEMBER,
    }


def _polish_catalog(label: str) -> bytes:
    catalog = Catalog(locale="pl")
    catalog.add("Alert label", label)
    binary = BytesIO()
    write_mo(binary, catalog)
    return binary.getvalue()


@pytest.mark.parametrize("locale_root", ["locale", "router/locale"])
def test_compiled_locale_follows_the_application_version(
    tmp_path, monkeypatch, locale_root
):
    catalog_path = "pl/LC_MESSAGES/messages.mo"
    bundle = _build(
        tmp_path,
        {
            **BASE_FILES,
            f"{locale_root}/{catalog_path}": _polish_catalog("Bieżący alert"),
            f"{locale_root}/pl/LC_MESSAGES/messages.po": "translation source",
        },
        "--no-scripts",
    )
    bundled = tmp_path / "api/.gadnet-locale"
    installed = tmp_path / "locale"
    monkeypatch.setattr(translator, "LOCALE_DIR", installed)
    monkeypatch.setattr(translator, "BUNDLED_LOCALE_DIR", bundled)
    monkeypatch.setattr(translator, "_translations", {})
    (installed / catalog_path).parent.mkdir(parents=True)
    (installed / catalog_path).write_bytes(_polish_catalog("Poprzedni alert"))

    translator.init_i18n()
    assert translator.get_translator("pl").gettext("Alert label") == "Poprzedni alert"

    with tarfile.open(bundle) as tar:
        catalog = tar.extractfile(f"{builder.LOCALE_PREFIX}/{catalog_path}")
        assert catalog is not None
        assert all(not name.endswith("messages.po") for name in tar.getnames())
        (bundled / catalog_path).parent.mkdir(parents=True)
        (bundled / catalog_path).write_bytes(catalog.read())
    translator.init_i18n()
    assert translator.get_translator("pl").gettext("Alert label") == "Bieżący alert"
    assert translator.get_translator("en").gettext("Alert label") == "Alert label"

    bundled.rename(tmp_path / "removed-release-catalog")
    translator.init_i18n()
    assert translator.get_translator("pl").gettext("Alert label") == "Poprzedni alert"


def test_the_build_is_deterministic(tmp_path: Path) -> None:
    repo = _repo(tmp_path, BASE_FILES)
    digests = []
    for n in range(2):
        out = tmp_path / f"out{n}"
        builder.main(["--version", "0.1.2", "--repo", str(repo), "--output", str(out)])
        digests.append((out / "gadnet-0.1.2.tar.gz").read_bytes())
    assert digests[0] == digests[1]


def test_a_name_the_device_would_refuse_fails_the_build(tmp_path: Path) -> None:
    files = {**BASE_FILES, "api/static/odd name.png": "x"}
    with pytest.raises(SystemExit, match="would be refused"):
        _build(tmp_path, files)


def test_the_device_accepts_what_the_builder_makes(tmp_path: Path) -> None:
    catalog_path = "pl/LC_MESSAGES/messages.mo"
    compiled = _polish_catalog("Alert z paczki")
    bundle = _build(tmp_path, {**BASE_FILES, f"locale/{catalog_path}": compiled})

    home = tmp_path / "opt-gadnet"
    (home / "scripts" / "lib").mkdir(parents=True)
    shutil.copy(STATE_LIB, home / "scripts" / "lib" / "update-state.sh")
    conf_lib = home / "scripts" / "lib" / "load-system-conf.sh"
    shutil.copy(STATE_LIB.with_name(conf_lib.name), conf_lib)
    conf_lib.chmod(0o644)
    (home / "api").mkdir()
    (home / "api" / "main.py").write_text("# running\n", encoding="utf-8")
    for path in (home, home / "scripts", home / "scripts" / "lib"):
        path.chmod(0o755)
    (home / "scripts" / "lib" / "update-state.sh").chmod(0o644)
    (home / "root-updates").mkdir(mode=0o700)

    env = {
        **os.environ,
        "GADNET_UPDATE_APPLY_LIB_ONLY": "1",
        "GADNET_HOME": home.as_posix(),
        "UPDATE_STAGING_DIR": (home / "updates").as_posix(),
        "UPDATE_ROOT_STAGING_DIR": (home / "root-updates").as_posix(),
        "UST_SBIN_DIR": (tmp_path / "sbin").as_posix(),
    }
    if sys.platform == "win32":
        env.setdefault("TAR_OPTIONS", "--force-local")
    device_conf = tmp_path / "device-system.conf"
    device_conf.write_text(
        'export GADNET_HOSTNAME="router7"\nexport GADNET_VERSION="0.1.1"\n',
        encoding="utf-8",
    )
    tree = "20260923T000000Z-0.1.2"
    script = (
        f". '{APPLIER.as_posix()}'\n"
        f"SYSTEM_CONF='{device_conf.as_posix()}'\n"
        f'extract_bundle "{bundle.as_posix()}" && take_scripts_overlay '
        f'&& mkdir -p "$ROLLBACK_DIR" && snapshot_current_tree {tree} '
        f"&& apply_scripts_overlay {tree} && take_shipped_system_conf "
        f"&& merge_shipped_system_conf {tree}; echo rc=$?\n"
    )
    result = subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, timeout=60, env=env
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr

    applier_path = home / "scripts" / "service" / "gadnet-update-apply.sh"
    if sys.platform != "win32":
        assert applier_path.stat().st_mode & 0o777 == 0o755, "git stores it 0644"
    assert (home / "scripts" / "maintenance" / "show-wifi-credentials.sh").exists()
    apk = home / "scripts" / "lib" / "security-apk" / "nmap-7.99-r1.apk"
    assert apk.read_bytes() == b"signed package fixture\n"
    if sys.platform != "win32":
        assert apk.stat().st_mode & 0o777 == 0o644
    assert (apk.parent / "keys" / "-release.rsa.pub").is_file()
    assert (home / "root-updates" / "api.new" / "api" / "main.py").exists()
    assert (
        home / "root-updates" / "api.new" / builder.LOCALE_PREFIX / catalog_path
    ).read_bytes() == compiled
    assert not (home / "root-updates" / "api.new" / "api" / ".gadnet-scripts").exists()
    assert not (home / "root-updates" / "api.new" / "api" / ".gadnet-config").exists()
    device = device_conf.read_text(encoding="utf-8")
    assert 'export GADNET_HOSTNAME="router7"' in device
    assert 'export GADNET_VERSION="0.1.1"' in device
    assert 'export CLIENT_APPS_ENABLED="true"' in device
    assert device.count("GADNET_HOSTNAME=") == 1


def test_system_conf_ships_inside_the_signed_archive(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    bundle = _build(tmp_path / "a", BASE_FILES)
    with tarfile.open(bundle) as tar:
        member = tar.extractfile(builder.SYSTEM_CONF_MEMBER)
        assert member is not None
        assert member.read().decode() == BASE_FILES["config/system.conf"]
    assert builder.SYSTEM_CONF_MEMBER.startswith(
        "api/"
    ), "older appliers refuse the rest"

    changed = {
        **BASE_FILES,
        "config/system.conf": BASE_FILES["config/system.conf"] + 'export X="1"\n',
    }
    other = _build(tmp_path / "b", changed)
    assert bundle.read_bytes() != other.read_bytes()


def test_the_member_name_matches_what_the_applier_takes(tmp_path: Path) -> None:
    result = subprocess.run(
        [
            "sh",
            "-c",
            f". '{STATE_LIB.as_posix()}'; printf %s \"$UST_SYSCONF_IN_BUNDLE\"",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert f"{result.stdout}/system.conf" == builder.SYSTEM_CONF_MEMBER


def test_a_ref_without_system_conf_cannot_be_released(tmp_path: Path) -> None:
    files = {k: v for k, v in BASE_FILES.items() if k != "config/system.conf"}
    with pytest.raises(SystemExit, match=r"config/system\.conf"):
        _build(tmp_path, files)


def test_requirements_sha256_is_the_lock_digest(tmp_path: Path, capsys) -> None:
    import hashlib

    _build(tmp_path, BASE_FILES)
    printed = capsys.readouterr().out
    lock = hashlib.sha256(BASE_FILES["requirements.lock"].encode()).hexdigest()
    txt = hashlib.sha256(BASE_FILES["requirements.txt"].encode()).hexdigest()
    line = next(x for x in printed.splitlines() if x.startswith("requirements_sha256:"))
    assert lock in line
    assert txt not in line


def _system_info(tmp_path: Path, **over) -> Path:
    import hashlib
    import json

    info = {
        "version": "0.1.2",
        "requirements_sha256": hashlib.sha256(
            BASE_FILES["requirements.lock"].encode()
        ).hexdigest(),
        "schema_version": 1,
        "sha256": "c" * 64,
        "python": "3.14",
        "arch": "aarch64",
        "unpacked_kb": 5,
        "packages": ["curl>=8.1-r0"],
        **over,
    }
    path = tmp_path / "info.json"
    path.write_text(json.dumps(info))
    return path


def test_the_signed_bundle_binds_the_system_payload(tmp_path: Path) -> None:
    (tmp_path / "info").mkdir()
    info = _system_info(tmp_path / "info")
    bundle = _build(tmp_path, BASE_FILES, "--system-info", str(info))
    with tarfile.open(bundle) as tar:
        member = tar.extractfile(builder.SYSTEM_MEMBER)
        assert member is not None
        lines = member.read().decode().splitlines()
    assert f"system_sha256={'c' * 64}" in lines
    assert "package=curl>=8.1-r0" in lines


def test_a_payload_from_another_lock_is_refused(tmp_path: Path) -> None:
    (tmp_path / "info").mkdir()
    info = _system_info(tmp_path / "info", requirements_sha256="d" * 64)
    with pytest.raises(SystemExit, match=r"another requirements\.lock"):
        _build(tmp_path, BASE_FILES, "--system-info", str(info))


def test_a_ref_without_a_lock_cannot_be_released(tmp_path: Path) -> None:
    files = {k: v for k, v in BASE_FILES.items() if k != "requirements.lock"}
    with pytest.raises(SystemExit, match=r"requirements\.lock"):
        _build(tmp_path, files)


def test_scripts_excludes_match_the_image_install() -> None:
    install = Path("image/build-lib/gadnet-install.sh").read_text(encoding="utf-8")
    block = install.split("local script_excludes=(", 1)[1].split("\n        )", 1)[0]
    image_excludes = {
        line.split("'")[1].removeprefix("./").lstrip("/")
        for line in block.splitlines()
        if line.strip().startswith("--exclude=")
    }
    assert {"*.pyc", "*.pyo"} <= image_excludes
    image_excludes -= {"*.pyc", "*.pyo"}
    assert image_excludes, "could not find the scripts tar exclude block"
    bundle = set(builder.SCRIPTS_EXCLUDED_NAMES) | set(
        builder.SCRIPTS_EXCLUDED_PREFIXES
    )
    assert image_excludes == bundle
