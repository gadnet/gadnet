from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "mobile-certificate.js"
_FORGE = _ROOT / "router/api" / "static" / "js" / "libs" / "forge.min.js"
_EXPORTER = _ROOT / "router/api" / "static" / "js" / "core" / "p12-export.js"
_HARNESS = Path(__file__).resolve().parent / "mobile_p12_harness.js"
_MOBILE_TEMPLATE = _ROOT / "router/api" / "templates" / "mobile_certificate_setup.html"
_DESKTOP_TEMPLATE = _ROOT / "router/api" / "templates" / "setup_certificate.html"
_INSTALL_PARTIAL = (
    _ROOT
    / "router/api"
    / "templates"
    / "partials"
    / "client_cert_install_instructions.html"
)

SHA1_OID = "1.3.14.3.2.26"
_EXPORT_ERROR_ENDPOINT = "/registration/certificate/export/client-error"


@pytest.fixture(scope="module")
def device_profile() -> dict:
    from _device_cert_profile import build_device_profile

    return build_device_profile()


@pytest.fixture(scope="module")
def device_fixture_path(
    tmp_path_factory: pytest.TempPathFactory, device_profile: dict
) -> Path:
    from _device_cert_profile import write_fixture

    return write_fixture(tmp_path_factory.mktemp("device-profile"), device_profile)


def _run(case: str, fixture_path: Path) -> dict:
    if shutil.which("node") is None:
        pytest.skip("node required to execute the wizard script")
    for path in (_SCRIPT, _FORGE, _EXPORTER):
        if not path.exists():
            pytest.skip(f"{path.relative_to(_ROOT)} missing")
    result = subprocess.run(
        [
            "node",
            str(_HARNESS),
            str(_SCRIPT),
            str(_FORGE),
            str(_EXPORTER),
            case,
            str(fixture_path),
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:800]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    assert "error" not in payload, payload.get("error")
    assert payload["threw"] is None, payload["threw"]
    return payload


def test_phone_receives_a_pkcs12_that_opens_with_the_passphrase(
    device_fixture_path: Path,
) -> None:
    payload = _run("save", device_fixture_path)

    assert len(payload["downloads"]) == 1, payload["downloads"]
    download = payload["downloads"][0]
    assert download["type"] == "application/x-pkcs12", download
    assert download["filename"] == "admin_gadnet_certificate.p12", download
    assert payload["fetches"] == [], "no failure beacon on the happy path"
    assert download["opensWithPassphrase"], download
    assert not download["opensWithPin"], "the login PIN must not open the .p12"
    assert download["certCount"] == 3, download
    assert download["macDigestOid"] == SHA1_OID, download
    assert download["sha1OidCount"] == 1, download
    assert payload["posts"][-1].endswith("/complete"), payload["posts"]
    assert payload["successPassphraseShown"], payload
    assert not payload["androidGuideHidden"] and payload["iosGuideHidden"], payload


def test_phone_save_is_refused_until_the_passphrase_is_acknowledged(
    device_fixture_path: Path,
) -> None:
    payload = _run("ack-gate", device_fixture_path)
    assert payload["downloads"] == [], payload["downloads"]
    assert any("passphrase" in e for e in payload["errors"]), payload["errors"]


def test_phone_fallback_is_an_encrypted_pem(device_fixture_path: Path) -> None:
    payload = _run("pkcs12-throws", device_fixture_path)
    assert len(payload["downloads"]) == 1, payload["downloads"]
    download = payload["downloads"][0]
    assert download["type"] == "application/x-pem-file", download
    assert download["filename"] == "admin_gadnet_certificate.pem", download
    assert not download["hasPlainPrivateKey"], "unencrypted key on disk"
    assert download["hasEncryptedPrivateKey"], download
    assert download["decryptsWithPassphrase"], download


def test_phone_fallback_is_loud_and_reaches_the_router(
    device_fixture_path: Path,
) -> None:
    payload = _run("pkcs12-throws", device_fixture_path)
    beacons = [
        f for f in payload["fetches"] if f["url"].endswith(_EXPORT_ERROR_ENDPOINT)
    ]
    assert len(beacons) == 1, payload["fetches"]
    assert beacons[0]["body"]["mobile_setup_id"] == "mobile-setup-harness"
    assert beacons[0]["body"]["device_uuid"] == "device-uuid"
    assert beacons[0]["body"]["error_message"] == "harness: forced PKCS#12 failure"
    assert any("forced PKCS#12 failure" in e for e in payload["errors"]), payload[
        "errors"
    ]


def test_mobile_template_ships_the_packer_and_the_install_steps() -> None:
    text = _MOBILE_TEMPLATE.read_text(encoding="utf-8")
    scripts = [
        line for line in text.splitlines() if "<script" in line and "src=" in line
    ]
    joined = "\n".join(scripts)
    assert "/static/js/libs/forge.min.js" in joined, "forge must load on the phone page"
    assert "/static/js/core/p12-export.js" in joined
    assert (
        joined.index("forge.min.js")
        < joined.index("p12-export.js")
        < joined.index("mobile-certificate.js")
    ), "load order: forge -> p12-export -> mobile-certificate"
    for element_id in (
        "export-passphrase",
        "passphrase-saved-ack",
        "success-passphrase",
        "ios-instructions",
        "android-instructions",
    ):
        assert f'id="{element_id}"' in text, f"#{element_id} missing from the template"
    assert "Use your Certificate PIN" not in text, "PIN is no longer the file password"
    _assert_numbered_passphrase_flow(text, button_id="btn-install")


def _assert_numbered_passphrase_flow(text: str, *, button_id: str) -> None:
    flow = re.search(r'<ol class="export-flow[^"]*"[^>]*>(.*?)</ol>', text, re.DOTALL)
    assert flow, 'passphrase steps are not an <ol class="export-flow">'
    body = flow.group(1)
    assert body.count('<li class="export-flow__step">') == 3
    order = [
        body.index('id="export-passphrase"'),
        body.index('id="copy-passphrase-btn"'),
        body.index('id="passphrase-saved-ack"'),
        body.index(f'id="{button_id}"'),
        body.index('id="download-gate-hint"'),
    ]
    assert order == sorted(
        order
    ), "steps out of order: passphrase, copy, ack, button, hint"
    button = re.search(rf'<button[^>]*id="{button_id}"[^>]*>', body)
    assert button and " disabled" in button.group(0), "download must start locked"
    assert 'aria-describedby="download-gate-hint"' in button.group(0)
    assert 'class="portal-checkbox-row"' in body


def test_desktop_template_ships_passphrase_block_and_install_guide() -> None:
    text = _DESKTOP_TEMPLATE.read_text(encoding="utf-8")
    for element_id in (
        "export-passphrase",
        "passphrase-saved-ack",
        "copy-passphrase-btn",
    ):
        assert f'id="{element_id}"' in text, f"#{element_id} missing"
    assert "/static/js/core/p12-export.js" in text
    assert "partials/client_cert_install_instructions.html" in text
    assert "Certificate PIN as the import password" not in text

    _assert_numbered_passphrase_flow(text, button_id="download-p12-btn")

    partial = _INSTALL_PARTIAL.read_text(encoding="utf-8")
    for platform in ("windows", "macos", "linux", "yubikey", "offline"):
        assert f'id="{{{{ prefix }}}}-{platform}-instructions"' in partial, platform
    assert "ykman piv keys import" in partial
    assert "ykman piv certificates import" in partial
    assert "pk12util" in partial


def test_phone_steps_are_collapsed_and_open_one_at_a_time() -> None:
    text = _MOBILE_TEMPLATE.read_text(encoding="utf-8")
    for block in ("ios-instructions", "android-instructions"):
        start = text.index(f'id="{block}"')
        end = text.index("</div>", start)
        section = text[start:end]
        assert section.count('<details class="portal-accordion-item">') == 4, block
        assert '<details class="portal-accordion-item" open' not in section, block
        assert "<ol>" not in section, f"{block}: steps must be collapsible, not a list"
    script = _SCRIPT.read_text(encoding="utf-8")
    assert "wireInstallAccordion" in script
    assert "other.open = false" in script, "opening a step must close the others"
