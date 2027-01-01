from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "setup-certificate.js"
_FORGE = _ROOT / "router/api" / "static" / "js" / "libs" / "forge.min.js"
_EXPORTER = _ROOT / "router/api" / "static" / "js" / "core" / "p12-export.js"
_HARNESS = Path(__file__).resolve().parent / "p12_download_harness.js"
_EXPORT_ERROR_ENDPOINT = "/registration/certificate/export/client-error"

SHA256_OID = "2.16.840.1.101.3.4.2.1"
SHA1_OID = "1.3.14.3.2.26"
EXPECTED_ITERATIONS = 20000
EXPECTED_SALT_BYTES = 16

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the wizard script"
)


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
    assert "loadError" not in payload, f"script failed to load: {payload['loadError']}"
    assert "error" not in payload, payload.get("error")
    assert payload["threw"] is None, payload["threw"]
    return payload


def _assert_profile(download: dict) -> None:
    assert download["type"] == "application/x-pkcs12", download
    assert download["filename"] == "admin_gadnet_certificate.p12", download
    assert download["opensWithPassphrase"], download
    assert not download["opensWithPin"], "the login PIN must not open the .p12"
    assert download["certCount"] == 3, "leaf + Intermediate + Root expected"
    assert download["macData"] == {
        "digestOid": SHA1_OID,
        "saltLength": EXPECTED_SALT_BYTES,
        "iterations": EXPECTED_ITERATIONS,
    }, download["macData"]
    assert download["sha1OidCount"] == 1, (
        "SHA-1 must appear exactly once (the MacData digest), got "
        f"{download['sha1OidCount']}"
    )
    assert download["pbeSha1Des3OidCount"] == 1, "key bag must be PBE-SHA1-3DES"
    assert download["pbes2OidCount"] == 0, "PBES2 key bags do not import on Android"
    assert download["aes256OidCount"] == 0, download
    assert download["hmacSha256OidCount"] == 0, download


def test_second_download_still_opens_with_the_passphrase(
    device_fixture_path: Path,
) -> None:
    payload = _run("twice", device_fixture_path)

    assert len(payload["downloads"]) == 2, payload
    for download in payload["downloads"]:
        _assert_profile(download)
    first, second = payload["passphrases"]
    assert first and first == second, "repeat download must reuse the passphrase"
    assert len(first.replace("-", "")) == 24, first
    assert payload["visibleSteps"] == ["step-download"], payload["visibleSteps"]


def test_passphrase_is_gone_once_the_user_leaves_the_download_step(
    device_fixture_path: Path,
) -> None:
    payload = _run("after-verify", device_fixture_path)

    assert len(payload["downloads"]) == 1, payload["downloads"]
    _assert_profile(payload["downloads"][0])
    assert payload["passphrases"][1] is None, "passphrase survived leaving the step"
    assert payload["downloadButtonDisabled"], "download must be gated again"
    assert payload["visibleSteps"] == ["step-verify"], payload["visibleSteps"]


def test_download_is_refused_until_the_passphrase_is_acknowledged(
    device_fixture_path: Path,
) -> None:
    payload = _run("ack-gate", device_fixture_path)

    assert payload["downloads"] == [], "a file was written without the ack"
    assert payload["downloadButtonDisabled"], payload


def test_fallback_pem_is_encrypted_with_the_passphrase(
    device_fixture_path: Path,
) -> None:
    payload = _run("pkcs12-throws", device_fixture_path)

    assert len(payload["downloads"]) == 2, payload["downloads"]
    for download in payload["downloads"]:
        assert download["type"] == "application/x-pem-file", download
        assert download["filename"] == "admin_gadnet_certificate.pem", download
        assert not download["hasPlainPrivateKey"], "unencrypted key on disk"
        assert download["hasEncryptedPrivateKey"], download
        assert download["decryptsWithPassphrase"], download
        assert not download["decryptsWithPin"], download
        assert download["certCount"] == 3, download


def test_fallback_is_loud_and_reaches_the_router(device_fixture_path: Path) -> None:
    payload = _run("pkcs12-throws", device_fixture_path)

    beacons = [f for f in payload["fetches"] if f.endswith(_EXPORT_ERROR_ENDPOINT)]
    assert len(beacons) == 2, payload["fetches"]
    assert payload["errors"], "fallback must surface as an error, not a success"
    assert any(
        "PEM" in e and "forced PKCS#12 failure" in e for e in payload["errors"]
    ), payload["errors"]


def test_wizard_download_carries_the_issued_certificates_verbatim(
    device_fixture_path: Path, device_profile: dict
) -> None:
    cryptography_pkcs12 = pytest.importorskip(
        "cryptography.hazmat.primitives.serialization.pkcs12"
    )
    from cryptography.hazmat.primitives.serialization import Encoding

    payload = _run("twice", device_fixture_path)
    download = payload["downloads"][0]
    _assert_profile(download)
    key, cert, extra = cryptography_pkcs12.load_key_and_certificates(
        base64.b64decode(download["base64"]), payload["passphrases"][0].encode()
    )
    assert key is not None and key.key_size == 2048
    carried = [
        c.public_bytes(Encoding.DER) for c in ([cert] if cert else []) + list(extra)
    ]
    assert carried == [
        device_profile["leafDer"],
        device_profile["intermediateDer"],
        device_profile["rootDer"],
    ]


_BUILD_ONE = r"""
'use strict';
const fs = require('fs'); const vm = require('vm'); const { webcrypto } = require('crypto');
const [forgePath, exporterPath, fixturePath] = process.argv.slice(2);
const navigator = {appName: "Netscape", userAgent: "Mozilla/5.0"};
const sandbox = { console, crypto: webcrypto, navigator, Uint8Array, ArrayBuffer, Promise };
sandbox.window = sandbox; sandbox.globalThis = sandbox; sandbox.document = { querySelector: () => null };
const ctx = vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(forgePath, 'utf8'), ctx);
vm.runInContext(fs.readFileSync(exporterPath, 'utf8'), ctx);
const P12 = sandbox.GadnetP12Export;
// EC P-384 CAs + ECDSA-signed RSA leaf, built by _device_cert_profile.py:
// forge cannot make (or parse) these, and they are what the router issues.
const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
const passphrase = P12.generatePassphrase();
const bytes = P12.buildPkcs12({ privateKeyPem: fixture.privateKeyPem, certificatePem: fixture.certificatePem,
  caChainPem: fixture.caChainPem, passphrase, friendlyName: 'admin GADNET Certificate' });
console.log(JSON.stringify({ passphrase, p12: Buffer.from(bytes).toString('base64') }));
"""


@pytest.fixture(scope="module")
def built_p12(
    tmp_path_factory: pytest.TempPathFactory, device_fixture_path: Path
) -> tuple[bytes, str]:
    if not _FORGE.exists() or not _EXPORTER.exists():
        pytest.skip("forge or exporter missing")
    script = tmp_path_factory.mktemp("p12") / "build_one.js"
    script.write_text(_BUILD_ONE, encoding="utf-8")
    result = subprocess.run(
        ["node", str(script), str(_FORGE), str(_EXPORTER), str(device_fixture_path)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stderr[:800]
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    return base64.b64decode(payload["p12"]), payload["passphrase"]


def test_python_cryptography_opens_the_bundle(
    built_p12: tuple[bytes, str], device_profile: dict
) -> None:
    cryptography_pkcs12 = pytest.importorskip(
        "cryptography.hazmat.primitives.serialization.pkcs12"
    )
    from cryptography.hazmat.primitives.serialization import Encoding

    data, passphrase = built_p12
    key, cert, extra = cryptography_pkcs12.load_key_and_certificates(
        data, passphrase.encode()
    )
    assert key is not None and key.key_size == 2048
    from cryptography.x509.oid import NameOID

    assert cert is not None
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "admin"
    assert len(extra) == 2, "Intermediate + Root must travel with the leaf"
    assert cert.public_bytes(Encoding.DER) == device_profile["leafDer"]
    assert [c.public_bytes(Encoding.DER) for c in extra] == [
        device_profile["intermediateDer"],
        device_profile["rootDer"],
    ]
    assert key.public_key().public_numbers() == cert.public_key().public_numbers()
    with pytest.raises(ValueError):
        cryptography_pkcs12.load_key_and_certificates(data, b"123456")


def _der(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos : pos + n], "big")
        pos += n
    return tag, data[pos : pos + length], pos + length


def _der_children(body: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(body):
        tag, value, pos = _der(body, pos)
        out.append((tag, value))
    return out


def _der_oid(value: bytes) -> str:
    first = value[0]
    parts = [str(first // 40), str(first % 40)]
    acc = 0
    for byte in value[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(acc))
            acc = 0
    return ".".join(parts)


def _pkcs12_kdf_sha1(
    password: str, salt: bytes, kdf_id: int, iterations: int, n: int
) -> bytes:
    import hashlib

    u, v = 20, 64
    diversifier = bytes([kdf_id]) * v
    pw = password.encode("utf-16-be") + b"\x00\x00"

    def expand(x: bytes) -> bytes:
        if not x:
            return b""
        target = v * ((len(x) + v - 1) // v)
        return (x * (target // len(x) + 1))[:target]

    block = bytearray(expand(salt) + expand(pw))
    out = b""
    while len(out) < n:
        a = hashlib.sha1(diversifier + bytes(block)).digest()
        for _ in range(iterations - 1):
            a = hashlib.sha1(a).digest()
        out += a
        if len(out) >= n:
            break
        b_int = int.from_bytes((a * (v // u + 1))[:v], "big") + 1
        for j in range(0, len(block), v):
            chunk = int.from_bytes(block[j : j + v], "big") + b_int
            block[j : j + v] = (chunk & ((1 << (v * 8)) - 1)).to_bytes(v, "big")
    return out[:n]


def test_mac_is_verifiable_the_way_android_verifies_it(
    built_p12: tuple[bytes, str],
) -> None:
    import hmac

    data, passphrase = built_p12
    _, pfx_body, _ = _der(data)
    version, content_info, mac_data = _der_children(pfx_body)
    assert version == (0x02, b"\x03"), version
    ci_oid, ci_explicit = _der_children(content_info[1])
    assert _der_oid(ci_oid[1]) == "1.2.840.113549.1.7.1", "authSafe must be data"
    (auth_safe,) = _der_children(ci_explicit[1])
    assert auth_safe[0] == 0x04, "authSafe content must be an OCTET STRING"

    digest_info, salt, iterations = _der_children(mac_data[1])
    alg_id, mac_value = _der_children(digest_info[1])
    digest_oid = _der_oid(_der_children(alg_id[1])[0][1])
    assert digest_oid == SHA1_OID, f"Android verifies SHA-1 MACs only, got {digest_oid}"
    iteration_count = int.from_bytes(iterations[1], "big")
    assert iteration_count == EXPECTED_ITERATIONS
    assert len(salt[1]) == EXPECTED_SALT_BYTES

    key = _pkcs12_kdf_sha1(passphrase, salt[1], 3, iteration_count, 20)
    expected = hmac.new(key, auth_safe[1], "sha1").digest()
    assert hmac.compare_digest(expected, mac_value[1]), "MacData does not verify"

    wrong = _pkcs12_kdf_sha1("123456", salt[1], 3, iteration_count, 20)
    assert not hmac.compare_digest(
        hmac.new(wrong, auth_safe[1], "sha1").digest(), mac_value[1]
    )


def test_openssl_reports_the_android_compatible_profile(
    built_p12: tuple[bytes, str], tmp_path: Path
) -> None:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl CLI not available")
    data, passphrase = built_p12
    p12_path = tmp_path / "admin.p12"
    p12_path.write_bytes(data)
    info = subprocess.run(
        [
            openssl,
            "pkcs12",
            "-in",
            str(p12_path),
            "-info",
            "-noout",
            "-passin",
            f"pass:{passphrase}",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert info.returncode == 0, info.stderr
    text = info.stdout + info.stderr
    assert f"MAC: sha1, Iteration {EXPECTED_ITERATIONS}" in text, text
    assert (
        f"Shrouded Keybag: pbeWithSHA1And3-KeyTripleDES-CBC, Iteration {EXPECTED_ITERATIONS}"
        in text
    ), text
    assert "PBES2" not in text, text
    assert text.count("Certificate bag") == 3, text
    assert "RC2" not in text, text


def test_openssl_verifies_the_leaf_it_extracts(
    built_p12: tuple[bytes, str], device_profile: dict, tmp_path: Path
) -> None:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl CLI not available")
    data, passphrase = built_p12
    p12_path = tmp_path / "admin.p12"
    p12_path.write_bytes(data)
    root_path = tmp_path / "root.pem"
    root_path.write_text(device_profile["rootPem"], encoding="utf-8")
    inter_path = tmp_path / "intermediate.pem"
    inter_path.write_text(device_profile["intermediatePem"], encoding="utf-8")

    def run(*args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [openssl, *args], input=stdin, capture_output=True, timeout=60, check=False
        )

    leaf = run(
        "pkcs12",
        "-in",
        str(p12_path),
        "-nokeys",
        "-clcerts",
        "-passin",
        f"pass:{passphrase}",
    )
    assert leaf.returncode == 0, leaf.stderr.decode(errors="replace")
    leaf_der = run("x509", "-outform", "DER", stdin=leaf.stdout)
    assert leaf_der.returncode == 0, leaf_der.stderr.decode(errors="replace")
    assert leaf_der.stdout == device_profile["leafDer"], "leaf was re-encoded"

    verify = run(
        "verify",
        "-CAfile",
        str(root_path),
        "-untrusted",
        str(inter_path),
        stdin=leaf.stdout,
    )
    out = verify.stdout.decode(errors="replace") + verify.stderr.decode(
        errors="replace"
    )
    assert verify.returncode == 0 and ": OK" in out, out
