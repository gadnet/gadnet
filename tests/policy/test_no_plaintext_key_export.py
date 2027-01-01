from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_JS = _ROOT / "router/api" / "static" / "js"
_EXPORTER = _JS / "core" / "p12-export.js"

_SKIP_DIRS = {"libs", "mock", "vendor"}


def _app_scripts() -> list[Path]:
    return [
        p
        for p in _JS.rglob("*.js")
        if not any(part in _SKIP_DIRS for part in p.relative_to(_JS).parts)
    ]


def test_only_the_shared_builder_calls_forge_pkcs12() -> None:
    offenders = [
        str(p.relative_to(_ROOT))
        for p in _app_scripts()
        if p != _EXPORTER and "toPkcs12Asn1(" in p.read_text(encoding="utf-8")
    ]
    assert not offenders, (
        "build PKCS#12 through GadnetP12Export.buildPkcs12 so every file "
        "carries the same profile:\n  " + "\n  ".join(offenders)
    )


def test_shared_builder_profile() -> None:
    text = _EXPORTER.read_text(encoding="utf-8")
    p12_block = text[
        text.index("function buildPkcs12") : text.index("function buildEncryptedPem")
    ]
    assert "algorithm: '3des'" in p12_block
    assert "prfAlgorithm" not in p12_block
    assert "algorithm: 'aes256'" not in p12_block
    code = re.sub(
        r"/\*.*?\*/", "", text, flags=re.DOTALL
    )
    code = "\n".join(line.split("//", 1)[0] for line in code.splitlines())
    assert "toPkcs12Asn1(" not in code, "PFX must be assembled here, not by forge"
    assert "certificateFromPem(" not in code, "certificates must stay raw DER"
    assert "certificateToAsn1(" not in code, "certificates must stay raw DER"
    assert "forge.util.decode64(" in code, "PEM -> DER without parsing"
    assert (
        "_appendMacData(" in text
    ), "forge's built-in MAC is SHA-1 x 2048; build MacData here"
    assert "forge.pkcs12.generateKey(" in text, "PKCS#12 KDF for the hand-built MAC"
    assert "params.macAlgorithm || 'sha1'" in text, "MAC must default to sha1"
    assert re.search(r"const PBKDF2_ITERATIONS = (\d+);", text)
    iterations = int(re.search(r"const PBKDF2_ITERATIONS = (\d+);", text).group(1))
    assert iterations >= 10000, "NIST SP 800-132 floor with headroom"
    assert (
        "certs:" not in text
    ), "forge has no `certs` option - chain is the 2nd argument"


def test_no_plaintext_private_key_reaches_a_download() -> None:
    offenders = []
    for path in _app_scripts():
        text = path.read_text(encoding="utf-8")
        if "downloadPemFiles" in text or "getPlatformConversionInstructions" in text:
            offenders.append(
                f"{path.relative_to(_ROOT)}: plaintext PEM download helper"
            )
        if re.search(r"new Blob\(\s*\[\s*(privateKeyPem|combinedPem)", text):
            offenders.append(f"{path.relative_to(_ROOT)}: Blob built from the raw key")
        if path != _EXPORTER and "openssl pkcs12 -export" in text:
            offenders.append(
                f"{path.relative_to(_ROOT)}: asks the user to convert a plaintext key"
            )
    assert not offenders, "\n  ".join(offenders)


def test_encrypted_pem_fallback_never_emits_a_plain_key() -> None:
    text = _EXPORTER.read_text(encoding="utf-8")
    assert "encryptedPrivateKeyToPem" in text
    assert (
        "'-----BEGIN PRIVATE KEY-----" not in text
    ), "the helper must not assemble a plain PEM"
