import json
import shutil
import subprocess
from pathlib import Path

import pytest
from scripts import vendor_forge

ROOT = Path(__file__).resolve().parents[2]


def test_vendored_distribution_and_restriction_match_reviewed_hashes():
    vendor_forge.verify(ROOT)


def test_modified_or_unrestricted_bundle_is_rejected(tmp_path):
    for relative in (
        "router/api/static/js/libs/forge.min.js",
        "router/api/static/js/libs/forge.metadata.json",
        "scripts/vendor/forge-capabilities.js",
        "scripts/package-lock.json",
    ):
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, destination)
    vendor_forge.verify(tmp_path)
    bundle = tmp_path / "router/api/static/js/libs/forge.min.js"
    bundle.write_bytes(bundle.read_bytes() + b"\n// modified")
    with pytest.raises(ValueError):
        vendor_forge.verify(tmp_path)


@pytest.mark.skipif(shutil.which("node") is None, reason="node required")
def test_rsa_verification_is_unavailable_through_all_public_key_factories():
    code = r"""
const fs = require('fs');
const vm = require('vm');
const crypto = require('crypto');
const navigator = {appName: "Netscape", userAgent: "Mozilla/5.0"};
const context = {crypto: crypto.webcrypto, navigator, console, setTimeout, clearTimeout};
context.window = context;
context.self = context;
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), context);
const f = context.forge;
const pair = crypto.generateKeyPairSync('rsa', {modulusLength: 1024, publicExponent: 3});
const pem = pair.publicKey.export({type:'spki', format:'pem'});
const first = f.pki.publicKeyFromPem(pem);
const keys = [first, f.pki.rsa.setPublicKey(first.n, first.e),
    f.rsa.setPublicKey(first.n, first.e), f.pki.setRsaPublicKey(first.n, first.e),
    f.pki.publicKeyFromAsn1(f.pki.publicKeyToAsn1(first))];
for (const key of keys) {
    let refused = false;
    try { key.verify('digest', 'signature'); }
    catch (e) { refused = /verification is disabled/.test(e.message); }
    if (!refused) throw Error('unsafe signature verifier is reachable');
    const descriptor = Object.getOwnPropertyDescriptor(key, 'verify');
    if (descriptor.writable || descriptor.configurable) throw Error('restriction is replaceable');
}
let refused = false;
try { f.pki.verifyCertificateChain([], []); }
catch (e) { refused = /verification is disabled/.test(e.message); }
if (!refused) throw Error('certificate verification is exposed');
console.log(JSON.stringify({factoriesChecked: keys.length, chainVerificationRefused: refused}));
"""
    result = subprocess.run(
        ["node", "-e", code, str(ROOT / "router/api/static/js/libs/forge.min.js")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "factoriesChecked": 5,
        "chainVerificationRefused": True,
    }
