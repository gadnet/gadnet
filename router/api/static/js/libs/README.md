# Vendored browser cryptography

`forge.min.js` is node-forge 1.4.0 from the SHA-512 integrity-pinned npm archive
in `scripts/package-lock.json`, followed by the reviewed capability restriction
in `scripts/vendor/forge-capabilities.js`. Provenance, upstream SHA-256 and the
final bundle SHA-256 are recorded in `forge.metadata.json`.

Regenerate with `python scripts/vendor_forge.py`; verify without network access
with `python scripts/vendor_forge.py --check`. Do not replace the bundle directly
from a CDN: that would remove the capability restriction. Regeneration refuses
an archive whose npm integrity differs from the lock.

GADNET uses Forge for encrypted PKCS#12 assembly only. RSA signature and
certificate-chain verification are deliberately disabled while upstream
CVE-2026-85393 remains unresolved. Actual TLS and certificate authentication use
the browser/backend cryptography, not this library. The scoped assessment in
`audit-reports/waivers/cve-waivers.json` expires on 2026-11-20 and is conditional
on the integrity gate and real-bundle regression tests.

The tests exercise every public-key factory, including exponent-3 keys, and
independently open the exported PKCS#12 files with Python cryptography/OpenSSL.
The PWA SBOM includes node-forge through the npm lock; the vulnerability remains
disclosed with the restriction justification rather than omitted from inventory.

License: BSD-3-Clause (the project's selected node-forge license).
