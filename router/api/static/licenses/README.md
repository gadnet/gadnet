# Third-party notices

Everything the router's web UI needs is served from the router itself; no page
loads fonts, scripts, styles or images from a third-party origin
(`tests/unit/static/test_no_third_party_assets.py`). The vendored components and
their licenses:

| Component | Files | License | License text |
|---|---|---|---|
| JetBrains Mono | `/static/fonts/JetBrainsMono-*.woff2` | SIL OFL 1.1 | `/static/fonts/OFL.txt` |
| Swagger UI (`swagger-ui-dist` 5.33.0, pinned in `scripts/package.json`) | `/static/vendor/swagger-ui/` | Apache-2.0 | `/static/vendor/swagger-ui/LICENSE`, `NOTICE` |
| node-forge 1.5.0 with GADNET signature-verification restriction (provenance: `js/libs/forge.metadata.json`) | `/static/js/libs/forge.min.js` | BSD-3-Clause (or GPL-2.0) | `node-forge-LICENSE.txt` |
| QRCode.js (davidshimjs) | `/static/js/qrcode.min.js` | MIT | `qrcodejs-LICENSE.txt` |
| jsQR 1.4.0 (cozmo; `dist/jsQR.js` of the npm package `jsqr`, unmodified) | `/static/js/jsqr.js` | Apache-2.0 | `jsqr-LICENSE.txt` |
| Lucide icons (SVG paths) | `/static/js/lucide-icons.js`, `/static/images/icons/` | ISC (portions MIT, Feather) | `lucide-LICENSE.txt` |
