from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "router/api/templates/admin_certificates.html"
DOMAINS_JS = REPO / "router/api/static/js/admin-certificates/domains.js"


def test_dialog_has_pq_fields_and_copy_buttons() -> None:
    html = TEMPLATE.read_text(encoding="utf-8")
    for element_id in (
        "local-key-pq-block",
        "local-key-pq-cert",
        "local-key-pq-private",
        "local-key-copy-pq-cert",
        "local-key-copy-pq-key",
    ):
        assert f'id="{element_id}"' in html, element_id
    assert re.search(r'id="local-key-pq-block"\s+hidden', html)
    assert "private key(s)" in html


def test_js_fills_wipes_and_toggles_the_pq_block() -> None:
    js = DOMAINS_JS.read_text(encoding="utf-8")
    fn = js[
        js.index("function showKeyDialog(") : js.index("function showCertOnlyDialog(")
    ]
    assert "payload.pq_key_pem" in fn
    assert "payload.pq_cert_pem" in fn
    assert "pqBlock.hidden = !hasPq" in fn
    close_body = fn[fn.index("closeBtn.onclick") : fn.index("dlg.close()")]
    assert "clearKeyFields()" in close_body
    wipe = fn[fn.index("function clearKeyFields()") : fn.index("dlg.onclose")]
    assert "pqKey.value = ''" in wipe
    assert "pqCert.value = ''" in wipe
