from __future__ import annotations

from types import SimpleNamespace

import pytest

from api.network.printing.airprint_txt import build_airprint_txt_records


def _target(name: str = "Brother HL-L2350DW"):
    return SimpleNamespace(device_name=name)


def _fake_config(*, stable: bool = False, note: str = ""):
    return SimpleNamespace(
        network=SimpleNamespace(AIRPRINT_UUID_STABLE=stable, AIRPRINT_NOTE=note)
    )


@pytest.fixture
def patch_config(monkeypatch):

    def _apply(tmp_path, *, stable=False, note=""):
        import api.core.config as cfg
        from api.network.printing import airprint_txt as mod

        monkeypatch.setattr(
            cfg, "get_config", lambda: _fake_config(stable=stable, note=note)
        )
        monkeypatch.setattr(mod, "_printer_uuid_path", lambda: tmp_path / "uuid")

    return _apply


def test_all_mandatory_keys_present(patch_config, tmp_path):
    patch_config(tmp_path)
    records = build_airprint_txt_records(target=_target(), ipp_port=8631)
    joined = "\n".join(records)
    for key in (
        "txtvers=1",
        "qtotal=1",
        "rp=ipp/print",
        "ty=",
        "product=",
        "pdl=",
        "URF=",
        "Color=",
        "Sides=",
        "Duplex=",
        "Copies=",
        "Collate=",
        "UUID=",
        "TLS=1.2",
        "kind=",
    ):
        assert key in joined, f"missing AirPrint TXT key {key!r}"


def test_adminurl_dropped(patch_config, tmp_path):
    patch_config(tmp_path)
    records = build_airprint_txt_records(target=_target(), ipp_port=8631)
    assert not any(r.startswith("adminurl=") for r in records)


def test_note_absent_by_default(patch_config, tmp_path):
    patch_config(tmp_path)
    records = build_airprint_txt_records(target=_target(), ipp_port=8631)
    assert not any(r.startswith("note=") for r in records)


def test_note_present_when_configured(patch_config, tmp_path):
    patch_config(tmp_path, note="Office printer")
    records = build_airprint_txt_records(target=_target(), ipp_port=8631)
    assert "note=Office printer" in records


def test_pdl_contains_image_urf(patch_config, tmp_path):
    patch_config(tmp_path)
    records = build_airprint_txt_records(target=_target(), ipp_port=8631)
    pdl = next(r for r in records if r.startswith("pdl="))
    assert "image/urf" in pdl
    assert "application/pdf" in pdl


def test_product_has_parentheses(patch_config, tmp_path):
    patch_config(tmp_path)
    records = build_airprint_txt_records(target=_target(), ipp_port=8631)
    product = next(r for r in records if r.startswith("product="))
    assert product.startswith("product=(")
    assert product.endswith(")")


def test_ty_mirrors_real_printer_name(patch_config, tmp_path):
    patch_config(tmp_path)
    records = build_airprint_txt_records(target=_target("Canon TR-150"), ipp_port=8631)
    ty = next(r for r in records if r.startswith("ty="))
    assert "Canon TR-150" in ty


def test_uuid_rotates_by_default(patch_config, tmp_path):
    patch_config(tmp_path, stable=False)
    first = build_airprint_txt_records(target=_target(), ipp_port=8631)
    second = build_airprint_txt_records(target=_target(), ipp_port=8631)
    u1 = next(r for r in first if r.startswith("UUID="))
    u2 = next(r for r in second if r.startswith("UUID="))
    assert u1 != u2


def test_uuid_persists_when_stable(patch_config, tmp_path):
    patch_config(tmp_path, stable=True)
    first = build_airprint_txt_records(target=_target(), ipp_port=8631)
    second = build_airprint_txt_records(target=_target(), ipp_port=8631)
    u1 = next(r for r in first if r.startswith("UUID="))
    u2 = next(r for r in second if r.startswith("UUID="))
    assert u1 == u2


def test_probe_overrides_replace_defaults(patch_config, tmp_path):
    patch_config(tmp_path)
    records = build_airprint_txt_records(
        target=_target(),
        ipp_port=8631,
        probe_overrides={"Color": "F", "Duplex": "T"},
    )
    assert "Color=F" in records
    assert "Duplex=T" in records


def test_port_record_matches_argument(patch_config, tmp_path):
    patch_config(tmp_path)
    records = build_airprint_txt_records(target=_target(), ipp_port=9100)
    assert "port=9100" in records


def test_txt_strings_are_bounded_in_octets(patch_config, tmp_path):
    patch_config(tmp_path, note="Drukarka w gabinecie, piętro drugie. " * 20)
    records = build_airprint_txt_records(
        target=_target("Żółta drukarka " * 40), ipp_port=8631
    )
    assert all(len(r.encode("utf-8")) <= 255 for r in records)
    ty = next(r for r in records if r.startswith("ty="))
    note = next(r for r in records if r.startswith("note="))
    assert ty.startswith("ty=GADNET-Printer (Żółta")
    assert note.startswith("note=Drukarka")
    ty.encode("utf-8").decode("utf-8")


def test_fit_utf8_never_splits_a_character():
    from api.network.printing.airprint_txt import fit_utf8

    assert fit_utf8("abc", 63) == "abc"
    cut = fit_utf8("ż" * 63, 63)
    assert cut == "ż" * 31 and len(cut.encode("utf-8")) == 62
