from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[3]


def test_mdm_profile_has_no_pkcs12_builders() -> None:
    import api.registration.mdm_profile as mdm

    for name in (
        "_create_pkcs12",
        "generate_ios_configuration_profile",
        "generate_android_certificate_bundle",
        "get_android_install_instructions",
        "get_ios_install_instructions",
    ):
        assert not hasattr(mdm, name), f"{name} is back in mdm_profile"
    assert hasattr(mdm, "generate_root_ca_profile")
    assert hasattr(mdm, "generate_scep_mobileconfig")


def test_mobile_profile_route_is_gone() -> None:
    from api.registration.certificate.mobile_routes import router

    paths = {getattr(r, "path", "") for r in router.routes}
    assert not any(p.endswith("profile.mobileconfig") for p in paths), paths


_ALLOWED = {Path("router/api/browser/member_cert.py")}


def test_no_python_module_serializes_pkcs12() -> None:
    offenders = [
        str(p.relative_to(_ROOT))
        for p in (_ROOT / "router/api").rglob("*.py")
        if "serialize_key_and_certificates(" in p.read_text(encoding="utf-8")
        and p.relative_to(_ROOT) not in _ALLOWED
    ]
    assert (
        not offenders
    ), "server-side PKCS#12 assembly reintroduced:\n  " + "\n  ".join(offenders)
