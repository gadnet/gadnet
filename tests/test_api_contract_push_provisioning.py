from __future__ import annotations


def _dependant_calls(route):
    calls = []
    stack = [route.dependant]
    while stack:
        dep = stack.pop()
        if dep.call is not None:
            calls.append(dep.call)
        stack.extend(dep.dependencies)
    return calls


def _route_by_path(router, path):
    for r in router.routes:
        rp = getattr(r, "path", None)
        if rp == path or (rp and rp.endswith(path)):
            return r
    raise AssertionError(f"route {path} not found")


def test_subscribe_guest_is_stage2_gated():
    from api.routes.webpush import _require_admin_configured, webpush_router

    route = _route_by_path(webpush_router, "/subscribe-guest")
    assert _require_admin_configured in _dependant_calls(route), (
        "/subscribe-guest is no longer gated behind _require_admin_configured "
        "— COMMS-HIGH-01 regression (unauthenticated pre-admin write)."
    )


def test_push_protection_routes_have_response_models():
    from api.admin.routes.push_protection import push_protection_router

    state_changing = {
        "/push-protection/rules/{rule_id}",
        "/push-protection/subscriptions",
        "/push-protection/subscriptions/{sub_id}",
        "/push-protection/test-notification",
    }
    seen = set()
    for r in push_protection_router.routes:
        path = getattr(r, "path", None)
        if path in state_changing:
            seen.add(path)
            assert (
                getattr(r, "response_model", None) is not None
            ), f"{path} has no response_model (API-HIGH-01 raw-dict regression)"
    assert seen == state_changing


def test_provisioning_request_certificate_has_response_model():
    from api.routes.provisioning import CertificateResponse, router

    route = _route_by_path(router, "/api/v1/provisioning/request-certificate")
    assert route.response_model is CertificateResponse


def test_openapi_contracts_are_complete_on_each_documented_listener():
    from api.app_factory import create_app
    from api.browser.listener import create_browser_api_app
    from api.browser.remote_connector import remote_app
    from api.network.captive_portal.http_app import http_captive_app

    main = create_app().openapi()
    login = main["paths"]["/auth/login"]["get"]["responses"]["200"]["content"]
    assert login["text/html"]["schema"] == {"type": "string"}
    assert login["application/json"]["schema"]["$ref"].endswith(
        "/AuthLoginOptionsResponse"
    )

    for schema in (
        main,
        create_browser_api_app().openapi(),
        remote_app().openapi(),
        http_captive_app.openapi(),
    ):
        identifiers = set()
        for path, methods in schema["paths"].items():
            for method, operation in methods.items():
                key = f"{method.upper()} {path}"
                identifier = operation["operationId"]
                assert identifier not in identifiers, key
                identifiers.add(identifier)
                assert operation.get("description"), key
                assert operation.get("tags"), key
                for code, response in operation["responses"].items():
                    content = response.get("content", {})
                    if code.startswith("2") and "application/json" in content:
                        assert content["application/json"].get("schema"), key
