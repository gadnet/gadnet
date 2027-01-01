from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse

from api.core.config import (
    _get_system_value,
    get_config,
    get_webpush_page_path,
    legacy_router_hostname,
    router_hostname,
)

from ...onboarding.hosting import (
    ONBOARDING_PREFIX,
    is_onboarding_host,
    onboarding_host,
    onboarding_https_url,
)
from ..logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)


def _get_db():
    from api.core.database import db

    return db


def _build_allowed_hosts() -> list[str]:
    hostname = router_hostname()
    base = hostname.split(".")[0]
    setup_ip = _get_system_value("SETUP_AP_IP", "192.168.100.1")
    router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")

    domains: list[str] = []
    for candidate in (base, hostname, legacy_router_hostname(), f"{base}.local"):
        if not candidate:
            continue
        if candidate not in domains:
            domains.append(candidate)

    hosts = [
        f"www.{base}",
        f"www.{hostname}",
        onboarding_host(),
        f"{onboarding_host().split('.', 1)[0]}.{base}",
        f"admin-pq.{base}",
    ]
    for domain in domains:
        hosts += [
            domain,
            f"admin.{domain}",
            f"pki.{domain}",
            f"setup.{domain}",
            f"user.{domain}",
        ]

    return hosts + [
        "localhost",
        "127.0.0.1",
        router_ip,
        setup_ip,
        "testserver",
        "captive.apple.com",
        "www.apple.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients3.google.com",
        "www.msftconnecttest.com",
        "www.msftncsi.com",
        "detectportal.firefox.com",
    ]


class DomainRoutingMiddleware:

    ALLOWED_HOSTS = _build_allowed_hosts()

    LEGACY_HOST_PASSTHROUGH = (
        "/.well-known/",
        "/pki/",
        "/ca.",
        "/crl",
        "/pq-ocsp",
        "/browser/",
        "/internal/",
    )
    LEGACY_HOST_AUTH_HEADERS = ("authorization", "proxy-authorization", "dpop")

    @staticmethod
    def _bare_hosts() -> set[str]:
        hostname = router_hostname()
        names = {hostname, f"www.{hostname}", "gadnet.local", "www.gadnet"}
        legacy = legacy_router_hostname()
        if legacy:
            names |= {legacy, f"www.{legacy}"}
        return names

    @classmethod
    def _legacy_host_redirect(
        cls, request: Request, host: str
    ) -> RedirectResponse | None:
        legacy = legacy_router_hostname()
        if not legacy:
            return None
        name, sep, port = host.partition(":")
        if name == legacy:
            label = ""
        elif name.endswith(f".{legacy}"):
            label = name[: -len(legacy) - 1]
            if "." in label:
                return None
        else:
            return None
        if request.url.path.startswith(cls.LEGACY_HOST_PASSTHROUGH):
            return None
        if any(h in request.headers for h in cls.LEGACY_HOST_AUTH_HEADERS):
            return None
        new_host = f"{label}.{router_hostname()}" if label else router_hostname()
        if sep:
            new_host = f"{new_host}:{port}"
        target = request.url.replace(netloc=new_host)
        return RedirectResponse(url=str(target), status_code=308)

    BARE_ADMIN_PASSTHROUGH = ("/admin/emergency-recovery",)

    @classmethod
    def _bare_admin_redirect(
        cls, request: Request, host: str
    ) -> RedirectResponse | None:
        from ...core.admin_state import household_surface_active

        path = request.url.path
        if not (path == "/admin" or path.startswith("/admin/")):
            return None
        if path.startswith(cls.BARE_ADMIN_PASSTHROUGH):
            return None
        if not household_surface_active():
            return None
        _name, sep, port = host.partition(":")
        new_host = f"admin.{router_hostname()}"
        if sep:
            new_host = f"{new_host}:{port}"
        target = request.url.replace(scheme="https", netloc=new_host)
        return RedirectResponse(url=str(target), status_code=308)

    WEBPUSH_PAGE_PATH = get_webpush_page_path()

    async def __call__(self, request: Request, call_next):
        db = _get_db()
        host = request.headers.get("host", "").lower()

        if not self._is_host_allowed(host):
            get_module_logger(__name__).warning(
                f"SECURITY: Invalid host header rejected: {host}"
            )
            return JSONResponse(
                status_code=400, content={"error": "Invalid host header"}
            )

        legacy_redirect = self._legacy_host_redirect(request, host)
        if legacy_redirect is not None:
            return legacy_redirect

        if is_onboarding_host(host):
            from ...core.admin_state import household_surface_active

            if not household_surface_active():
                portal_host = host.split(":", 1)[0]
                return RedirectResponse(
                    url=f"http://{portal_host}/captive-portal/portal", status_code=302
                )
            target = request.url.path or "/"
            if target.startswith(ONBOARDING_PREFIX):
                target = target[len(ONBOARDING_PREFIX) :] or "/"
            if request.url.query:
                target = f"{target}?{request.url.query}"
            return RedirectResponse(url=onboarding_https_url(target), status_code=308)
        if host.startswith("setup."):
            response = await self._handle_setup_routing(request, call_next)
            if response:
                return response
        elif host.startswith(("admin.", "admin-pq.")):
            response = await self._handle_admin_routing(request, call_next)
            if response:
                return response
        elif host.startswith("user."):
            if request.url.path in ("/", ""):
                return RedirectResponse(url=self.WEBPUSH_PAGE_PATH, status_code=302)
        elif host.split(":", 1)[0] in self._bare_hosts() or host.startswith(
            _get_system_value("ROUTER_IP", "192.168.1.1")
        ):
            bare_admin = self._bare_admin_redirect(request, host)
            if bare_admin is not None:
                return bare_admin
            if self._is_private_ip(host) and request.url.path in ("/", ""):
                try:
                    from ...core.admin_state import (
                        ADMIN_CONFIGURED_KEY,
                        admin_flag_configured,
                    )

                    admin_configured = await db.get(ADMIN_CONFIGURED_KEY)
                    if not admin_flag_configured(admin_configured):
                        return RedirectResponse(
                            url="/captive-portal/portal", status_code=302
                        )
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )
            await self._handle_main_dashboard_routing(request)

        return await call_next(request)

    async def _handle_setup_routing(self, request: Request, call_next):
        path = request.url.path

        if path == "/" or path == "":
            try:
                from ...core.admin_state import household_surface_active

                if household_surface_active():
                    hostname = router_hostname()
                    port = _get_system_value("GADNET_PORT", "8443")
                    return RedirectResponse(
                        url=f"https://admin.{hostname}:{port}/admin/",
                        status_code=302,
                    )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            portal_host = request.headers.get("host", "192.168.100.1").split(":")[0]
            return RedirectResponse(
                url=f"http://{portal_host}/captive-portal/portal", status_code=302
            )

        return None

    async def _handle_admin_routing(self, request: Request, call_next):
        from ...core.admin_state import household_surface_active

        if not household_surface_active():
            hostname = router_hostname()
            base = hostname
            port = _get_system_value("GADNET_PORT", "8443")
            return JSONResponse(
                status_code=410,
                content={
                    "error_code": "GAD-STAGE-0001-410GONE",
                    "message": (
                        "Admin panel is not yet available — the router must "
                        "complete first-boot setup and reboot before "
                        f"admin.{hostname} responds. Use the setup wizard."
                    ),
                    "setup_url": f"https://setup.{base}:{port}/",
                },
            )

        if request.url.scheme != "https" and not get_config().debug_mode:
            admin_url = request.url.replace(scheme="https")
            return RedirectResponse(url=str(admin_url), status_code=308)

        if request.url.path == "/" or request.url.path == "/admin":
            request.scope["path"] = "/admin/"

        return None

    async def _handle_main_dashboard_routing(self, request: Request):
        if request.url.path == "/":
            request.scope["path"] = "/dashboard/"

    def _is_host_allowed(self, host: str) -> bool:
        host_without_port = host.split(":", maxsplit=1)[0] if ":" in host else host

        try:
            from api.network.wireless.setup_ap import setup_ap_manager

            if (
                setup_ap_manager.ap_info
                and setup_ap_manager.ap_info.status.value == "running"
            ):
                return True
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        if host_without_port in self.ALLOWED_HOSTS:
            return True

        if self._is_private_ip(host_without_port):
            return True

        for allowed in self.ALLOWED_HOSTS:
            if host_without_port.endswith("." + allowed):
                return True

        return False

    def _is_private_ip(self, host: str) -> bool:
        import re

        patterns = [
            r"^192\.168\.\d{1,3}\.\d{1,3}$",
            r"^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$",
            r"^172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$",
        ]

        for pattern in patterns:
            if re.match(pattern, host):
                return True

        return False
