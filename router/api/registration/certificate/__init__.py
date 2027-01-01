#!/usr/bin/env python3

from urllib.parse import quote

from fastapi import APIRouter, Query, Request
from fastapi.responses import RedirectResponse, Response

from ...core.redirects import safe_local_path
from .core_routes import router as core_router
from .mobile_routes import router as mobile_router
from .network_routes import router as network_router
from .tpm_routes import router as tpm_router
from .verification_routes import router as verification_router
from .webauthn_routes import router as webauthn_router

certificate_setup_router = APIRouter(
    prefix="/registration/certificate", tags=["registration-certificate"]
)


@certificate_setup_router.get(
    "",
    response_class=Response,
    responses={303: {"description": "Redirect to certificate setup."}},
    status_code=303,
)
async def certificate_root_redirect(request: Request, redirect: str = Query(None)):
    url = "/registration/certificate/setup"
    target = safe_local_path(redirect)
    if target:
        url += f"?redirect={quote(target, safe='/')}"
    return RedirectResponse(url=url, status_code=303)


certificate_setup_router.include_router(core_router)
certificate_setup_router.include_router(verification_router)
certificate_setup_router.include_router(mobile_router)
certificate_setup_router.include_router(webauthn_router)
certificate_setup_router.include_router(network_router)
certificate_setup_router.include_router(tpm_router)


__all__ = [
    "certificate_setup_router",
]
