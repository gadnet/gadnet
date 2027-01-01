#!/usr/bin/env python3

from html import escape

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from ..auth.dependencies import require_roles
from ..auth.models import User

docs_router = APIRouter(tags=["Documentation"], include_in_schema=False)

SWAGGER_UI_VERSION = "5.33.0"
_SWAGGER_BASE = "/static/vendor/swagger-ui"


def render_swagger_ui_html(title: str, openapi_url: str) -> str:
    v = SWAGGER_UI_VERSION
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{escape(title)}</title>\n"
        '<link rel="icon" href="/static/favicon.ico">\n'
        f'<link rel="stylesheet" href="{_SWAGGER_BASE}/swagger-ui.css?v={v}">\n'
        "</head>\n<body>\n"
        f'<div id="swagger-ui" data-openapi-url="{escape(openapi_url)}"></div>\n'
        f'<script src="{_SWAGGER_BASE}/swagger-ui-bundle.js?v={v}"></script>\n'
        f'<script src="/static/js/swagger-init.js?v={v}"></script>\n'
        "</body>\n</html>\n"
    )


@docs_router.get(
    "/openapi.json",
    status_code=status.HTTP_200_OK,
    summary="Serve OpenAPI schema (admin only)",
)
async def get_openapi_schema(
    request: Request,
    _current_user: User = Depends(require_roles(["admin"])),
):
    return JSONResponse(content=request.app.openapi())


@docs_router.get(
    "/docs", status_code=status.HTTP_200_OK, summary="Serve Swagger UI (admin only)"
)
async def get_docs(
    request: Request,
    _current_user: User = Depends(require_roles(["admin"])),
):
    return HTMLResponse(
        render_swagger_ui_html(
            title=f"{request.app.title} - Swagger UI",
            openapi_url="/openapi.json",
        )
    )


@docs_router.get(
    "/redoc",
    status_code=status.HTTP_307_TEMPORARY_REDIRECT,
    summary="Redirect to Swagger UI (admin only)",
)
async def get_redoc(
    _current_user: User = Depends(require_roles(["admin"])),
):
    return RedirectResponse(url="/docs", status_code=status.HTTP_307_TEMPORARY_REDIRECT)
