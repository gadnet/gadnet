#!/usr/bin/env python3

import os

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
API_DIR = os.path.join(BASE_DIR, "router/api")
TEMPLATES_DIR = os.path.join(API_DIR, "templates")
STATIC_DIR = os.path.join(API_DIR, "static")

app = FastAPI(title="GADNET UI Test Server")

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

templates = Jinja2Templates(directory=TEMPLATES_DIR)


def get_context(request: Request, title: str, page: str):
    return {
        "request": request,
        "title": title,
        "current_page": page,
        "breadcrumb": title,
        "csrf_token": "dummy-token",
        "csp_nonce": "dummy-nonce",
        "debug_mode": True,
        "version": "1.0.0",
        "asset_version": "1.0.0",
        "current_year": "2026",
    }


@app.get("/")
async def root():
    return RedirectResponse(url="/admin/active-sessions")


@app.get("/admin/active-sessions")
async def active_sessions(request: Request):
    context = get_context(request, "Active Sessions", "sessions")
    return templates.TemplateResponse(
        request=request, name="active_sessions.html", context=context
    )


@app.get("/admin/dashboard")
async def dashboard(request: Request):
    context = get_context(request, "Dashboard", "dashboard")
    return templates.TemplateResponse(
        request=request, name="admin_dashboard.html", context=context
    )


@app.get("/admin/session-policies")
async def session_policies(request: Request):
    context = get_context(request, "Session Policies", "policies")
    return templates.TemplateResponse(
        request=request, name="session_policy_manager.html", context=context
    )


@app.get("/admin/zones")
async def zones(request: Request):
    context = get_context(request, "Network Zones", "zones")
    return templates.TemplateResponse(
        request=request, name="zone_manager.html", context=context
    )


@app.get("/admin/network-map")
async def network_map(request: Request):
    context = get_context(request, "Network Map", "network-map")
    return templates.TemplateResponse(
        request=request, name="network_map.html", context=context
    )


@app.get("/admin/credentials")
async def credentials(request: Request):
    context = get_context(request, "Credentials", "credentials")
    return templates.TemplateResponse(
        request=request, name="credentials.html", context=context
    )


if __name__ == "__main__":
    print("Starting UI Test Server...")
    print("Access the UI at http://127.0.0.1:8000/admin/active-sessions")
    uvicorn.run(app, host="127.0.0.1", port=8000)
