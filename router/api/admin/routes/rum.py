#!/usr/bin/env python3

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field

from ...auth import User, get_current_user_from_request
from ...auth.dependencies import require_admin
from ...infrastructure.errors import AUTH_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...monitoring.metrics import client_perf_seconds
from ..models.responses import RUMIngestResponse
from ._common import standard_response

_ALLOWED_METRICS = frozenset(
    {
        "time_to_first_byte",
        "time_to_data_ready",
        "time_to_interactive",
        "time_to_first_paint",
        "time_to_dom_ready",
        "time_to_tab_load",
    }
)

_MAX_MARKS_PER_REQUEST = 50

_MAX_RECORDED_MS = 60_000.0

logger = get_module_logger(__name__)

rum_router = APIRouter(
    tags=["RUM"],
    dependencies=[Depends(require_admin)],
)


class _Mark(BaseModel):
    name: str = Field(..., max_length=64)
    ms: float = Field(..., ge=0.0)
    page: str = Field(default="<unknown>", max_length=128)


class _RUMPayload(BaseModel):
    marks: list[_Mark] = Field(default_factory=list, max_length=_MAX_MARKS_PER_REQUEST)


@rum_router.post(
    "/rum",
    response_model=RUMIngestResponse,
    responses=AUTH_RESPONSES,
    summary="Ingest client-side performance marks",
    status_code=status.HTTP_201_CREATED,
)
async def ingest_rum(
    payload: _RUMPayload,
    current_user: User = Depends(get_current_user_from_request),
) -> dict:
    accepted = 0
    for mark in payload.marks:
        if mark.name not in _ALLOWED_METRICS:
            continue
        if mark.ms > _MAX_RECORDED_MS:
            continue
        client_perf_seconds.labels(
            metric=mark.name,
            page=_normalise_page(mark.page),
        ).observe(mark.ms / 1000.0)
        accepted += 1

    return standard_response(message="ok", accepted=accepted)


def _normalise_page(raw: str) -> str:
    base = raw.split("?", 1)[0].split("#", 1)[0]
    if not base:
        return "<unknown>"
    parts: list[str] = []
    for segment in base.split("/"):
        if not segment:
            parts.append(segment)
            continue
        if segment.isdigit() or _looks_like_id(segment):
            parts.append("{id}")
        else:
            parts.append(segment)
    return "/".join(parts) or "/"


_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _looks_like_id(segment: str) -> bool:
    if len(segment) < 16:
        return False
    if all(c in _HEX_CHARS or c == "-" for c in segment):
        return True
    return False
