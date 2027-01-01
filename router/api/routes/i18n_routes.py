from __future__ import annotations

from typing import Any

from fastapi import APIRouter, status
from pydantic import BaseModel, Field

from ..i18n import (
    DEFAULT_LANGUAGE,
    get_available_languages,
    get_current_language,
)
from ..infrastructure.errors.responses import PUBLIC_RESPONSES

router = APIRouter(prefix="/api/i18n", tags=["i18n"])


class LanguageInfo(BaseModel):

    current_language: str
    available_languages: list[str]


class LanguageListResponse(BaseModel):

    success: bool = True
    languages: list[dict[str, Any]] = Field(
        description="List of language descriptors with code/name/native_name/is_default."
    )
    current: str = Field(description="The router-wide UI language (UI_LANGUAGE).")


@router.get(
    "/languages",
    response_model=LanguageListResponse,
    responses=PUBLIC_RESPONSES,
    summary="List supported UI languages",
    status_code=status.HTTP_200_OK,
)
async def get_languages() -> LanguageListResponse:
    languages = [
        {
            "code": "en",
            "name": "English",
            "native_name": "English",
            "is_default": DEFAULT_LANGUAGE == "en",
        },
        {
            "code": "pl",
            "name": "Polish",
            "native_name": "Polski",
            "is_default": DEFAULT_LANGUAGE == "pl",
        },
    ]

    return LanguageListResponse(
        languages=languages,
        current=get_current_language(),
    )


@router.get(
    "/current",
    response_model=LanguageInfo,
    responses=PUBLIC_RESPONSES,
    summary="Get the router-wide UI language",
    status_code=status.HTTP_200_OK,
)
async def get_current_language_info() -> LanguageInfo:
    return LanguageInfo(
        current_language=get_current_language(),
        available_languages=get_available_languages(),
    )
