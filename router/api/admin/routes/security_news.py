from fastapi import APIRouter, Depends, HTTPException, Query, Response

from api.admin.models.responses import (
    SecurityNewsFeedResponse,
    SecurityNewsSourcesResponse,
)

from ...auth import User, require_admin
from ..security_news import NewsError, security_news_service, source_catalog

security_news_router = APIRouter(
    tags=["Security News"], dependencies=[Depends(require_admin)]
)


@security_news_router.get(
    "/security-news/sources",
    responses={200: {"model": SecurityNewsSourcesResponse}},
)
async def news_sources(response: Response, current_user: User = Depends(require_admin)):
    response.headers["Cache-Control"] = "private, no-store"
    return {"packages": source_catalog(), "owner": current_user.uuid}


@security_news_router.get(
    "/security-news/feed",
    responses={200: {"model": SecurityNewsFeedResponse}},
)
async def news_feed(
    response: Response,
    url: str = Query(..., min_length=1, max_length=2048),
    current_user: User = Depends(require_admin),
):
    response.headers["Cache-Control"] = "private, no-store"
    try:
        return await security_news_service.get(url, current_user.uuid)
    except NewsError as error:
        code = str(error)
        status = (
            429
            if code in ("busy", "rate_limited")
            else 400 if code == "invalid_url" else 502
        )
        raise HTTPException(status_code=status, detail={"code": code}) from None
