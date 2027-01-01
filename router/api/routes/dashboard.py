from fastapi import APIRouter, status
from fastapi.responses import HTMLResponse, Response

from api.infrastructure.errors.responses import media_response

from ..i18n import get_current_language

dashboard_router = APIRouter(tags=["dashboard"])


@dashboard_router.get(
    "/dashboard/",
    status_code=status.HTTP_200_OK,
    summary="Main dashboard for gadnet domain",
    response_class=Response,
    responses={200: media_response("Dashboard landing page.", text=("text/html",))},
)
async def dashboard():
    lang = get_current_language()
    dashboard_html = """
<!DOCTYPE html>
<html lang="@@LANG@@">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GADNET</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
        }
        .logo-container {
            text-align: center;
        }
        .logo-container img {
            max-width: 400px;
            width: 90vw;
            height: auto;
        }
    </style>
</head>
<body>
    <div class="logo-container">
        <img src="/static/images/gadnet-logo.png" alt="GADNET">
    </div>
</body>
</html>
    """
    return HTMLResponse(content=dashboard_html.replace("@@LANG@@", lang))


