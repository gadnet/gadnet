import re
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from api.core.config import get_faq_page_path, get_webpush_page_path
from api.core.exceptions import HTTPNotFoundError
from api.i18n import DEFAULT_LANGUAGE, get_current_language
from api.infrastructure.logging.logger_factory import get_module_logger
from api.project_paths import PROJECT_ROOT
from api.startup.router_config import _get_error_templates

logger = get_module_logger(__name__)

faq_router = APIRouter(tags=["faq"])

FAQ_PAGE_PATH = get_faq_page_path()

_FAQ_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

_SEVERITIES = ("info", "warning", "critical")
_DEFAULT_SEVERITY = "info"

_MARKDOWN_EXTENSIONS = ["meta", "tables", "fenced_code", "toc", "sane_lists"]

_RULE_PREFIX = "push_protection_rule:"


def _faq_root() -> Path:
    from api.core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        return (PROJECT_ROOT / "docs" / "faq").resolve()
    return Path("/opt/gadnet/docs/faq").resolve()


def _language_dirs() -> list[str]:
    lang = get_current_language()
    if lang and lang != DEFAULT_LANGUAGE:
        return [lang, DEFAULT_LANGUAGE]
    return [DEFAULT_LANGUAGE]


def _topic_file(slug: str) -> Path | None:
    if not _FAQ_SLUG_RE.match(slug):
        return None

    root = _faq_root()
    for lang in _language_dirs():
        candidate = (root / lang / f"{slug}.md").resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        if candidate.is_file():
            return candidate
    return None


def _render_markdown(text: str) -> tuple[str, dict[str, list[str]]]:
    import markdown as _markdown

    md = _markdown.Markdown(extensions=_MARKDOWN_EXTENSIONS, output_format="html5")
    html = md.convert(text)
    meta: dict[str, list[str]] = getattr(md, "Meta", {}) or {}
    return html, meta


def _meta_value(meta: dict[str, list[str]], key: str) -> str:
    values = meta.get(key) or []
    return values[0].strip() if values else ""


def _topic_summary(slug: str) -> dict[str, str] | None:
    path = _topic_file(slug)
    if path is None:
        return None
    try:
        _html, meta = _render_markdown(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("FAQ topic %s unreadable: %s", slug, exc)
        return None

    severity = _meta_value(meta, "severity").lower()
    return {
        "slug": slug,
        "title": _meta_value(meta, "title") or slug.replace("-", " ").capitalize(),
        "summary": _meta_value(meta, "summary"),
        "severity": severity if severity in _SEVERITIES else _DEFAULT_SEVERITY,
    }


def available_topics() -> list[str]:
    root = _faq_root()
    slugs: set[str] = set()
    for lang in _language_dirs():
        directory = root / lang
        if not directory.is_dir():
            continue
        try:
            entries = list(directory.glob("*.md"))
        except OSError as exc:
            logger.warning("FAQ directory %s unreadable: %s", directory, exc)
            continue
        for entry in entries:
            if _FAQ_SLUG_RE.match(entry.stem) and entry.stem != "index":
                slugs.add(entry.stem)
    return sorted(slugs)


async def _rule_note(rule_id: str | None) -> dict[str, str] | None:
    if not rule_id:
        return None
    try:
        uuid.UUID(rule_id)
    except (ValueError, AttributeError, TypeError):
        return None

    try:
        from api.core.database import db

        record: Any = await db.get(f"{_RULE_PREFIX}{rule_id}")
    except Exception as exc:  # noqa: BLE001
        logger.warning("FAQ could not load rule %s: %s", rule_id, exc)
        return None

    if not isinstance(record, dict) or not record.get("enabled", True):
        return None
    message = str(record.get("custom_help_message") or "").strip()
    if not message:
        return None
    return {"name": str(record.get("name") or "").strip(), "message": message}


def _page_context(request: Request) -> dict[str, Any]:
    return {
        "request": request,
        "csp_nonce": getattr(request.state, "csp_nonce", None),
        "faq_page_path": FAQ_PAGE_PATH,
        "webpush_page_path": get_webpush_page_path(),
    }


@faq_router.get(FAQ_PAGE_PATH, response_class=HTMLResponse, include_in_schema=False)
async def faq_index(request: Request):
    topics = [s for s in (_topic_summary(slug) for slug in available_topics()) if s]
    topics.sort(key=lambda t: _SEVERITIES.index(t["severity"]), reverse=True)
    context = _page_context(request)
    context.update({"topics": topics, "topic": None, "body_html": "", "rule": None})
    return _get_error_templates().TemplateResponse(
        request=request, name="faq.html", context=context
    )


@faq_router.get(
    FAQ_PAGE_PATH + "/{slug}", response_class=HTMLResponse, include_in_schema=False
)
async def faq_topic(slug: str, request: Request, rule: str | None = None):
    path = _topic_file(slug)
    if path is None:
        raise HTTPNotFoundError("FAQ topic not found")

    try:
        body_html, meta = _render_markdown(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("FAQ topic %s failed to render: %s", slug, exc)
        raise HTTPNotFoundError("FAQ topic not found") from exc

    severity = _meta_value(meta, "severity").lower()
    context = _page_context(request)
    context.update(
        {
            "topics": [],
            "topic": {
                "slug": slug,
                "title": _meta_value(meta, "title")
                or slug.replace("-", " ").capitalize(),
                "summary": _meta_value(meta, "summary"),
                "severity": severity if severity in _SEVERITIES else _DEFAULT_SEVERITY,
            },
            "body_html": body_html,
            "rule": await _rule_note(rule),
        }
    )
    return _get_error_templates().TemplateResponse(
        request=request, name="faq.html", context=context
    )
