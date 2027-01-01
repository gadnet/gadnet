import logging
import os
import re
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import quote, unquote_plus

from fastapi import Request

from ...core.process_identity import ENFORCER_ROLE, WORKER_ROLE, get_process_role
from ..http.client_ip import get_client_ip
from ..logging.logger_factory import get_module_logger

_access_logger = None

_UA_LOG_MAX_CHARS = 200


def _truncate_user_agent(user_agent: str) -> str:
    if len(user_agent) > _UA_LOG_MAX_CHARS:
        return user_agent[: _UA_LOG_MAX_CHARS - 3] + "..."
    return user_agent


def _escape_access_field(value: str, delimiters: str = '"\\') -> str:
    return "".join(
        (
            char
            if char.isprintable() and char not in delimiters
            else quote(char, safe="", errors="replace")
        )
        for char in value
    )


def _get_access_logger():
    global _access_logger
    if _access_logger is not None:
        return _access_logger

    _access_logger = logging.getLogger("gadnet.access")
    _access_logger.setLevel(logging.INFO)

    _access_logger.propagate = False

    if get_process_role() in (WORKER_ROLE, ENFORCER_ROLE):
        _access_logger.addHandler(logging.NullHandler())
        return _access_logger

    if not _access_logger.handlers:
        try:
            ram_log_dir = Path("/var/log/gadnet")
            ram_log_dir.mkdir(parents=True, exist_ok=True)
            ram_log_path = ram_log_dir / "http_access.log"

            sd_log_dir = Path(
                os.environ.get(
                    "GADNET_PERSISTENT_LOGS", "/media/mmcblk0p1/.gadnet-logs"
                )
            )
            try:
                from ..logging.logger_factory import SDCardFlushHandler

                handler = SDCardFlushHandler(
                    ram_path=str(ram_log_path),
                    sd_path=SDCardFlushHandler.sd_path_for(
                        sd_log_dir, "http_access.log"
                    ),
                    maxBytes=10 * 1024 * 1024,
                    backupCount=5,
                )
            except ImportError:
                handler = RotatingFileHandler(
                    str(ram_log_path), maxBytes=10 * 1024 * 1024, backupCount=5
                )

            formatter = logging.Formatter(
                "%(asctime)s - %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
            )
            handler.setFormatter(formatter)
            _access_logger.addHandler(handler)

            if os.environ.get("ZT_ENVIRONMENT") == "development":
                console_handler = logging.StreamHandler()
                console_handler.setFormatter(formatter)
                _access_logger.addHandler(console_handler)

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to configure access log file handler: {e}"
            )
            console_handler = logging.StreamHandler()
            console_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s"))
            _access_logger.addHandler(console_handler)

    return _access_logger


_SECRET_SEGMENT_PREFIXES = (
    "/auth/enrol/",
    "/api/v1/provisioning/download/",
    "/registration/certificate/mobile/",
)
_SECRET_KEEP_CHARS = 6


def _redact_path(path: str) -> str:
    for prefix in _SECRET_SEGMENT_PREFIXES:
        if path.startswith(prefix) and len(path) > len(prefix):
            rest = path[len(prefix) :]
            secret, sep, tail = rest.partition("/")
            if len(secret) > _SECRET_KEEP_CHARS:
                secret = secret[:_SECRET_KEEP_CHARS] + "..."
            return f"{prefix}{secret}{sep}{tail}"
    return path


_SECRET_QUERY_KEYS = frozenset(
    {"access_token", "code", "enrol_code", "id_token", "refresh_token", "token"}
)
_REDACTED = "<redacted>"
_SECRET_SEGMENT_RE = re.compile(
    "(" + "|".join(re.escape(p) for p in _SECRET_SEGMENT_PREFIXES) + r")[^/?#\s\"]+"
)
_QUERY_KEY_RE = re.compile(r"[?&]([^?&#=\s\"]+)=")
_QUERY_VALUE_END_RE = re.compile(r"[&#\s\"]")


def redact_secrets(text: str) -> str:
    text = _SECRET_SEGMENT_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    return redact_query_secrets(text)


def redact_query_secrets(text: str) -> str:
    if "?" not in text and "&" not in text:
        return text

    parts = []
    cursor = 0
    for match in _QUERY_KEY_RE.finditer(text):
        if match.start() < cursor:
            continue
        key = unquote_plus(match[1]) if "%" in match[1] else match[1]
        if key.lower() in _SECRET_QUERY_KEYS:
            start = match.end()
            end = _QUERY_VALUE_END_RE.search(text, start)
            parts.extend((text[cursor:start], _REDACTED))
            cursor = end.start() if end is not None else len(text)

    parts.append(text[cursor:])
    return "".join(parts)


class UvicornAccessRedactionFilter(logging.Filter):

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            args = record.args
            if isinstance(args, tuple) and args:
                record.args = tuple(
                    redact_secrets(_escape_access_field(a)) if isinstance(a, str) else a
                    for a in args
                )
            elif isinstance(record.msg, str):
                record.msg = redact_secrets(_escape_access_field(record.msg, ""))
        except Exception:  # noqa: BLE001
            pass
        return True


def install_uvicorn_access_redaction() -> None:
    target = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, UvicornAccessRedactionFilter) for f in target.filters):
        target.addFilter(UvicornAccessRedactionFilter())


class AccessLogMiddleware:

    def __init__(self):
        self.logger = _get_access_logger()
        get_module_logger(__name__).info("AccessLogMiddleware initialized")

    async def __call__(self, request: Request, call_next):
        start_time = time.time()

        client_ip = _escape_access_field(get_client_ip(request), '"\\ ')
        method = _escape_access_field(request.method, '"\\ ')
        path = _escape_access_field(_redact_path(request.scope["path"]), '"\\?#&')
        query = _escape_access_field(
            request.scope.get("query_string", b"").decode("utf-8", errors="replace")
        )
        full_path = redact_query_secrets(f"{path}?{query}") if query else path
        host = _escape_access_field(request.headers.get("host", "-"), '"\\ ')
        user_agent = request.headers.get("user-agent", "-")

        user_agent = _escape_access_field(_truncate_user_agent(user_agent))

        try:
            response = await call_next(request)
            status_code = response.status_code

        except Exception as e:
            duration_ms = (time.time() - start_time) * 1000
            corr = getattr(request.state, "correlation_id", "-")
            self.logger.error(
                f'{client_ip} - "{method} {full_path}" Host:{host} 500 {duration_ms:.1f}ms ERROR:{type(e).__name__} corr={corr} "{user_agent}"'
            )
            raise

        duration_ms = (time.time() - start_time) * 1000

        corr = getattr(request.state, "correlation_id", "-")
        log_message = f'{client_ip} - "{method} {full_path}" Host:{host} {status_code} {duration_ms:.1f}ms corr={corr} "{user_agent}"'

        if status_code >= 500:
            self.logger.error(log_message)
        elif status_code >= 400:
            self.logger.warning(log_message)
        else:
            self.logger.info(log_message)

        return response
