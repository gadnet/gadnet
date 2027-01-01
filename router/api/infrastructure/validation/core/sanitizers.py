import html
import re

_CONFIG_DELIMITERS = re.compile(r"[\r\n\x00,]")
_WHITESPACE_RUN = re.compile(r"\s+")


def _neutralize_config_delimiters(value: str) -> str:
    collapsed = _WHITESPACE_RUN.sub(" ", _CONFIG_DELIMITERS.sub(" ", value))
    return collapsed.strip()


def sanitize_string(value: str, max_length: int | None = None) -> str:
    sanitized = html.escape(value.strip())
    if max_length:
        sanitized = sanitized[:max_length]
    return sanitized


def sanitize_full_name(value: str) -> str:
    return html.escape(value.strip())


def sanitize_device_name(value: str, max_length: int = 64) -> str:
    sanitized = _neutralize_config_delimiters(value)
    sanitized = re.sub(r'[<>"\']', "", sanitized)
    sanitized = html.escape(sanitized)
    return sanitized[:max_length]


def sanitize_zone_name(value: str) -> str:
    return html.escape(_neutralize_config_delimiters(value))


def sanitize_hostname(value: str, max_length: int = 253) -> str:
    sanitized = re.sub(r'[<>"\'\s]', "", value.strip())
    return sanitized[:max_length]


def sanitize_description(value: str, max_length: int = 500) -> str:
    sanitized = html.escape(value.strip())
    return sanitized[:max_length]


def strip_html_tags(value: str) -> str:
    return re.sub(r"<[^>]+>", "", value)


def sanitize_for_logging(value: str, max_length: int = 200) -> str:
    sanitized = re.sub(r"[\x00-\x1f\x7f-\x9f\n\r]", "", value)
    if len(sanitized) > max_length:
        sanitized = sanitized[:max_length] + "..."
    return sanitized


__all__ = [
    "sanitize_description",
    "sanitize_device_name",
    "sanitize_for_logging",
    "sanitize_full_name",
    "sanitize_hostname",
    "sanitize_string",
    "sanitize_zone_name",
    "strip_html_tags",
]
