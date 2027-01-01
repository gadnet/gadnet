#!/usr/bin/env python3

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Annotated

from pydantic import BeforeValidator

try:
    import idna

    IDNA_AVAILABLE = True
except ImportError:
    IDNA_AVAILABLE = False

from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from .models import ListFormat

MAX_JSON_SIZE = 10 * 1024 * 1024


_LABEL = r"[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?"
DOMAIN_REGEX = re.compile(rf"^(?:{_LABEL}\.)*{_LABEL}$", re.IGNORECASE)
_IPV4_CANDIDATE = re.compile(r"[0-9.]+\Z")

HOSTS_LINE_REGEX = re.compile(
    r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+(.+?)(?:\s*#.*)?$", re.IGNORECASE
)

_HOSTS_SINKS = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1", "0"})

_DNSMASQ_REGEX = re.compile(
    r"^(?:address|server|local)=/([^/]+)/(?:(?:0\.0\.0\.0|::|127\.0\.0\.1|#)?)$",
    re.IGNORECASE,
)

_ADBLOCK_REGEX = re.compile(
    r"^(@@)?\|\|([^\^\$/|]+)\^?(?:\|)?(?:\$(.*))?$",
)

_ADBLOCK_DNS_OPTIONS = frozenset({"important", "all", "document", "doc"})

_RESERVED_SINGLE_LABELS = frozenset(
    {"localhost", "local", "localdomain", "lan", "home", "internal", "arpa", "invalid"}
)

_RPZ_SAFE_REGEX = re.compile(rf"^(?:{_LABEL}\.)*{_LABEL}$")

_LATIN_SCRIPT_NAME = "LATIN"


EXCLUDED_DOMAINS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
    "255.255.255.255",
}


@dataclass
class ParseResult:

    listed: list[str] = field(default_factory=list)
    exceptions: list[str] = field(default_factory=list)
    lines: int = 0
    rejected: int = 0
    truncated: bool = False


class _Collector:

    def __init__(self, max_domains: int) -> None:
        self.max_domains = max_domains
        self.listed: set[str] = set()
        self.exceptions: set[str] = set()
        self.lines = 0
        self.rejected = 0
        self.truncated = False

    @property
    def full(self) -> bool:
        return len(self.listed) + len(self.exceptions) >= self.max_domains

    def rule_line(self, produced: bool) -> None:
        self.lines += 1
        if not produced:
            self.rejected += 1

    def add(self, domain: str | None, exception: bool = False) -> bool:
        if not domain:
            return False
        if self.full:
            if not self.truncated:
                get_module_logger(__name__).warning(
                    f"Reached max domains limit ({self.max_domains}), stopping parse"
                )
            self.truncated = True
            return False
        (self.exceptions if exception else self.listed).add(domain)
        return True

    def result(self) -> ParseResult:
        return ParseResult(
            listed=list(self.listed),
            exceptions=list(self.exceptions - self.listed),
            lines=self.lines,
            rejected=self.rejected,
            truncated=self.truncated,
        )


def normalize_domain(domain: str, allow_tld: bool = False) -> str | None:
    if not domain or not isinstance(domain, str):
        return None

    domain = domain.strip().lower()

    if domain.startswith("*."):
        domain = domain[2:]
        allow_tld = True

    domain = domain.strip(".")

    if not domain or len(domain) > 253:
        return None

    if domain in EXCLUDED_DOMAINS:
        return None

    if ":" in domain or _IPV4_CANDIDATE.fullmatch(domain):
        try:
            ipaddress.ip_address(domain)
            return None
        except ValueError:
            pass

    if IDNA_AVAILABLE:
        try:
            if not domain.isascii():
                allow_homograph = _idn_homograph_allowed()
                if not allow_homograph:
                    bad_label = _find_mixed_script_label(domain)
                    if bad_label is not None:
                        get_module_logger(__name__).warning(
                            f"IDN homograph rejected: label {bad_label!r} "
                            f"mixes Latin with another script in domain "
                            f"{domain!r} (D-PARSER-01)"
                        )
                        return None
                domain = idna.encode(domain, uts46=True).decode("ascii")
                get_module_logger(__name__).debug(
                    f"Converted IDN domain to Punycode: {domain}"
                )
        except (idna.IDNAError, UnicodeError) as e:
            get_module_logger(__name__).debug(f"Invalid IDN domain: {e}")
            return None
    elif not domain.isascii():
        get_module_logger(__name__).debug(
            f"Non-ASCII domain rejected (idna library not available): {domain}"
        )
        return None

    if not DOMAIN_REGEX.match(domain):
        return None

    if "." not in domain:
        if not allow_tld or domain in _RESERVED_SINGLE_LABELS or domain.isdigit():
            return None

    for label in domain.split("."):
        if len(label) > 63:
            return None

    return domain


def _strip_inline_comment(line: str) -> str:
    for marker in (" #", "\t#"):
        idx = line.find(marker)
        if idx != -1:
            line = line[:idx]
    return line.strip()


def _is_comment(line: str) -> bool:
    return line.startswith(("#", ";", "!")) or (
        line.startswith("[") and line.endswith("]")
    )


def _parse_adblock_line(line: str) -> tuple[str | None, bool] | None:
    if "##" in line or "#@#" in line or "#?#" in line or "#$#" in line:
        return (None, False)
    match = _ADBLOCK_REGEX.match(line)
    if not match:
        if line.startswith(("@@", "|", "/")):
            return (None, False)
        return None
    exception, raw, options = match.group(1), match.group(2), match.group(3)
    if options:
        opts = {o.strip().lstrip("~").lower() for o in options.split(",") if o}
        if not opts <= _ADBLOCK_DNS_OPTIONS:
            return (None, False)
    if "*" in raw:
        return (None, False)
    return (normalize_domain(raw, allow_tld=True), bool(exception))


def _parse_generic_line(line: str, acc: _Collector) -> bool:
    adblock = _parse_adblock_line(line)
    if adblock is not None:
        domain, exception = adblock
        return acc.add(domain, exception=exception)

    dnsmasq = _DNSMASQ_REGEX.match(line)
    if dnsmasq:
        return acc.add(normalize_domain(dnsmasq.group(1), allow_tld=True))

    parts = line.split()
    if len(parts) >= 2 and parts[0] in _HOSTS_SINKS:
        added = False
        for token in parts[1:]:
            added = acc.add(normalize_domain(token)) or added
        return added
    if len(parts) != 1:
        return False
    if "://" in parts[0] or "/" in parts[0]:
        return False
    return acc.add(normalize_domain(parts[0]))


def _parse_txt_detailed(content: str, max_domains: int) -> ParseResult:
    acc = _Collector(max_domains)
    for raw in content.splitlines():
        line = raw.strip()
        if not line or _is_comment(line):
            continue
        line = _strip_inline_comment(line)
        if not line:
            continue
        acc.rule_line(_parse_generic_line(line, acc))
        if acc.truncated:
            break
    return acc.result()


def _parse_hosts_detailed(content: str, max_domains: int) -> ParseResult:
    acc = _Collector(max_domains)
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = _strip_inline_comment(line)
        parts = line.split()
        if not parts:
            continue
        added = False
        if len(parts) >= 2 and parts[0] in _HOSTS_SINKS:
            for token in parts[1:]:
                added = acc.add(normalize_domain(token)) or added
        elif len(parts) >= 2:
            added = False
        else:
            added = acc.add(normalize_domain(parts[0]))
        acc.rule_line(added)
        if acc.truncated:
            break
    return acc.result()


_RPZ_SKIP_TYPES = frozenset({"SOA", "NS", "TXT", "RRSIG", "NSEC", "DNSKEY"})
_RPZ_NON_QNAME = (".rpz-client-ip", ".rpz-ip", ".rpz-nsdname", ".rpz-nsip")


def _parse_rpz_detailed(content: str, max_domains: int) -> ParseResult:
    acc = _Collector(max_domains)
    origin: str | None = None
    in_paren = False
    for raw in content.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        if in_paren:
            if ")" in line:
                in_paren = False
            continue
        if "(" in line and ")" not in line:
            in_paren = True
            continue
        tokens = line.split()
        head = tokens[0].upper()
        if head == "$ORIGIN" and len(tokens) > 1:
            origin = tokens[1].lower().rstrip(".")
            continue
        if head.startswith("$"):
            continue
        if raw[:1] in (" ", "\t") or tokens[0] == "@":
            continue

        owner = tokens[0].lower()
        rest = tokens[1:]
        while rest and (rest[0].isdigit() or rest[0].upper() in ("IN", "CH", "HS")):
            rest = rest[1:]
        if not rest:
            acc.rule_line(False)
            continue
        rtype = rest[0].upper()
        if rtype in _RPZ_SKIP_TYPES:
            continue
        rdata = rest[1].lower() if len(rest) > 1 else ""

        if owner.endswith("."):
            owner = owner.rstrip(".")
            if origin and owner.endswith("." + origin):
                owner = owner[: -len(origin) - 1]
        if any(marker in owner for marker in _RPZ_NON_QNAME):
            acc.rule_line(False)
            continue

        exception = False
        if rtype == "CNAME" and rdata in (".", "*.", "rpz-drop."):
            pass
        elif rtype == "CNAME" and rdata == "rpz-passthru.":
            exception = True
        elif (rtype == "A" and rdata in ("0.0.0.0", "127.0.0.1")) or (
            rtype == "AAAA" and rdata in ("::", "::1")
        ):
            pass
        else:
            acc.rule_line(False)
            continue
        acc.rule_line(acc.add(normalize_domain(owner), exception=exception))
        if acc.truncated:
            break
    return acc.result()


def _parse_adblock_detailed(content: str, max_domains: int) -> ParseResult:
    acc = _Collector(max_domains)
    for raw in content.splitlines():
        line = raw.strip()
        if not line or _is_comment(line):
            continue
        acc.rule_line(_parse_generic_line(line, acc))
        if acc.truncated:
            break
    return acc.result()


def _parse_openphish_detailed(content: str, max_domains: int) -> ParseResult:
    from urllib.parse import urlparse

    acc = _Collector(max_domains)
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            host = urlparse(line).hostname
        except ValueError:
            host = None
        acc.rule_line(acc.add(normalize_domain(host) if host else None))
        if acc.truncated:
            break
    return acc.result()


_JSON_LISTED_KEYS = ("domains", "blocklist", "blacklist", "data", "items")
_JSON_EXCEPTION_KEYS = ("whitelist", "allowlist")


def _parse_json_detailed(content: str, max_domains: int) -> ParseResult:
    acc = _Collector(max_domains)

    content_size = (
        len(content.encode("utf-8")) if isinstance(content, str) else len(content)
    )
    if content_size > MAX_JSON_SIZE:
        get_module_logger(__name__).error(
            f"JSON content too large: {content_size} bytes (max: {MAX_JSON_SIZE})"
        )
        return acc.result()

    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        get_module_logger(__name__).error(f"Failed to parse JSON: {e}")
        return acc.result()

    groups: list[tuple[list, bool]] = []
    if isinstance(data, list):
        groups.append((data, False))
    elif isinstance(data, dict):
        for key in _JSON_LISTED_KEYS:
            if isinstance(data.get(key), list):
                groups.append((data[key], False))
                break
        for key in _JSON_EXCEPTION_KEYS:
            if isinstance(data.get(key), list):
                groups.append((data[key], True))
                break
        if not groups:
            get_module_logger(__name__).warning("JSON structure not recognized")
    else:
        get_module_logger(__name__).warning(f"Unexpected JSON type: {type(data)}")

    for items, exception in groups:
        for item in items:
            if isinstance(item, str):
                domain_str = item
            elif isinstance(item, dict):
                domain_str = item.get("domain") or item.get("name") or item.get("host")
            else:
                continue
            acc.rule_line(
                acc.add(
                    (
                        normalize_domain(domain_str)
                        if isinstance(domain_str, str)
                        else None
                    ),
                    exception=exception,
                )
            )
            if acc.truncated:
                break
    return acc.result()


_DETAILED_PARSERS = {
    ListFormat.TXT: _parse_txt_detailed,
    ListFormat.HOSTS: _parse_hosts_detailed,
    ListFormat.RPZ: _parse_rpz_detailed,
    ListFormat.JSON: _parse_json_detailed,
    ListFormat.ADBLOCK: _parse_adblock_detailed,
    ListFormat.OPENPHISH: _parse_openphish_detailed,
    ListFormat.GSB_API_V4: _parse_txt_detailed,
}


def parse_list_detailed(
    content: str, format: ListFormat, max_domains: int = 1000000
) -> ParseResult:
    parser = _DETAILED_PARSERS.get(format)
    if not parser:
        get_module_logger(__name__).error(f"Unknown list format: {format}")
        return ParseResult()
    try:
        result = parser(content, max_domains)
    except Exception as e:
        get_module_logger(__name__).error(f"Error parsing {format.value} format: {e}")
        return ParseResult()
    get_module_logger(__name__).info(
        f"Parsed {len(result.listed)} domains (+{len(result.exceptions)} "
        f"exceptions) from {result.lines} {format.value} rule lines, "
        f"{result.rejected} unusable{', TRUNCATED' if result.truncated else ''}"
    )
    return result


def parse_txt(content: str, max_domains: int = 1000000) -> list[str]:
    return _parse_txt_detailed(content, max_domains).listed


def parse_hosts(content: str, max_domains: int = 1000000) -> list[str]:
    return _parse_hosts_detailed(content, max_domains).listed


def parse_rpz(content: str, max_domains: int = 1000000) -> list[str]:
    return _parse_rpz_detailed(content, max_domains).listed


def parse_adblock(content: str, max_domains: int = 1000000) -> list[str]:
    return _parse_adblock_detailed(content, max_domains).listed


def parse_openphish(content: str, max_domains: int = 1000000) -> list[str]:
    return _parse_openphish_detailed(content, max_domains).listed


def parse_json(content: str, max_domains: int = 1000000) -> list[str]:
    return _parse_json_detailed(content, max_domains).listed


def parse_list(
    content: str, format: ListFormat, max_domains: int = 1000000
) -> list[str]:
    return parse_list_detailed(content, format, max_domains).listed


def detect_format(content: str) -> ListFormat | None:
    stripped = content.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            json.loads(stripped)
            return ListFormat.JSON
        except json.JSONDecodeError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        if stripped.lower().startswith("[adblock"):
            return ListFormat.ADBLOCK

    lines = [
        l.strip()
        for l in content.splitlines()
        if l.strip() and not _is_comment(l.strip())
    ]

    if not lines:
        return None

    for line in lines[:20]:
        if "$TTL" in line or " SOA " in line.upper() or "CNAME ." in line:
            return ListFormat.RPZ

    adblock_count = 0
    hosts_count = 0
    txt_count = 0
    for line in lines[:100]:
        if line.startswith(("||", "@@||")):
            adblock_count += 1
        elif HOSTS_LINE_REGEX.match(line):
            hosts_count += 1
        elif normalize_domain(line.split()[0] if line.split() else ""):
            txt_count += 1

    if adblock_count > max(hosts_count, txt_count):
        return ListFormat.ADBLOCK
    if hosts_count > txt_count:
        return ListFormat.HOSTS
    return ListFormat.TXT


def _idn_homograph_allowed() -> bool:
    try:
        from .manager import dns_filter_manager

        settings = getattr(dns_filter_manager, "_settings", None)
        if settings is not None:
            action = getattr(settings, "idn_homograph_action", None)
            if isinstance(action, str) and action.lower() == "allow":
                return True
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    return False


def _find_mixed_script_label(domain: str) -> str | None:
    for label in domain.split("."):
        scripts: set[str] = set()
        for ch in label:
            if not ch.isalpha():
                continue
            try:
                name = unicodedata.name(ch, "")
            except ValueError:
                continue
            if not name:
                continue
            scripts.add(name.split(" ", 1)[0])
        if _LATIN_SCRIPT_NAME in scripts and (scripts - {_LATIN_SCRIPT_NAME}):
            return label
    return None


def safe_rpz_value(domain: str) -> str | None:
    if not domain or not isinstance(domain, str):
        return None
    cleaned = domain.strip().lower().rstrip(".")
    cleaned = cleaned.removeprefix("*.")
    cleaned = cleaned.lstrip(".")
    if not cleaned or len(cleaned) > 253:
        return None
    if not _RPZ_SAFE_REGEX.match(cleaned):
        return None
    return cleaned


def _normalize_domain_or_raise(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Domain must be a string")
    normalised = normalize_domain(value)
    if normalised is None:
        raise ValueError(
            f"Invalid domain {value!r} — must be RFC 1035 compliant "
            f"(2-253 chars, ASCII or IDN, no IP literal, no URL, no homograph; "
            f"a leading '*.' is accepted)"
        )
    return normalised


def normalize_domain_list(values: list[str]) -> tuple[list[str], list[str]]:
    accepted: list[str] = []
    rejected: list[str] = []
    seen: set[str] = set()
    for raw in values:
        normalised = normalize_domain(raw) if isinstance(raw, str) else None
        if normalised is None:
            rejected.append(str(raw))
        elif normalised not in seen:
            seen.add(normalised)
            accepted.append(normalised)
    return accepted, rejected


def _normalize_domain_list_or_raise(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    if not isinstance(values, list):
        raise ValueError("Domain list must be a list of strings")
    accepted, rejected = normalize_domain_list(values)
    if rejected:
        shown = ", ".join(repr(r) for r in rejected[:10])
        more = f" (+{len(rejected) - 10} more)" if len(rejected) > 10 else ""
        raise ValueError(f"Invalid domain(s): {shown}{more}")
    return accepted


DomainStr = Annotated[str, BeforeValidator(_normalize_domain_or_raise)]


__all__ = [
    "DomainStr",
    "ParseResult",
    "detect_format",
    "normalize_domain",
    "normalize_domain_list",
    "parse_adblock",
    "parse_hosts",
    "parse_json",
    "parse_list",
    "parse_list_detailed",
    "parse_openphish",
    "parse_rpz",
    "parse_txt",
    "safe_rpz_value",
]
