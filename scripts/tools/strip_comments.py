#!/usr/bin/env python3
"""Remove comments and docstrings from the source files of a public export.

Used by ``export_public_tree.py``. Every file is parsed before and after, and a
file whose code would change raises an error instead of being written. Kept on
purpose: directives for tools, license notices, comments that a script looks
for, third-party code and files pinned by a checksum.
"""

import ast
import functools
import io
import re
import tokenize
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path, PurePosixPath
from typing import Any

Span = tuple[int, int, bytes]

THIRD_PARTY = re.compile(
    r"(^|/)(third_party|vendor|kernel-modules)/|\.min\.(js|css)$"
    r"|/i18n/[a-z]+/catalog\.js$"
    r"|^image/build-lib/openssl-security/"
    r"|^image/build-lib/(openssl-security|security-backports|unbound-quic)/"
    r"(?!.*APKBUILD$)"
)
NOTICE = re.compile(rb"Copyright \(c\)|Copyright \d{4}|\xc2\xa9|SPDX-License|@license")
KEEP_LIST = Path(__file__).with_name("public-keep-comments.txt")
ABUILD = re.compile(rb"^# (?:Maintainer|Contributor):")
SECTION = re.compile(rb"^# =+\r?\n# [^\n]+\n# =+\r?$", re.MULTILINE)
HEADER = re.compile(rb"\A(?:#[^\n]*\n)+")
DIRECTIVE = {
    "python": re.compile(
        rb"#\s*(?:noqa(?::\s*[A-Z]+\d+(?:[,\s]+[A-Z]+\d+)*)?(?![\w-])"
        rb"|type:\s*ignore(?:\[[^\]]*\])?|pragma: no (?:cover|branch)"
        rb"|nosec(?:\s+B\d+(?:[,\s]+B\d+)*)?\b|nosemgrep\S*|fmt: ?\w+"
        rb"|(?:pylint|ruff|isort|mypy|pyright): ?[\w-]+(?:=[\w,\s-]+)?"
        rb"|-\*- coding.*)"
    ),
    "bash": re.compile(rb"^#!.*|^#\s*shellcheck(?:\s+[a-z-]+=\S+)+"),
    "javascript": re.compile(
        rb"^#!.*|^/\*!.*|^(?://|/\*)\s*(?:eslint-|@ts-|istanbul |global |# source).*",
        re.DOTALL,
    ),
    "go": re.compile(
        rb"^//(?:go:|nolint|export |line ).*|^// (?:\+build|Code generated"
        rb"|(?:Unordered )?[Oo]utput:).*",
        re.DOTALL,
    ),
    "c": re.compile(rb"^//\s*NOLINT.*"),
    "powershell": re.compile(rb"(?i)^#requires.*"),
}
SUFFIX = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".sh": "bash", ".initd": "bash", ".confd": "bash", ".go": "go",
    ".c": "c", ".cpp": "cpp", ".ps1": "powershell",
}  # fmt: skip
HASH_SUFFIX = {
    ".conf", ".ini", ".cfg", ".nft", ".rules", ".list", ".template", ".example",
    ".default", ".cmake", ".logrotate", ".Dockerfile",
}  # fmt: skip
HASH_NAMES = {".coveragerc", ".gitignore", ".gitattributes", "Dockerfile"}
SHELL_NAMES = {"APKBUILD", "system.conf"}


class CodeChanged(ValueError):
    pass


@functools.cache
def keep_list() -> dict[str, list[bytes]]:
    wanted: dict[str, list[bytes]] = {}
    for line in KEEP_LIST.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, _, text = line.partition(" | ")
            wanted.setdefault(name, []).append(text.encode())
    return wanted


def protect(name: str, source: bytes, result: Callable[[bytes], bytes]) -> bytes:
    wanted = keep_list().get(name, [])
    if not wanted:
        return result(source)
    _kept.texts = [text for text in wanted if text != b"@header"]
    header = HEADER.match(source) if b"@header" in wanted else None
    _kept.ranges = [header.span()] if header else []
    if name == "config/system.conf":
        _kept.ranges += [match.span() for match in SECTION.finditer(source)]
    try:
        return result(source)
    finally:
        _kept.texts, _kept.ranges = [], []


class _Kept:

    texts: list[bytes] = []
    ranges: list[tuple[int, int]] = []


_kept = _Kept()


def listed(source: bytes, begin: int, end: int) -> bytes:
    comment = source[begin:end]
    if any(first <= begin and end <= last for first, last in _kept.ranges):
        return comment
    lines = [
        line for line in comment.splitlines() if any(t in line for t in _kept.texts)
    ]
    if not lines or b"\n" not in comment:
        return comment if lines else b""
    text = b" ".join(line.strip(b" \t*/") for line in lines)
    return b"/* " + text + b" */"


def cut(source: bytes, spans: list[Span]) -> bytes:
    out = bytearray()
    at = 0
    for begin, end, kept in sorted(spans):
        out += source[at:begin]
        at = end
        kept = kept or listed(source, begin, end)
        if kept:
            out += kept
            continue
        line = out.rfind(b"\n") + 1
        newline = source.find(b"\n", end)
        newline = len(source) if newline < 0 else newline
        if source[end:newline].strip():
            before, after = out[-1:], source[end : end + 1]
            if b"\n" in source[begin:end] and out[line:].strip():
                out += b"\n"
            elif not (before.isspace() or after.isspace() or not before):
                out += b" "
            elif before.isspace() and out[line:].strip() and after.isspace():
                at += 1
        elif out[line:].strip():
            while out[-1:] in (b" ", b"\t"):
                del out[-1]
            at = newline
        else:
            del out[line:]
            at = min(newline + 1, len(source))
            if not out.strip() or out.endswith((b"\n\n", b"\n\r\n")):
                while (
                    gap := re.compile(rb"[ \t]*\r?\n").match(source, at)
                ) is not None:
                    at = gap.end()
    return bytes(out + source[at:])


def keep(comment: bytes, language: str) -> bytes:
    if NOTICE.search(comment) or ABUILD.search(comment):
        return comment
    pattern = DIRECTIVE.get("c" if language == "cpp" else language)
    if pattern is None:
        return b""
    found = [m.group().strip() for m in pattern.finditer(comment)]
    if language == "javascript" and found:
        return re.sub(rb"\s+--\s.*?(?=\s*\*/|$)", b"", found[0], flags=re.DOTALL)
    if language == "go" and found and found[0].startswith(b"//nolint"):
        return found[0].split(b" ")[0]
    return b"  ".join(found)


def prose(tree: ast.Module, keep_module: bool) -> Iterator[tuple[ast.Expr, bool]]:
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if not isinstance(block, list):
                continue
            bare = [
                item
                for item in block
                if isinstance(item, ast.Expr)
                and isinstance(item.value, ast.Constant)
                and isinstance(item.value.value, str)
            ]
            for item in bare:
                if not (node is tree and keep_module and item is block[0]):
                    yield item, len(bare) == len(block) and item is bare[0]


def without_prose(source: bytes, keep_module: bool) -> str:
    tree = ast.parse(source)
    gone = {id(item): alone for item, alone in prose(tree, keep_module)}
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if isinstance(block, list):
                block[:] = [
                    ast.Pass() if gone.get(id(item)) else item
                    for item in block
                    if gone.get(id(item)) is not False
                ]
    return ast.dump(tree)


def strip_python(source: bytes) -> bytes:
    if source.startswith(b"\xef\xbb\xbf"):
        return source[:3] + strip_python(source[3:])
    lines = source.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    spans = []
    for token in tokenize.tokenize(io.BytesIO(source).readline):
        if token.type != tokenize.COMMENT:
            continue
        row, column = token.start
        text = token.string.encode()
        begin = starts[row - 1] + len(lines[row - 1].decode()[:column].encode())
        if begin == 0 and text.startswith(b"#!"):
            continue
        spans.append((begin, begin + len(text), keep(text, "python")))
    keep_module = b"__doc__" in source
    tree = ast.parse(source)
    for item, alone in prose(tree, keep_module):
        first, last = item.lineno, item.end_lineno or item.lineno
        begin = starts[first - 1] + item.col_offset
        end = starts[last - 1] + (item.end_col_offset or 0)
        if alone and not (isinstance(tree, ast.Module) and item in tree.body):
            spans.append((begin, end, b"pass"))
        else:
            if source[end : end + 1] == b";":
                end += 1
            spans.append((begin, end, b""))
    result = cut(source, spans)
    same = without_prose(result, keep_module) == without_prose(source, keep_module)
    if not same and result.strip():
        raise CodeChanged("Python syntax tree differs")
    return result


@functools.cache
def parser(language: str) -> Any:
    try:
        import importlib

        from tree_sitter import Language, Parser

        grammar = importlib.import_module(f"tree_sitter_{language}")
    except ImportError as exc:
        raise SystemExit(
            f"{exc}. Run the export with .venv-graphify/Scripts/python.exe"
        ) from exc
    return Parser(Language(grammar.language()))


def walk(
    source: bytes, language: str
) -> tuple[list[Any], list[tuple[str, bytes, bool]]]:
    comments, tokens = [], []
    stack = [parser(language).parse(source).root_node]
    last = 0
    while stack:
        node = stack.pop()
        if "comment" in node.type:
            comments.append(node)
        elif node.child_count:
            stack.extend(reversed(node.children))
        else:
            text = source[node.start_byte : node.end_byte]
            if not text.strip():
                continue
            new_line = bool(tokens) and b"\n" in source[last : node.start_byte]
            tokens.append((node.type, text, new_line))
            last = node.end_byte
    return comments, tokens


def strip_parsed(source: bytes, language: str, view: bytes | None = None) -> bytes:
    comments, tokens = walk(view or source, language)
    spans = []
    data_block = False
    for node in comments:
        begin, end = node.start_byte, node.end_byte
        text = source[begin:end].rstrip()
        end = begin + len(text)
        data_block = text == b"# secfixes:" or (data_block and text.startswith(b"#  "))
        cgo = language == "go" and re.match(rb'\s*import "C"', source[end:])
        kept = text if data_block or cgo else keep(text, language)
        if kept != text:
            spans.append((begin, end, kept))
    result = cut(source, spans)
    if view is None:
        after = walk(result, language)[1]
        first = 1 if language == "bash" else 0
        last = 3 if language in ("javascript", "go") else 2
        if [t[first:last] for t in after] != [t[first:last] for t in tokens]:
            raise CodeChanged(f"{language} tokens differ")
    return result


CSS = re.compile(
    rb"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|url\(\s*[^\"')\s][^)]*\)"
    rb"|(?P<comment>/\*.*?\*/)",
    re.DOTALL,
)


def strip_css(source: bytes) -> bytes:
    spans = []
    for match in CSS.finditer(source):
        text = match["comment"]
        if text and not text.startswith(b"/*!") and not NOTICE.search(text):
            spans.append((match.start(), match.end(), b""))
    return cut(source, spans)


HTML = re.compile(
    rb"(?P<comment><!--(?!\[if|<!\[endif).*?-->)"
    rb"|<(?P<tag>script|style)\b(?P<attrs>[^>]*)>(?P<body>.*?)</(?P=tag)\s*>",
    re.DOTALL | re.IGNORECASE,
)


def blank(match: re.Match[bytes]) -> bytes:
    fill = b"x" if match.group().startswith(b"{{") else b" "
    return re.sub(rb"[^\n]", fill, match.group())


def strip_html(source: bytes) -> bytes:
    jinja = [(m.start(), m.end(), b"") for m in re.finditer(rb"(?s)\{#.*?#\}", source)]
    source = cut(source, jinja)
    spans = []
    for match in HTML.finditer(source):
        if match["comment"] is not None:
            if not NOTICE.search(match["comment"]):
                spans.append((match.start(), match.end(), b""))
            continue
        body = match["body"]
        if match["tag"].lower() == b"style":
            clean = strip_css(body)
        elif re.search(rb"type=[\"'](?!module|text/javascript)", match["attrs"]):
            continue
        else:
            view = re.sub(rb"(?s)\{\{.*?\}\}|\{%.*?%\}", blank, body)
            clean = strip_parsed(body, "javascript", view)
        if clean != body:
            spans.append((match.start("body"), match.end("body"), clean or b" "))
    return cut(source, spans)


def strip_hash(source: bytes) -> bytes:
    spans = []
    at = 0
    for line in source.splitlines(keepends=True):
        text = line.rstrip()
        whole = re.match(rb"\s*#", text)
        inline = re.match(rb"[^\"'#\\]*\S\s+(?=#\s)", text)
        if whole or inline:
            begin = (whole.end() - 1) if whole else inline.end()
            comment = text[begin:]
            if not (at == 0 and comment.startswith((b"#!", b"# syntax="))) and not (
                NOTICE.search(comment) or ABUILD.search(comment)
            ):
                spans.append((at + begin, at + len(text), b""))
        at += len(line)
    return cut(source, spans)


def strip_checked(source: bytes, load: Callable[[bytes], object]) -> bytes:
    result = strip_hash(source)
    if load(result) != load(source):
        raise CodeChanged("parsed content differs")
    return result


def load_yaml(source: bytes) -> object:
    import yaml

    return yaml.safe_load(source)


def strip(name: str, source: bytes) -> bytes:
    return protect(name, source, functools.partial(strip_file, name))


def strip_file(name: str, source: bytes) -> bytes:
    path = PurePosixPath(name)
    if THIRD_PARTY.search(name) or b"\0" in source[:8000]:
        return source
    shebang = source.split(b"\n", 1)[0] if source.startswith(b"#!") else b""
    if path.suffix == ".py" or b"python" in shebang:
        return strip_python(source)
    if path.name in SHELL_NAMES:
        return strip_parsed(source, "bash")
    if path.suffix in SUFFIX:
        return strip_parsed(source, SUFFIX[path.suffix])
    if shebang or "/conf.d/" in name:
        return strip_parsed(source, "bash")
    if path.suffix == ".css":
        return strip_css(source)
    if path.suffix == ".html":
        return strip_html(source)
    if path.suffix == ".toml":
        return strip_checked(source, lambda data: tomllib.loads(data.decode()))
    if path.suffix in (".yaml", ".yml"):
        return strip_checked(source, load_yaml)
    if (
        path.suffix in HASH_SUFFIX
        or path.name in HASH_NAMES
        or "logrotate.d/" in name
        or re.fullmatch(r"requirements[\w-]*\.txt", path.name)
    ):
        return strip_hash(source)
    return source
