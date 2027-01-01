#!/usr/bin/env python3
"""Write the publishable part of a committed revision to a separate directory.

    python scripts/tools/export_public_tree.py --output ../gadnet-public

The source is ``git archive``, so ignored and uncommitted files cannot get in.
``public-exclude.txt`` lists what stays internal, and ``strip_comments.py``
removes the comments, which needs the tree-sitter packages. The export is then checked
for secrets, private data, oversized files and broken links; any finding makes
the exit status 1, and the tree must not be published.
"""

import argparse
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zlib
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
EXCLUDES = Path(__file__).with_name("public-exclude.txt")
PRIVATE_PATTERNS = Path.home() / ".config" / "gadnet" / "public-export-private.txt"
MAX_BYTES = 50 * 1024 * 1024

SECRET = re.compile(
    rb"(?P<private_key>-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"
    rb"(?:\\n|\s)*[A-Za-z0-9+/=]{40,})"
    rb"|(?P<token>\bgh[pousr]_[A-Za-z0-9]{36}|\bgithub_pat_\w{50,}"
    rb"|\bAKIA(?![0-9A-Z]{9}EXAMPLE)[0-9A-Z]{16}\b|\bAIza[\w-]{35}|\bsk-(?:ant|proj)-[\w-]{20,}"
    rb"|\bsk_live_\w{16,}|\btskey-[a-z]+-[\w-]{10,}|\bxox[bp]-[\w-]{20,}"
    rb"|\bglpat-[\w-]{20})"
)
ENV_SECRET = re.compile(
    r"^\s*(?:export\s+)?\w*(?:KEY|SECRET|PASS|TOKEN|SALT|PEPPER)\w*"
    r"\s*=\s*[\"']?([^\"'\s#]{12,})",
    re.MULTILINE,
)
MAC = re.compile(rb"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE)
MAX_UNPACKED = 1 << 30
WINDOW = 512
LINK = re.compile(r"\]\(<?([^)>\s]+)|<img[^>]+src=\"([^\"]+)\"")
CODE = re.compile(r"^(```|~~~).*?^\1|`[^`\n]*`", re.MULTILINE | re.DOTALL)


def read_excludes(text: str) -> tuple[list[str], list[str]]:
    lines = [line.strip() for line in text.splitlines()]
    rules = [line for line in lines if line and not line.startswith("#")]
    drop = [rule for rule in rules if not rule.startswith("!")]
    return drop, [rule[1:] for rule in rules if rule.startswith("!")]


def matches(name: str, rule: str) -> bool:
    if rule.endswith("*"):
        return name.startswith(rule[:-1])
    return name == rule or name.startswith(rule + "/")


def is_public(name: str, drop: list[str], keep: list[str]) -> bool:
    if any(matches(name, rule) for rule in keep):
        return True
    return not any(matches(name, rule) for rule in drop)


def env_secrets(path: Path) -> list[bytes]:
    if not path.is_file():
        return []
    values = ENV_SECRET.findall(path.read_text(encoding="utf-8", errors="replace"))
    return [value.encode() for value in values if not value.startswith(("/", "./"))]


def private_values(path: Path) -> list[bytes]:
    lines = path.read_text(encoding="utf-8").splitlines()
    private = [line.strip().encode() for line in lines if line.strip()]
    return private + env_secrets(ROOT / ".env")


def clear(output: Path) -> None:

    def writable(function, path, _error) -> None:
        os.chmod(path, stat.S_IWRITE)
        function(path)

    if output.exists() and any(output.iterdir()) and not (output / ".git").is_dir():
        raise SystemExit(f"{output} is not empty and is not an earlier export")
    output.mkdir(parents=True, exist_ok=True)
    for entry in output.iterdir():
        if entry.name == ".git":
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, onexc=writable)
        else:
            entry.unlink()


def export(repo: Path, ref: str, output: Path, rules: str) -> list[str]:
    drop, keep = read_excludes(rules)
    archive = subprocess.run(
        ["git", "-C", str(repo), "archive", "--format=tar", ref],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        members = [member for member in tar if not member.isdir()]
        unused = [
            rule
            for rule in (*drop, *keep)
            if not any(matches(member.name, rule) for member in members)
        ]
        if unused:
            raise SystemExit(f"public-exclude.txt names nothing: {', '.join(unused)}")
        public = [m for m in members if is_public(m.name, drop, keep)]
        clear(output)
        tar.extractall(output, members=public, filter="data")
    return [member.name for member in public]


def stage(repo: Path, ref: str, output: Path) -> None:
    if not (output / ".git").is_dir():
        return

    def git(where: Path, *args: str, text: bytes | None = None) -> bytes:
        command = ["git", "-C", str(where), *args]
        return subprocess.run(
            command, check=True, input=text, stdout=subprocess.PIPE
        ).stdout

    git(output, "add", "-A")
    modes = {}
    for entry in git(repo, "ls-tree", "-r", "-z", ref).split(b"\0")[:-1]:
        meta, name = entry.split(b"\t", 1)
        modes[name] = meta.split()[0]
    lines = []
    for entry in git(output, "ls-files", "-s", "-z").split(b"\0")[:-1]:
        meta, name = entry.split(b"\t", 1)
        mode, blob, _stage = meta.split()
        if modes.get(name, mode) != mode:
            lines.append(modes[name] + b" " + blob + b"\t" + name + b"\0")
    git(output, "update-index", "-z", "--index-info", text=b"".join(lines))


def uncomment(output: Path, name: str) -> str | None:
    sys.path.insert(0, str(Path(__file__).parent))
    from strip_comments import strip

    path = output / name
    if path.is_symlink():
        return None
    source = path.read_bytes()
    try:
        result = strip(name, source)
    except (ValueError, SyntaxError) as exc:
        return f"{name}: comments not removed ({exc})"
    if result != source:
        path.write_bytes(result)
    return None


def uncomment_all(output: Path, files: list[str]) -> list[str]:
    with ProcessPoolExecutor() as pool:
        results = pool.map(uncomment, [output] * len(files), files, chunksize=20)
        return [problem for problem in results if problem]


SECRET_HINTS = (
    b"PRIVATE KEY-----", b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_",
    b"AKIA", b"AIza", b"sk-ant-", b"sk-proj-", b"sk_live_", b"tskey-", b"xoxb-",
    b"xoxp-", b"glpat-",
)  # fmt: skip


def hint(value: bytes) -> tuple[bytes, ...]:
    if MAC.fullmatch(value):
        plain = value.lower().split(b":")
        dotted = b".".join(plain[i] + plain[i + 1] for i in (0, 2, 4))
        return (*(sep.join(plain) for sep in (b":", b"-", b".", b"")), dotted)
    return (max(re.split(rb"[\\/]+", value), key=len).lower(),)


def private_pattern(value: bytes) -> re.Pattern[bytes]:
    if MAC.fullmatch(value):
        return re.compile(rb"[:.-]?".join(value.split(b":")), re.IGNORECASE)
    parts = [re.escape(part) for part in re.split(rb"[\\/]+", value)]
    return re.compile(rb"[\\/]+".join(parts), re.IGNORECASE)


def gunzip(data: bytes) -> bytes:
    out = bytearray()
    while data[:2] == b"\x1f\x8b":
        stream = zlib.decompressobj(31)
        out += stream.decompress(data, MAX_UNPACKED - len(out))
        if len(out) >= MAX_UNPACKED:
            raise ValueError("unpacks to more than 1 GB")
        data = stream.unused_data
    return bytes(out)


def contents(name: str, data: bytes) -> Iterator[tuple[str, bytes]]:
    yield name, data
    if data[:2] == b"\x1f\x8b":
        yield from contents(f"{name}!", gunzip(data))
    elif data[257:262] == b"ustar":
        with tarfile.open(fileobj=io.BytesIO(data), ignore_zeros=True) as tar:
            for member in tar:
                packed = tar.extractfile(member) if member.isfile() else None
                if packed is None:
                    continue
                inner = packed.read()
                if inner[:2] == b"\x1f\x8b" or inner[257:262] == b"ustar":
                    yield from contents(f"{name}{member.name}", inner)


def around(data: bytes, hints: tuple[bytes, ...]) -> Iterator[int]:
    for piece in hints:
        at = data.find(piece)
        while at >= 0:
            yield at
            at = data.find(piece, at + 1)


def digest(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def find(
    data: bytes, private: list[bytes], published: frozenset[bytes] = frozenset()
) -> list[tuple[int, int, str]]:
    searches = [(SECRET, data, SECRET_HINTS, "")]
    low = data.lower()
    for index, value in enumerate(private, 1):
        label = f"private value no. {index}"
        searches.append((private_pattern(value), low, hint(value), label))
    found = set()
    for pattern, text, hints, label in searches:
        for at in around(text, hints):
            begin = max(0, at - WINDOW)
            for m in pattern.finditer(data[begin : at + WINDOW]):
                kind = label or str(m.lastgroup)
                if not label and digest(m.group()) in published:
                    continue
                found.add((begin + m.start(), begin + m.end(), kind))
    return sorted(found)


def leaks(
    name: str,
    data: bytes,
    private: list[bytes],
    published: frozenset[bytes] = frozenset(),
) -> list[str]:
    problems = []
    try:
        for label, part in contents(name, data):
            kinds = [kind for _begin, _end, kind in find(part, private, published)]
            kinds += [kind for _begin, _end, kind in find(label.encode(), private)]
            problems += [f"{label}: {kind}" for kind in dict.fromkeys(kinds)]
    except (OSError, ValueError, tarfile.TarError, zlib.error) as exc:
        problems.append(f"{name}: cannot be unpacked for the check ({exc})")
    return problems


def link_path(name: str, target: str) -> str:
    path = os.path.normpath(PurePosixPath(name).parent / unquote(target))
    return path.replace(os.sep, "/")


def unlink_excluded(name: str, text: str, drop: list[str], keep: list[str]) -> str:

    def internal(target: str) -> bool:
        if re.match(r"[a-z][a-z+.-]*:|[/#]", target):
            return False
        return not is_public(
            link_path(name, target.split("#", maxsplit=1)[0]), drop, keep
        )

    lines = []
    for line in text.splitlines(keepends=True):
        links = re.findall(r"\[([^\]]*)\]\(([^)\s]+)\)", line)
        if line.startswith("|") and any(
            internal(target) and label.strip("`") == target for label, target in links
        ):
            continue
        lines.append(
            re.sub(
                r"\[([^\]]*)\]\(([^)\s]+)\)",
                lambda m: m[1] if internal(m[2]) else m[0],
                line,
            )
        )
    return "".join(lines)


def broken_links(name: str, text: str, known: set[str]) -> list[str]:
    broken = []
    for match in LINK.finditer(CODE.sub("", text)):
        target = unquote(match[1] or match[2]).split("#")[0]
        if not target or target.startswith("/") or re.match(r"[a-z][a-z+.-]*:", target):
            continue
        if link_path(name, target) not in known:
            broken.append(target)
    return broken


def check(output: Path, files: list[str], private: list[bytes]) -> list[str]:
    problems = []
    known = {str(parent) for name in files for parent in PurePosixPath(name).parents}
    known.update(files)
    for name in files:
        path = output / name
        if path.is_symlink():
            continue
        data = path.read_bytes()
        if len(data) > MAX_BYTES:
            problems.append(f"{name}: {len(data) >> 20} MB")
        problems += leaks(name, data, private)
        if name.endswith(".md"):
            text = data.decode("utf-8", "replace")
            for target in broken_links(name, text, known):
                problems.append(f"{name}: broken link {target}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--private-patterns", type=Path, default=PRIVATE_PATTERNS)
    args = parser.parse_args(argv)
    output = args.output.resolve()
    if output.is_relative_to(ROOT) or ROOT.is_relative_to(output):
        parser.error("--output must be outside of this repository")
    if not args.private_patterns.is_file():
        parser.error(f"{args.private_patterns} is missing, list private values there")
    private = private_values(args.private_patterns)

    rules = EXCLUDES.read_text(encoding="utf-8")
    files = export(ROOT, args.ref, output, rules)
    for name in files:
        if name.endswith(".md"):
            source = (output / name).read_bytes().decode("utf-8")
            text = unlink_excluded(name, source, *read_excludes(rules))
            if text != source:
                (output / name).write_bytes(text.encode("utf-8"))
    problems = uncomment_all(output, files)
    problems += check(output, files, private)
    stage(ROOT, args.ref, output)
    size = sum((output / name).lstat().st_size for name in files)
    print(f"{len(files)} files, {size >> 20} MB in {output}")
    for problem in problems:
        print(f"  {problem}")
    print(f"NOT FIT TO PUBLISH: {len(problems)} finding(s)" if problems else "OK")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
