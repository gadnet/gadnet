import os
import re

LOGGER_CALL = re.compile(r"\.(warning|error)\(")


def add_exc_info_to_call(src: str, call_paren_open_index: int) -> str | None:
    depth = 0
    i = call_paren_open_index
    in_str = False
    str_char = None
    while i < len(src):
        c = src[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == str_char:
                in_str = False
                str_char = None
        elif c in ('"', "'"):
            in_str = True
            str_char = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                region = src[call_paren_open_index : i + 1]
                if "exc_info" in region:
                    return None
                return src[:i] + ", exc_info=True" + src[i:]
        i += 1
    return None


def process_file(path: str) -> int:
    with open(path, encoding="utf-8") as f:
        src = f.read()
    original = src
    pat = re.compile(r"except\s+Exception(?:\s+as\s+\w+)?\s*:")
    matches = list(pat.finditer(src))
    changes = 0
    for m in reversed(matches):
        line_start = src.rfind("\n", 0, m.start()) + 1
        indent = len(src[line_start : m.start()]) - len(
            src[line_start : m.start()].lstrip(" ")
        )
        block_start = m.end()
        pos = block_start
        block_end = pos
        while pos < len(src):
            nl = src.find("\n", pos)
            if nl == -1:
                line = src[pos:]
                nl = len(src)
            else:
                line = src[pos:nl]
            stripped = line.lstrip(" ")
            if stripped == "":
                pos = nl + 1
                continue
            line_indent = len(line) - len(stripped)
            if line_indent <= indent:
                break
            block_end = nl
            pos = nl + 1
        block_region = src[block_start:block_end]
        cm = LOGGER_CALL.search(block_region)
        if not cm:
            continue
        call_paren_index = block_start + cm.end() - 1
        new_src = add_exc_info_to_call(src, call_paren_index)
        if new_src is not None:
            src = new_src
            changes += 1
    if src != original:
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)
    return changes


if __name__ == "__main__":
    total = 0
    for root, _, files in os.walk("api/admin"):
        for f in files:
            if not f.endswith(".py"):
                continue
            p = os.path.join(root, f)
            c = process_file(p)
            if c:
                total += c
                print(f"{p}: +{c}")
    print(f"TOTAL CHANGES: {total}")
