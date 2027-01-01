#!/usr/bin/env python3

import re
import sys

DANGEROUS_PATTERNS = [
    (r"^from \.config import config(?!\w)", "from .config import config"),
    (r"^from \.\.core\.config import config(?!\w)", "from ..core.config import config"),
    (
        r"^from api\.core\.config import config(?!\w)",
        "from api.core.config import config",
    ),
]

EXCEPTIONS = [
    "api/core/config.py",
    "api/core/logger_factory.py",
    "scripts/",
    "tests/",
]


def is_exception(filepath: str) -> bool:
    filepath_str = str(filepath).replace("\\", "/")
    return any(exc in filepath_str for exc in EXCEPTIONS)


def check_file(filepath: str) -> list:
    if is_exception(filepath):
        return []

    issues = []

    try:
        with open(filepath, encoding="utf-8") as f:
            lines = f.readlines()
    except Exception as e:
        print(f"ERROR: Cannot read file {filepath}: {e}", file=sys.stderr)
        return []

    for line_num, line in enumerate(lines, start=1):
        if line.strip().startswith("#"):
            continue

        for pattern, description in DANGEROUS_PATTERNS:
            if re.search(pattern, line, re.MULTILINE):
                if ".config import config" in line:
                    suggested_fix = line.replace("import config", "import get_config")
                else:
                    suggested_fix = line

                issues.append((line_num, line.strip(), suggested_fix.strip()))

    return issues


def main(filenames):
    total_issues = 0
    files_with_issues = []

    for filename in filenames:
        if not filename.endswith(".py"):
            continue

        issues = check_file(filename)

        if issues:
            files_with_issues.append((filename, issues))
            total_issues += len(issues)

    if total_issues > 0:
        print("=" * 70)
        print("CIRCULAR IMPORT PREVENTION: Dangerous config imports detected!")
        print("=" * 70)
        print()
        print("Module-level 'from ... import config' causes circular imports.")
        print("Use lazy loading with 'get_config()' instead.")
        print()

        for filename, issues in files_with_issues:
            print(f"File: {filename}")
            for line_num, line_content, suggested_fix in issues:
                print(f"  Line {line_num}: {line_content}")
                print(f"  Fix:     {suggested_fix}")
            print()

        print("=" * 70)
        print("HOW TO FIX:")
        print("=" * 70)
        print()
        print("1. Change import:")
        print("   WRONG: from ..core.config import config")
        print("   RIGHT: from ..core.config import get_config")
        print()
        print("2. Use lazy loading in functions:")
        print("   def my_function():")
        print("       config = get_config()")
        print("       value = config.some_setting")
        print()
        print("3. Or use direct calls:")
        print("   WRONG: if config.debug_mode:")
        print("   RIGHT: if get_config().debug_mode:")
        print()
        print("=" * 70)
        print(f"Found {total_issues} issue(s) in {len(files_with_issues)} file(s)")
        print("=" * 70)

        return 1

    return 0


if __name__ == "__main__":
    exit(main(sys.argv[1:]))
