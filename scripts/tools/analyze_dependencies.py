#!/usr/bin/env python3

import re
import sys
from collections import defaultdict
from pathlib import Path

IMPORT_TO_PACKAGE = {
    "fastapi": "fastapi",
    "uvicorn": "uvicorn",
    "pydantic": "pydantic",
    "pydantic_settings": "pydantic-settings",
    "jinja2": "jinja2",
    "markupsafe": "MarkupSafe",
    "aiofiles": "aiofiles",
    "psutil": "psutil",
    "netifaces2": "netifaces2",
    "aiohttp": "aiohttp",
    "jwt": "PyJWT",
    "libpass": "libpass",
    "argon2": "argon2-cffi",
    "cryptography": "cryptography",
    "cbor2": "cbor2",
    "slowapi": "slowapi",
    "redis": "redis",
    "requests": "requests",
    "urllib3": "urllib3",
    "qrcode": "qrcode",
    "PIL": "Pillow",
    "httptools": "httptools",
    "h11": "h11",
    "uvloop": "uvloop",
    "prometheus_client": "prometheus-client",
    "sklearn": "scikit-learn",
    "numpy": "numpy",
    "pytz": "pytz",
    "holidays": "holidays",
    "tzdata": "tzdata",
    "mnemonic": "mnemonic",
    "babel": "Babel",
}

STDLIB_MODULES = {
    "sys",
    "os",
    "logging",
    "datetime",
    "pathlib",
    "asyncio",
    "traceback",
    "secrets",
    "base64",
    "hashlib",
    "shutil",
    "subprocess",
    "collections",
    "typing",
    "enum",
    "dataclasses",
    "functools",
    "itertools",
    "json",
    "time",
    "uuid",
    "re",
    "random",
    "socket",
    "struct",
    "threading",
    "multiprocessing",
    "concurrent",
    "queue",
    "contextlib",
    "io",
    "copy",
    "inspect",
    "warnings",
    "tempfile",
    "platform",
    "signal",
    "atexit",
    "abc",
    "importlib",
    "pkgutil",
    "site",
    "email",
    "html",
    "http",
    "urllib",
    "xml",
    "encodings",
    "codecs",
    "locale",
    "gettext",
    "pwd",
    "grp",
    "fcntl",
    "select",
    "resource",
    "syslog",
}


def extract_imports_from_file(file_path: Path) -> set[str]:
    imports: set[str] = set()

    try:
        with open(file_path, encoding="utf-8") as f:
            content = f.read()

        for match in re.finditer(
            r"^\s*import\s+([a-zA-Z_][a-zA-Z0-9_]*)", content, re.MULTILINE
        ):
            module = match.group(1)
            imports.add(module)

        for match in re.finditer(
            r"^\s*from\s+([a-zA-Z_][a-zA-Z0-9_\.]*)\s+import", content, re.MULTILINE
        ):
            module = match.group(1)
            top_level = module.split(".")[0]
            imports.add(top_level)

    except Exception as e:
        print(f"[WARN] Error reading {file_path}: {e}")

    return imports


def analyze_codebase(root_dir: Path) -> defaultdict[str, set[str]]:
    all_imports: defaultdict[str, set[str]] = defaultdict(
        set
    )

    api_dir = root_dir / "router/api"
    if not api_dir.exists():
        print(f"[ERROR] API directory not found: {api_dir}")
        return all_imports

    print(f"[INFO] Scanning {api_dir}...")

    for py_file in api_dir.rglob("*.py"):
        if "__pycache__" in str(py_file):
            continue

        imports = extract_imports_from_file(py_file)
        for imp in imports:
            all_imports[imp].add(str(py_file.relative_to(root_dir)))

    return all_imports


def parse_requirements(requirements_file: Path) -> set[str]:
    packages: set[str] = set()

    try:
        with open(requirements_file, encoding="utf-8") as f:
            for line in f:
                line = line.strip()

                if not line or line.startswith("#"):
                    continue

                match = re.match(r"^([a-zA-Z0-9_\-\[\]]+)", line)
                if match:
                    package = match.group(1)
                    package = re.sub(r"\[.*\]", "", package)
                    packages.add(package.lower())

    except Exception as e:
        print(f"[ERROR] Error reading requirements.txt: {e}")

    return packages


def main() -> int:
    print("=" * 80)
    print("GADNET Dependency Analysis")
    print("=" * 80)

    root_dir = Path(__file__).parent.parent
    requirements_file = root_dir / "requirements.txt"

    print(f"\n[INFO] Project root: {root_dir}")
    print(f"[INFO] Requirements file: {requirements_file}")

    print("\n[1/3] Parsing requirements.txt...")
    required_packages = parse_requirements(requirements_file)
    print(f"[INFO] Found {len(required_packages)} packages in requirements.txt")

    print("\n[2/3] Analyzing Python files...")
    all_imports = analyze_codebase(root_dir)
    print(f"[INFO] Found {len(all_imports)} unique imports")

    third_party_imports = {
        imp: files
        for imp, files in all_imports.items()
        if imp not in STDLIB_MODULES and not imp.startswith("api")
    }

    print(f"[INFO] Third-party imports: {len(third_party_imports)}")

    print("\n[3/3] Comparing imports with requirements.txt...")

    missing_from_requirements = []
    covered_imports = []

    for imp in sorted(third_party_imports.keys()):
        package_name = IMPORT_TO_PACKAGE.get(imp, imp)

        if package_name.lower() in required_packages:
            covered_imports.append(imp)
        elif imp in IMPORT_TO_PACKAGE:
            missing_from_requirements.append((imp, package_name))
        else:
            missing_from_requirements.append((imp, f"UNKNOWN({imp})"))

    print("\n" + "=" * 80)
    print("ANALYSIS RESULTS")
    print("=" * 80)

    print(f"\n[OK] Covered imports: {len(covered_imports)}")
    for imp in sorted(covered_imports):
        package = IMPORT_TO_PACKAGE.get(imp, imp)
        print(f"  [OK] {imp:20s} -> {package}")

    if missing_from_requirements:
        print(
            f"\n[WARN] Missing from requirements.txt: {len(missing_from_requirements)}"
        )
        for imp, package in sorted(missing_from_requirements):
            files = list(third_party_imports[imp])[:3]
            files_str = ", ".join(files)
            if len(third_party_imports[imp]) > 3:
                files_str += f", ... ({len(third_party_imports[imp])} files total)"
            print(f"  [WARN] {imp:20s} -> {package:30s}")
            print(f"         Used in: {files_str}")

    print("\n[INFO] Checking for unused packages...")
    used_packages = {
        IMPORT_TO_PACKAGE.get(imp, imp).lower() for imp in third_party_imports
    }
    unused_packages = required_packages - used_packages

    if unused_packages:
        print(
            f"\n[INFO] Packages in requirements.txt not directly imported: {len(unused_packages)}"
        )
        print("[INFO] (These may be transitive dependencies or used via plugins)")
        for pkg in sorted(unused_packages):
            print(f"  [INFO] {pkg}")

    print("\n" + "=" * 80)
    print("SUMMARY")
    print("=" * 80)
    print(f"Total third-party imports: {len(third_party_imports)}")
    print(f"Covered by requirements.txt: {len(covered_imports)}")
    print(f"Missing from requirements.txt: {len(missing_from_requirements)}")
    print(f"Packages in requirements.txt: {len(required_packages)}")

    if missing_from_requirements:
        print("\n[ACTION REQUIRED] Add missing packages to requirements.txt")
        return 1
    print("\n[SUCCESS] All third-party imports are covered by requirements.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
